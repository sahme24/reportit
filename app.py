"""CatPhish web app: landing, Google sign-in, scanner, history, dashboard.

Run:  uvicorn app:app --reload
Then open http://127.0.0.1:8000

Sign-in is Google-only. Create OAuth credentials at
https://console.cloud.google.com/apis/credentials (Web application; add
<your-url>/auth/google/callback as an authorized redirect URI) and put
GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET in .env.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import logging
import os
import re
import time
from email import policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlencode, urlparse

import anthropic
import requests as http
from fastapi import (Cookie, Depends, FastAPI, HTTPException, Request,
                     Response, WebSocket, WebSocketDisconnect)
from fastapi.responses import FileResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from typing import Literal

from pydantic import BaseModel

from threadline import agent, ai, db, inbound, ocr, redirects, sandbox
from threadline.advice import advice_for
from threadline.models import OK, WARN, Finding, case_from_dict
from threadline.report import markdown_report
from threadline.reputation import load_dotenv
from threadline.scanner import _SEV_ORDER, _verdict, scan
from threadline.sms import scan_sms

load_dotenv()

app = FastAPI(title="CatPhish", version="0.5.0")
STATIC = Path(__file__).parent / "static"
SAMPLES = Path(__file__).parent / "samples"
logger = logging.getLogger(__name__)

db.init_db()
app.mount("/static", StaticFiles(directory=STATIC), name="static")

# The one public domain this app should ever be used from. Derived from
# OAUTH_REDIRECT_URL so it's unset -- and this redirect a no-op -- in local
# dev, and so it follows the domain automatically when the app moves.
_CANONICAL_HOST = (
    urlparse(os.environ["OAUTH_REDIRECT_URL"]).hostname
    if os.environ.get("OAUTH_REDIRECT_URL") else None
)


@app.middleware("http")
async def canonicalize_host(request: Request, call_next):
    """Redirect any request that didn't arrive via the canonical domain
    before it reaches a route. Without this, someone who reaches the app
    on a secondary hostname (its raw IP, an old domain) gets their OAuth
    state scoped to *that* origin, but Google sends them back to the
    callback pinned at
    OAUTH_REDIRECT_URL -- a different origin -- so the cookie never comes
    back and sign-in fails with a state mismatch."""
    # The health check is exempt. It's called from inside the container as
    # http://localhost:8080/healthz, so the canonical redirect would bounce
    # it to the public domain and the check would end up testing DNS, TLS
    # and the proxy instead of "is this process alive".
    if _CANONICAL_HOST and request.url.path != "/healthz":
        host = (request.headers.get("x-forwarded-host")
               or request.url.hostname or "").split(",")[0].strip()
        if host and host != _CANONICAL_HOST:
            target = f"https://{_CANONICAL_HOST}{request.url.path}"
            if request.url.query:
                target += f"?{request.url.query}"
            return RedirectResponse(target, status_code=307)
    return await call_next(request)


# Everything the site needs and nothing more: same-origin by default,
# inline scripts/styles (the pages use them), Google Fonts + one jsDelivr
# font file, data: images
# (favicons/SVG). No frames, no plugins, no cross-origin fetches.
_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        # jsDelivr serves Geist Serif (theme.css); fonts only, nothing else.
        "font-src https://fonts.gstatic.com https://cdn.jsdelivr.net; "
        "img-src 'self' data:; "
        # ws:/wss: spelled out: 'self' is supposed to cover same-origin
        # WebSockets under CSP3, but enough shipping browsers disagree that
        # the streaming scanner silently fails to connect without this.
        "connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'; "
        "form-action 'self'; frame-ancestors 'none'")


def _is_https(request: Request) -> bool:
    # TLS terminates at the reverse proxy (Caddy), not here, so the
    # original scheme only survives in X-Forwarded-Proto.
    return request.headers.get(
        "x-forwarded-proto", request.url.scheme) == "https"


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    h = response.headers
    h.setdefault("Content-Security-Policy", _CSP)
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if _is_https(request):
        h.setdefault("Strict-Transport-Security",
                     "max-age=31536000; includeSubDomains")
    # Per-user responses must never be cached. A cached /api/* response
    # replayed to the wrong person is a cross-user data leak, and there is
    # always at least one cache in the path (the reverse proxy, the
    # browser, whatever a corporate network runs). no-store closes the
    # whole class outright rather than trusting each one's defaults.
    if request.url.path.startswith(("/api/", "/auth/")):
        h["Cache-Control"] = "no-store"
    else:
        # Pages and /static had no Cache-Control at all, so browsers guessed
        # a lifetime from Last-Modified and could serve last week's CSS with
        # today's HTML after a deploy. no-cache still caches, but checks the
        # ETag first: a tiny 304 when nothing changed, the new file when it
        # did.
        h.setdefault("Cache-Control", "no-cache")
    return response


# Named for a Firebase Hosting constraint the app no longer runs under:
# its rewrite layer dropped every request cookie except one literally
# called "__session". Kept because the name is arbitrary and renaming it
# would sign out every existing session to gain nothing.
_COOKIE = "__session"

_GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
_GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
_GOOGLE_TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"


def _google_configured() -> bool:
    return bool(os.environ.get("GOOGLE_CLIENT_ID")
                and os.environ.get("GOOGLE_CLIENT_SECRET"))


def _redirect_uri(request: Request) -> str:
    # OAUTH_REDIRECT_URL wins (needed behind a reverse proxy / custom domain).
    return os.environ.get("OAUTH_REDIRECT_URL") or \
        str(request.base_url).rstrip("/") + "/auth/google/callback"


# --------------------------------------------------------------------------
# Auth plumbing
# --------------------------------------------------------------------------

def current_user(session_cookie: str = Cookie(default="", alias=_COOKIE)) -> dict | None:
    return db.user_for_session(session_cookie)


def require_user(user: dict | None = Depends(current_user)) -> dict:
    if not user:
        raise HTTPException(status_code=401, detail="Sign in to open a case.")
    return user


@app.get("/auth/google")
def auth_google(request: Request) -> RedirectResponse:
    """Kick off the Google OAuth 2.0 authorization-code flow."""
    if not _google_configured():
        return RedirectResponse("/login?error=not_configured")
    # Stored server-side rather than in a second cookie. That started as a
    # workaround for Firebase Hosting dropping every cookie but "__session";
    # it's kept because server-side state is the better design anyway -- it
    # can be expired and audited, and it never rides on the client.
    state = db.create_oauth_state()
    params = urlencode({
        "client_id": os.environ["GOOGLE_CLIENT_ID"],
        "redirect_uri": _redirect_uri(request),
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        # select_account: always show Google's account chooser, even when
        # the browser already has exactly one active Google session. This
        # is a security tool -- a silent, no-confirmation sign-in (which is
        # what Google does by default here) reads as "this site logged me
        # in without asking," which is exactly what happened and alarmed
        # a user testing in what they believed was a clean session.
        "prompt": "select_account",
    })
    return RedirectResponse(f"{_GOOGLE_AUTH_URL}?{params}")


@app.get("/auth/google/callback")
def auth_google_callback(request: Request, code: str = "", state: str = ""
                         ) -> RedirectResponse:
    if not code or not db.consume_oauth_state(state):
        return RedirectResponse("/login?error=state")
    try:
        token = http.post(_GOOGLE_TOKEN_URL, data={
            "code": code,
            "client_id": os.environ["GOOGLE_CLIENT_ID"],
            "client_secret": os.environ["GOOGLE_CLIENT_SECRET"],
            "redirect_uri": _redirect_uri(request),
            "grant_type": "authorization_code",
        }, timeout=10).json()
        # Google validates the id_token's signature server-side for us.
        info = http.get(_GOOGLE_TOKENINFO_URL,
                        params={"id_token": token["id_token"]},
                        timeout=10).json()
    except Exception:
        return RedirectResponse("/login?error=google")

    if info.get("aud") != os.environ["GOOGLE_CLIENT_ID"] \
            or info.get("email_verified") not in ("true", True) \
            or not info.get("email"):
        return RedirectResponse("/login?error=verify")

    user = db.upsert_google_user(info["email"], info.get("name", ""),
                                 info.get("sub", ""))
    response = RedirectResponse("/dashboard")
    # secure=True everywhere except plain-HTTP local dev, so the session
    # token can never travel over an unencrypted connection.
    response.set_cookie(_COOKIE, db.create_session(user["id"]),
                        max_age=db.SESSION_DAYS * 86400,
                        httponly=True, samesite="lax",
                        secure=_is_https(request))
    return response


@app.post("/api/logout")
def api_logout(response: Response,
               session_cookie: str = Cookie(default="", alias=_COOKIE)) -> dict:
    db.delete_session(session_cookie)
    response.delete_cookie(_COOKIE)
    return {"ok": True}


@app.get("/api/me")
def api_me(user: dict | None = Depends(current_user)) -> dict:
    return {"user": user}


# --------------------------------------------------------------------------
# Scanning
# --------------------------------------------------------------------------

class ScanRequest(BaseModel):
    raw: str
    offline: bool = False
    # Anything else used to be scanned silently as an email; a typo in a
    # client should get a 422 that names the field instead.
    kind: Literal["email", "sms"] = "email"
    sender: str = ""       # SMS sender number/address (sms only)


def _sightings_finding(sender: str, urls) -> list[Finding]:
    """Cross-reference this instance's scan history.

    Only a track record of prior MALICIOUS/SUSPICIOUS verdicts for this
    sender/domain counts as a warning sign. Raw appearance count doesn't:
    a high-volume real sender (a bank, a delivery service, a government
    agency) gets scanned by cautious users a lot too, and that should
    never make its legitimate mail look more suspicious over time.
    """
    top_domain = next((u.domain for u in urls if u.domain), "")
    seen = db.prior_sightings(sender, top_domain)
    bad = []
    if seen["sender_bad"]:
        bad.append(f"sender {sender} in {seen['sender_bad']} prior flagged case(s)")
    if seen["domain_bad"]:
        bad.append(f"domain {top_domain} in {seen['domain_bad']} prior flagged case(s)")
    if bad:
        return [Finding(WARN, "Repeat offender",
                        "Seen before on this instance: " + " and ".join(bad) + ".",
                        weight=10, category="history")]
    if seen["sender_total"] or seen["domain_total"]:
        return [Finding(OK, "Known sender",
                        "Seen before on this instance with no prior "
                        "malicious or suspicious verdicts.", category="history")]
    return []


def _email_enrichment(email, urls) -> list[Finding]:
    return _sightings_finding(email.from_addr, urls)


def _sms_enrichment(sender: str, urls) -> list[Finding]:
    return _sightings_finding(sender.strip().lower(), urls)


def _ai_opinion(case_dict: dict) -> dict | None:
    """Independent AI read of a finished case, or None on any failure.
    Fails soft: the heuristic verdict stands alone when this returns None."""
    try:
        return ai.analyze_case(case_dict)
    except Exception as e:
        # Logged so a misconfigured model or key shows up in the server
        # log instead of every scan silently using the heuristic score.
        logger.warning("AI analysis failed: %s: %s", type(e).__name__, e)
        return None


# Generous for any real email (most are under 100 KB with headers), but a
# hard stop against someone feeding the parser/OCR multi-hundred-MB blobs.
_MAX_RAW_CHARS = 1_500_000

# A phone screenshot is normally well under 2 MB. The body gets a little
# slack for multipart headers; the file itself is held to the 5 MB limit.
_MAX_IMAGE_BYTES = 5 * 1024 * 1024
_MAX_IMAGE_BODY_BYTES = _MAX_IMAGE_BYTES + 64 * 1024
_IMAGE_TOO_LARGE = (
    "That screenshot is too large to scan (5 MB limit). Crop it to the "
    "message, or paste the text instead.")


def _is_supported_image(data: bytes) -> bool:
    """Magic-byte check for PNG, JPEG, WebP, and GIF."""
    return (
        data.startswith(b"\x89PNG\r\n\x1a\n")
        or data.startswith(b"\xff\xd8\xff")
        or (len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP")
        or data.startswith((b"GIF87a", b"GIF89a"))
    )


def _parse_multipart(content_type: str, body: bytes) -> dict[str, tuple[str, bytes]]:
    """Parse a multipart/form-data body into field name -> (type, bytes).

    The app has no python-multipart dependency, and it only needs the one
    small form `/api/scan/image` accepts, so the stdlib MIME parser does it.
    """
    if "\r" in content_type or "\n" in content_type:
        return {}
    header = (f"Content-Type: {content_type}\r\n"
              "MIME-Version: 1.0\r\n\r\n").encode("latin-1", errors="ignore")
    message = BytesParser(policy=policy.default).parsebytes(header + body)
    fields: dict[str, tuple[str, bytes]] = {}
    if not message.is_multipart():
        return fields
    for part in message.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        fields[name] = (part.get_content_type(),
                        part.get_payload(decode=True) or b"")
    return fields

# Sandbox detonation limits. A newsletter can carry 40 links and each one is a
# real browser page load, so cap the count, run a few at a time, and give any
# single page a hard deadline.
_SANDBOX_MAX_URLS = int(os.environ.get("REPORTIT_SANDBOX_MAX_URLS", "5"))
# 1. Measured on the 892 MB production VM, the same five links took 28.5s at
# concurrency 1, 29.4s at 2 and 93s at 3, so a second page buys no speed. It
# does cost stability: Chromium alone peaks near 800 MB here, and with two
# pages open a batch would occasionally stall for minutes while the machine
# swapped. Raise it only on a VM with several GB to spare.
_SANDBOX_CONCURRENCY = int(os.environ.get("REPORTIT_SANDBOX_CONCURRENCY", "1"))
# How many batches of links may be open at once across ALL scans. One scan's
# browser already fills this VM, so a second person scanning at the same
# moment would otherwise start another and slow both to a crawl.
_SANDBOX_BATCH_SLOTS = int(os.environ.get("REPORTIT_SANDBOX_BATCH_SLOTS", "1"))
# Longest a scan will wait for a free slot before giving up on opening links.
_SANDBOX_QUEUE_WAIT_S = float(os.environ.get("REPORTIT_SANDBOX_QUEUE_WAIT_S", "15"))
# Slack on top of the budget for starting and stopping the browser. If the
# whole stage is still running after budget + this, it is abandoned.
_SANDBOX_STAGE_GRACE_S = 20.0
_DETONATION_GATE = asyncio.Semaphore(_SANDBOX_BATCH_SLOTS)
# One page can't hold up the batch for long; the budget below bounds the lot.
_SANDBOX_TIMEOUT_MS = int(os.environ.get("REPORTIT_SANDBOX_TIMEOUT_MS", "12000"))
# Total seconds the whole batch of links may take. A scan someone is watching
# on a phone has to finish while they are still looking at it: the log shows a
# scan abandoned at 56s. Links still unopened at this point are reported as
# skipped, never silently dropped.
_SANDBOX_BUDGET_S = float(os.environ.get("REPORTIT_SANDBOX_BUDGET_S", "20"))
# Base64 chars, ~= 400 KB of JPEG. Bigger screenshots are dropped, not cut.
_SANDBOX_MAX_SHOT_B64 = 550_000


_ANON_DAILY_LIMIT = int(os.environ.get("REPORTIT_ANON_DAILY_LIMIT", "2"))
_FEEDBACK_DAILY_LIMIT = 10


_CASE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,64}$")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _trust_proxy() -> bool:
    return os.environ.get("REPORTIT_TRUST_PROXY", "off").strip().lower() in (
        "1", "true", "on", "yes"
    )


def _client_ip_hash(client_host: str | None, headers) -> str:
    ip = ""
    if _trust_proxy() and headers is not None:
        real_ip = (headers.get("x-real-ip") or "").strip()
        xff_raw = headers.get("x-forwarded-for") or ""
        xff_parts = [p.strip() for p in xff_raw.split(",") if p.strip()]
        ip = real_ip or (xff_parts[-1] if xff_parts else "")
    if not ip:
        ip = client_host or "unknown"
    return hashlib.sha256(f"catphish-ip:{ip}".encode("utf-8")).hexdigest()[:32]


@app.post("/api/scan")
async def api_scan(req: ScanRequest, request: Request,
                   user: dict | None = Depends(current_user)) -> dict:
    if not req.raw.strip():
        raise HTTPException(status_code=400, detail="Paste a message first.")
    if len(req.raw) > _MAX_RAW_CHARS:
        raise HTTPException(
            status_code=413,
            detail="That message is too large to scan (1.5 MB limit). "
                   "Paste the headers plus the visible body, not an "
                   "entire mailbox export.")

    is_anon = user is None
    ip_hash = _client_ip_hash(
        request.client.host if request.client else None, request.headers
    ) if is_anon else ""

    used = 0
    anon_left = 0
    if is_anon:
        allowed, anon_left, refresh_at = db.consume_anon_quota(ip_hash, _ANON_DAILY_LIMIT)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail={
                    "message": f"You've used your {_ANON_DAILY_LIMIT} free guest "
                               "scans for today. Sign in free with Google for "
                               "AI analysis, link detonation, and scan history.",
                    "needs_auth": True,
                    "refresh_at": refresh_at,
                })
        ai_enabled = False
    else:
        # Every online scan runs the full toolset plus the AI analysis as one
        # unit, so the daily quota gates the scan itself, not a separate "AI
        # opinion" add-on. Offline mode (no network/AI at all) stays unmetered.
        ai_enabled = ai.is_configured() and not req.offline
        if ai_enabled:
            used, refresh_at = db.ai_usage(user["id"])
            if used >= _AI_DAILY_LIMIT:
                # Frontend renders refresh_at in the user's local time,
                # Claude/ChatGPT-style ("more scans at 3:45 PM").
                raise HTTPException(
                    status_code=429,
                    detail={"message": f"You've used your {_AI_DAILY_LIMIT} free "
                                       "scans for today. Each one frees up 24 "
                                       "hours after it ran.",
                            "refresh_at": refresh_at})

    # Off the event loop: scan() is synchronous and does blocking network I/O,
    # so running it inline would stall every other request on this worker.
    if req.kind == "sms":
        case = await asyncio.to_thread(
            scan_sms, req.raw, sender=req.sender, offline=req.offline,
            enrich=_sms_enrichment)
    else:
        case = await asyncio.to_thread(
            scan, req.raw, offline=req.offline, enrich=_email_enrichment)

    # Links get detonated for signed-in users (anonymous tier stays deterministic
    # with zero browser RAM / LLM burn).
    sandbox_results = [] if is_anon else await _detonate_case(case, req.offline)

    result = await asyncio.to_thread(
        _finalize_case, case, user, ai_enabled, used, sandbox_results, anon_left)
    if sandbox_results:
        result["sandbox"] = [{k: v for k, v in r.items() if k != "screenshot"}
                             for r in sandbox_results]
        result["sandbox_screenshots"] = [
            {"landed_on": r.get("landed_on", ""),
             "screenshot": r["screenshot"]}
            for r in sandbox_results
            if r.get("screenshot")
            and len(r["screenshot"]) <= _SANDBOX_MAX_SHOT_B64]
    return result


@app.post("/api/scan/image")
async def api_scan_image(request: Request,
                         user: dict | None = Depends(current_user)) -> dict:
    """Scan an SMS screenshot: OCR the image, then run the text pipeline.

    Same tier rules and response shape as /api/scan, so scan.html renders it
    with no special cases. The raw image is never stored.
    """
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > _MAX_IMAGE_BODY_BYTES:
        raise HTTPException(status_code=413, detail=_IMAGE_TOO_LARGE)

    chunks = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > _MAX_IMAGE_BODY_BYTES:
            raise HTTPException(status_code=413, detail=_IMAGE_TOO_LARGE)
        chunks.append(chunk)

    content_type = request.headers.get("content-type", "")
    if not content_type.lower().startswith("multipart/form-data"):
        raise HTTPException(status_code=415,
                            detail="Upload the screenshot as a file.")
    fields = _parse_multipart(content_type, b"".join(chunks))
    upload = fields.get("file")
    if upload is None:
        raise HTTPException(status_code=422,
                            detail="Choose a screenshot to scan.")
    file_type, image_bytes = upload
    if not file_type.startswith("image/"):
        raise HTTPException(
            status_code=415,
            detail="That file isn't an image. Upload a screenshot "
                   "(PNG, JPEG, or WebP).")
    if len(image_bytes) > _MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail=_IMAGE_TOO_LARGE)
    if not image_bytes:
        raise HTTPException(status_code=422,
                            detail="The uploaded image was empty.")
    if not _is_supported_image(image_bytes):
        raise HTTPException(
            status_code=415,
            detail="Unsupported image format. Upload a PNG, JPEG, WebP, or GIF screenshot.")
    if not ocr.is_available():
        raise HTTPException(
            status_code=503,
            detail="Screenshot OCR isn't installed on this server. "
                   "Paste the text message instead.")
    sender = fields.get("sender", ("text/plain", b""))[1].decode(
        "utf-8", errors="replace").strip()
    offline = fields.get("offline", ("text/plain", b""))[1].strip().lower() in (
        b"1", b"true", b"on", b"yes")

    is_anon = user is None
    ip_hash = _client_ip_hash(
        request.client.host if request.client else None, request.headers
    ) if is_anon else ""

    used = 0
    anon_left = 0
    if is_anon:
        allowed, anon_left, refresh_at = db.consume_anon_quota(
            ip_hash, _ANON_DAILY_LIMIT)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail={
                    "message": f"You've used your {_ANON_DAILY_LIMIT} free guest "
                               "scans for today. Sign in free with Google for "
                               "AI analysis, link detonation, and scan history.",
                    "needs_auth": True,
                    "refresh_at": refresh_at,
                })
        ai_enabled = False
    else:
        ai_enabled = ai.is_configured() and not offline
        if ai_enabled:
            used, refresh_at = db.ai_usage(user["id"])
            if used >= _AI_DAILY_LIMIT:
                raise HTTPException(
                    status_code=429,
                    detail={"message": f"You've used your {_AI_DAILY_LIMIT} free "
                                       "scans for today. Each one frees up 24 "
                                       "hours after it ran.",
                            "refresh_at": refresh_at})

    text = await asyncio.to_thread(ocr.extract_text, image_bytes)
    if not text.strip():
        raise HTTPException(
            status_code=422,
            detail="Couldn't read any text from that screenshot. Try a "
                   "sharper image that shows the whole message.")

    case = await asyncio.to_thread(
        scan_sms, text, sender=sender, offline=offline,
        enrich=_sms_enrichment)
    sandbox_results = [] if is_anon else await _detonate_case(case, offline)

    result = await asyncio.to_thread(
        _finalize_case, case, user, ai_enabled, used, sandbox_results, anon_left)
    if sandbox_results:
        result["sandbox"] = [{k: v for k, v in r.items() if k != "screenshot"}
                             for r in sandbox_results]
        result["sandbox_screenshots"] = [
            {"landed_on": r.get("landed_on", ""),
             "screenshot": r["screenshot"]}
            for r in sandbox_results
            if r.get("screenshot")
            and len(r["screenshot"]) <= _SANDBOX_MAX_SHOT_B64]
    return result


def _finalize_case(case, user: dict | None, ai_enabled: bool, used: int,
                   sandbox_results=None, anon_left: int = 0) -> dict:
    """AI pass, report, quota accounting, persistence -> the response dict.

    Shared by the POST endpoint and the WebSocket one so the two can't drift
    into producing different results for the same message.
    """
    opinion = None
    ai_skipped = False
    if user is not None and ai_enabled:
        evidence = case.to_dict()
        # What the sandbox saw (landing page, title, screenshot) is the
        # strongest evidence there is, so the AI gets it too, not only the
        # one-line finding it was boiled down to.
        evidence["sandbox"] = sandbox_results or []
        if ai.should_skip_ai(evidence):
            ai_skipped = True
        else:
            db.record_ai_use(user["id"])
            opinion = _ai_opinion(evidence)
        if opinion:
            # The AI's score becomes THE score, and the verdict comes from
            # it, so there's only ever one result on screen. Recompute the
            # advice list so it matches too.
            shown = ai.apply_opinion(case.score, opinion)
            case.score = shown["score"]
            case.verdict = shown["verdict"]
            case.confidence = shown["confidence"]
            case.recommendations = advice_for(case.kind, case.verdict, case.findings)

    result = case.to_dict()
    result["report_markdown"] = markdown_report(
        case, reporter=user, ai_summary=opinion["summary"] if opinion else None)
    if user is None:
        result["tier"] = "anonymous"
        result["anon_scans_left"] = anon_left
        return result

    result["tier"] = "signed_in"
    if ai_skipped:
        result["ai_skipped"] = True
    if opinion:
        result["ai_opinion"] = {"summary": opinion["summary"],
                                "actions": opinion["actions"]}
        result["uses_left"] = max(_AI_DAILY_LIMIT - used - 1, 0)

    db.record_scan(user["id"], result)
    return result


# Sentinel: the client hung up mid-detonation, so stop rather than finish.
_ABORTED = object()


async def _detonate_case(case, offline: bool, on_result=None):
    """Open the case's links in a sandbox, fold the results into the case.

    Shared by both scan endpoints. `on_result(url_info, result)` is awaited per
    link for streaming callers and may return False to abort; POST callers pass
    nothing. Returns the raw per-link results, or `_ABORTED`.

    Detonation is skipped entirely for offline scans -- opening a link reveals
    this server's IP to the sender and confirms the message was read, which is
    exactly what offline mode promises not to do.
    """
    if offline or not (sandbox.is_available() and case.urls):
        return []

    # Links with warning signs first: only a few get opened, and the time
    # budget can trim that further (see sandbox.prioritize).
    targets = sandbox.prioritize(case.urls)[:_SANDBOX_MAX_URLS]
    if on_result and not await on_result(
            None, {"_starting": len(targets), "_total": len(case.urls)}):
        return _ABORTED

    results: list[dict] = []
    reported = set()       # indexes of links that produced a real result
    aborted = False
    not_opened_because = "skipped"

    async def stage():
        # One browser for the batch, a context per link: a browser per URL is
        # hundreds of MB each and OOMs the container.
        async with sandbox.browser_session() as browser:

            def make_job(url_info):
                async def job():
                    return await sandbox.detonate_bounded(
                        url_info.url, timeout_ms=_SANDBOX_TIMEOUT_MS,
                        browser=browser)
                return job

            jobs = []
            for url_info in targets:
                jobs.append(make_job(url_info))

            async def handle_result(index, res):
                url_info = targets[index]
                reported.add(index)
                results.append(res)
                finding = sandbox.sandbox_finding(res, url_info.defanged)
                if finding:
                    case.findings.append(finding)
                    # The sandbox score already includes "landed on a
                    # different domain". The redirect tracer reported the
                    # same fact earlier; keep its finding for the hop
                    # detail, but stop it scoring a second time.
                    if res.get("cross_domain") and url_info.domain:
                        for earlier in case.findings:
                            if redirects.same_evidence_as_sandbox(earlier, url_info.domain):
                                earlier.weight = 0
                if on_result:
                    return await on_result(url_info, res)
                return True

            finished, skipped, stage_aborted = await sandbox.run_with_budget(
                jobs, _SANDBOX_CONCURRENCY, _SANDBOX_BUDGET_S, handle_result)
            return stage_aborted

    # Only one batch of links at a time, across every scan on this server.
    got_slot = await sandbox.acquire_within(_DETONATION_GATE, _SANDBOX_QUEUE_WAIT_S)
    if got_slot:
        try:
            # The backstop for the whole stage. run_with_budget bounds the
            # pages, but starting the browser and shutting it down sit outside
            # that, and a wedged browser must never be able to keep a scan
            # from finishing.
            aborted = await asyncio.wait_for(
                stage(), timeout=_SANDBOX_BUDGET_S + _SANDBOX_STAGE_GRACE_S)
        except asyncio.TimeoutError:
            logger.warning("sandbox stage overran its limit; reporting what finished")
        except Exception as e:
            # No browser on this host, or it died mid-batch. The scan still
            # has every non-sandbox finding, so finish it rather than failing.
            logger.warning("sandbox stage unavailable: %s", e)
            not_opened_because = "unavailable"
        finally:
            _DETONATION_GATE.release()

    # Every link that did not produce a result still gets one, so the person
    # is told it was not opened instead of assuming it was checked. This
    # covers the budget running out, another scan holding the browser, and
    # the browser being unusable.
    if not aborted:
        for index in range(len(targets)):
            if index in reported:
                continue
            url_info = targets[index]
            res = sandbox.skipped_result(
                url_info.url, url_info.domain, not_opened_because)
            results.append(res)
            if on_result and not await on_result(url_info, res):
                aborted = True
                break

    if aborted:
        return _ABORTED

    if results:
        # Findings changed, so score and verdict have to be recomputed rather
        # than left at whatever the pre-sandbox pass decided.
        case.findings.sort(key=lambda f: _SEV_ORDER.get(f.severity, 9))
        case.score = min(sum(f.weight for f in case.findings), 100)
        case.verdict, case.confidence = _verdict(case.score)
        case.recommendations = advice_for(case.kind, case.verdict, case.findings)
        # The chain was drawn before any link was opened; now it can say
        # where the link really went.
        case.chain = sandbox.chain_after_detonation(case.chain, results)
    return results


# --------------------------------------------------------------------------
# Forward-to-scan email
# --------------------------------------------------------------------------

# Same 1.5 MB ceiling as a pasted message. Base64 inflates by 4/3, so the
# encoded string gets a proportionally larger pre-check before decoding.
_INBOUND_MAX_CHARS = _MAX_RAW_CHARS * 4 // 3 + 8
_INBOUND_TOO_LARGE = (
    "That message is too large to scan (1.5 MB limit). Forward the message "
    "itself, not an entire mailbox export.")

# Forwarded mail arrives server-to-server, so the shared secret is the real
# gate. This per-source cap is only a backstop against a leaked key or a
# runaway forwarder, and is intentionally generous for a mail provider.
_INBOUND_HOURLY_LIMIT = int(os.environ.get("REPORTIT_INBOUND_HOURLY_LIMIT", "120"))
_inbound_hits: dict[str, list[float]] = {}


def _inbound_quota_ok(ip_hash: str) -> bool:
    now = time.monotonic()
    hits = [t for t in _inbound_hits.get(ip_hash, []) if now - t < 3600]
    if len(hits) >= _INBOUND_HOURLY_LIMIT:
        _inbound_hits[ip_hash] = hits
        return False
    hits.append(now)
    _inbound_hits[ip_hash] = hits
    return True


class InboundEmailRequest(BaseModel):
    raw: str
    encoding: Literal["base64", "text"] = "text"


@app.post("/api/inbound/email")
async def api_inbound_email(req: InboundEmailRequest, request: Request) -> dict:
    """Scan an email forwarded by a mail provider or relay.

    Closed by default: without INBOUND_SHARED_SECRET the route answers 503.
    The caller must send the matching X-Inbound-Secret header. No login is
    needed, and nothing about the raw message is stored.
    """
    secret = os.environ.get("INBOUND_SHARED_SECRET", "")
    if not secret:
        raise HTTPException(status_code=503,
                            detail="Inbound email scanning is not configured.")
    supplied = request.headers.get("X-Inbound-Secret", "")
    if not hmac.compare_digest(supplied.encode("utf-8"), secret.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Invalid inbound secret.")

    ip_hash = _client_ip_hash(
        request.client.host if request.client else None, request.headers)
    if not _inbound_quota_ok(ip_hash):
        raise HTTPException(status_code=429,
                            detail="Too many inbound scans from this source.")

    if len(req.raw) > _INBOUND_MAX_CHARS:
        raise HTTPException(status_code=413, detail=_INBOUND_TOO_LARGE)
    if req.encoding == "base64":
        compact = re.sub(r"\s+", "", req.raw)
        try:
            raw = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError):
            raise HTTPException(status_code=400, detail="Invalid base64 payload.")
    else:
        raw = req.raw.encode("utf-8", errors="replace")
    if len(raw) > _MAX_RAW_CHARS:
        raise HTTPException(status_code=413, detail=_INBOUND_TOO_LARGE)

    result = await asyncio.to_thread(
        inbound.analyze_raw_email, raw,
        source_hint=request.headers.get("X-Inbound-Source", "") or "forward")

    return {
        "verdict": result["verdict"],
        "score": result["score"],
        "reasons": result["reasons"],
        "reply": result["reply"],
        "case_id": result["case_id"],
    }


@app.websocket("/ws/scan")
async def ws_scan(websocket: WebSocket,
                  session_cookie: str = Cookie(default="", alias=_COOKIE)):
    """Streaming version of /api/scan.

    Same inputs, same final result -- supports both signed-in accounts
    (full AI + sandbox + history) and unauthenticated guest scans
    (deterministic checks + threat intel, rate-limited per IP).
    """
    user = db.user_for_session(session_cookie)
    await websocket.accept()

    async def send(kind: str, **payload) -> bool:
        """Send one event. False once the socket is gone, so callers stop."""
        try:
            await websocket.send_json({"type": kind, **payload})
            return True
        except (WebSocketDisconnect, RuntimeError):
            return False

    try:
        req = await websocket.receive_json()
    except (WebSocketDisconnect, ValueError):
        return

    if type(req) is not dict:
        await send("error", message="Send the scan request as a JSON object.")
        await websocket.close()
        return
    raw = (req.get("raw") or "")
    kind = req.get("kind") or "email"
    offline = bool(req.get("offline"))
    sender = req.get("sender") or ""

    # The POST endpoint gets these checks from its pydantic model; this one
    # reads raw JSON, so it has to make them itself. A number in "raw" used
    # to crash the handler on .strip() and drop the socket with no message.
    if type(raw) is not str or type(sender) is not str:
        await send("error", message="The message and sender must be text.")
        await websocket.close()
        return
    if kind != "email" and kind != "sms":
        await send("error", message="Choose email or sms.")
        await websocket.close()
        return

    if not raw.strip():
        await send("error", message="Paste a message first.")
        await websocket.close()
        return
    if len(raw) > _MAX_RAW_CHARS:
        await send("error",
                   message="That message is too large to scan (1.5 MB limit). "
                           "Paste the headers plus the visible body, not an "
                           "entire mailbox export.")
        await websocket.close()
        return

    is_anon = user is None
    ip_hash = _client_ip_hash(
        websocket.client.host if websocket.client else None, websocket.headers
    ) if is_anon else ""

    used = 0
    anon_left = 0
    if is_anon:
        allowed, anon_left, refresh_at = db.consume_anon_quota(ip_hash, _ANON_DAILY_LIMIT)
        if not allowed:
            await send(
                "error",
                message=f"You've used your {_ANON_DAILY_LIMIT} free guest scans "
                        "for today. Sign in free with Google for AI analysis, "
                        "link detonation, and scan history.",
                needs_auth=True,
                refresh_at=refresh_at,
            )
            await websocket.close()
            return
        ai_enabled = False
    else:
        ai_enabled = ai.is_configured() and not offline
        if ai_enabled:
            used, refresh_at = db.ai_usage(user["id"])
            if used >= _AI_DAILY_LIMIT:
                await send("error",
                           message=f"You've used your {_AI_DAILY_LIMIT} free scans "
                                   "for today. Each one frees up 24 hours after it "
                                   "ran.",
                           refresh_at=refresh_at)
                await websocket.close()
                return

    loop = asyncio.get_running_loop()
    events: asyncio.Queue = asyncio.Queue()

    def on_progress(step: str, data: dict) -> None:
        """Called from the scan worker THREAD, so hand off thread-safely
        rather than touching the socket or the loop directly."""
        loop.call_soon_threadsafe(events.put_nowait, (step, data))

    async def pump() -> None:
        while True:
            item = await events.get()
            if item is None:
                return
            step, data = item
            if not await send(step, data=data):
                return

    pump_task = asyncio.create_task(pump())
    try:
        # scan()/scan_sms() are synchronous and do blocking network I/O. Run
        # them off the event loop or every other request on this worker --
        # including other people's scans -- stalls until this one finishes.
        if kind == "sms":
            case = await asyncio.to_thread(
                scan_sms, raw, sender=sender, offline=offline,
                enrich=_sms_enrichment, on_progress=on_progress)
        else:
            case = await asyncio.to_thread(
                scan, raw, offline=offline, enrich=_email_enrichment,
                on_progress=on_progress)
    except Exception as e:
        logger.exception("scan failed")
        events.put_nowait(None)
        await pump_task
        await send("error", message=f"Scan failed: {type(e).__name__}")
        await websocket.close()
        return
    finally:
        if not pump_task.done():
            events.put_nowait(None)
            await pump_task

    # --- sandbox detonation ------------------------------------------------
    # Opening attacker-controlled links is deliberately opt-in-by-deployment:
    # it reveals this server's IP to the sender and confirms the message was
    # opened, so it only runs when Playwright is installed and the user
    # didn't ask for an offline scan.
    async def _emit_shot(url_info, res) -> bool:
        if url_info is None:      # batch is starting
            return await send("sandbox_starting",
                              data={"url_count": res["_starting"],
                                    "total_links": res["_total"]})
        # A JPEG screenshot is ~40-150 KB of base64. Send it when it's
        # reasonable and drop it when it isn't -- never truncate, since a
        # sliced base64 string decodes to a broken image.
        shot = res.get("screenshot")
        if shot and len(shot) > _SANDBOX_MAX_SHOT_B64:
            shot = None
        return await send("sandbox_url_result", data={
            "url": url_info.defanged,
            "domain": url_info.domain,
            "landed_on": res.get("landed_on", ""),
            "title": res.get("title", ""),
            "threat_level": res.get("threat_level", "none"),
            "threat_signals": res.get("threat_signals", []),
            "observations": res.get("observations", []),
            "error": res.get("error", ""),
            "screenshot": shot})

    sandbox_results = [] if is_anon else await _detonate_case(case, offline, on_result=_emit_shot)
    if sandbox_results is _ABORTED:
        return

    will_skip_ai = False
    if not is_anon and ai_enabled:
        evidence_check = case.to_dict()
        evidence_check["sandbox"] = sandbox_results or []
        will_skip_ai = ai.should_skip_ai(evidence_check)

    if not await send("ai_started", data={
            "enabled": ai_enabled and not will_skip_ai,
            "tier": "anonymous" if is_anon else "signed_in",
            "skipped": will_skip_ai}):
        return

    try:
        result = await asyncio.to_thread(
            _finalize_case, case, user, ai_enabled, used, sandbox_results, anon_left)
    except Exception as e:
        logger.exception("finalize failed")
        await send("error", message=f"Scan failed: {type(e).__name__}")
        await websocket.close()
        return

    if sandbox_results:
        result["sandbox"] = [
            {k: v for k, v in r.items() if k != "screenshot"}
            for r in sandbox_results]

    await send("scan_complete", data=result)
    await websocket.close()


@app.get("/api/history")
def api_history(user: dict = Depends(require_user)) -> dict:
    return {"scans": db.user_scans(user["id"])}


@app.get("/api/my/stats")
def api_my_stats(user: dict = Depends(require_user)) -> dict:
    """Personal dashboard: the user's own numbers + instance totals."""
    stats = db.user_stats(user["id"])
    used, refresh_at = db.ai_usage(user["id"])
    stats["ai_enabled"] = ai.is_configured()
    stats["ai_uses_left"] = max(_AI_DAILY_LIMIT - used, 0)
    stats["ai_limit"] = _AI_DAILY_LIMIT
    stats["ai_refresh_at"] = refresh_at
    deep_used, deep_refresh_at = db.deep_usage(user["id"])
    stats["deep_uses_left"] = max(_DEEP_DAILY_LIMIT - deep_used, 0)
    stats["deep_refresh_at"] = deep_refresh_at
    stats["recent"] = db.user_scans(user["id"], limit=5)
    stats["instance"] = db.public_stats()
    return stats


@app.get("/api/sample/{name}")
def api_sample(name: str) -> PlainTextResponse:
    safe = {"phish": "phish-0ffice365.eml", "clean": "clean-notification.eml",
            "smish": "smish-cra.txt"}
    if name not in safe:
        raise HTTPException(status_code=404, detail="unknown sample")
    return PlainTextResponse((SAMPLES / safe[name]).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------
# Stats
# --------------------------------------------------------------------------

# Free AI analyses per user per UTC day (keeps API costs predictable).
_AI_DAILY_LIMIT = int(os.environ.get("REPORTIT_AI_DAILY_LIMIT", "3"))
# Deep investigations per person per rolling 24 hours. One runs the model
# several times and can open several pages, so it costs roughly five to ten
# normal scans; the allowance is smaller to match.
_DEEP_DAILY_LIMIT = int(os.environ.get("REPORTIT_DEEP_DAILY_LIMIT", "2"))


@app.get("/api/config")
def api_config() -> dict:
    """What optional integrations are configured on this instance."""
    return {"google": _google_configured(), "ai": ai.is_configured(),
            "ai_daily_limit": _AI_DAILY_LIMIT,
            "anon_daily_limit": _ANON_DAILY_LIMIT,
            "deep": agent.is_configured(),
            "deep_daily_limit": _DEEP_DAILY_LIMIT}


class FeedbackRequest(BaseModel):
    case_id: str
    verdict: str
    kind: Literal["email", "sms"] = "email"
    rating: Literal["accurate", "wrong"]
    note: str = ""


@app.post("/api/feedback")
def api_feedback(req: FeedbackRequest, request: Request,
                 user: dict | None = Depends(current_user)) -> dict:
    """Collect structured verdict accuracy feedback without storing bodies."""
    case_id = req.case_id.strip()
    verdict = req.verdict.strip().upper()
    if not _CASE_ID_RE.match(case_id):
        raise HTTPException(status_code=400, detail="Invalid case_id.")
    if verdict not in ("MALICIOUS", "SUSPICIOUS", "LIKELY CLEAN"):
        raise HTTPException(status_code=400, detail="Invalid verdict.")
    note = _CTRL_CHARS_RE.sub("", req.note).strip()
    if len(note) > 500:
        raise HTTPException(status_code=400, detail="Note must be 500 characters or fewer.")

    ip_hash = _client_ip_hash(
        request.client.host if request.client else None, request.headers)
    tier = "signed_in" if user is not None else "anonymous"
    if not db.record_feedback_if_allowed(
            case_id, verdict, req.kind, req.rating, note, tier, ip_hash,
            _FEEDBACK_DAILY_LIMIT):
        raise HTTPException(
            status_code=429,
            detail="Feedback limit reached for today. Thanks for helping improve CatPhish.")
    return {"ok": True}


class ExplainRequest(BaseModel):
    case: dict


@app.post("/api/explain")
def api_explain(req: ExplainRequest, user: dict = Depends(require_user)) -> dict:
    """Retries the AI portion of an already-scanned case, e.g. after a
    transient API hiccup during the original scan. Doesn't touch the daily
    quota: that's spent once when the scan itself runs, not per AI call."""
    if not ai.is_configured():
        raise HTTPException(
            status_code=503,
            detail="The AI analyst isn't configured on this server. Add an "
                   "ANTHROPIC_API_KEY to .env to enable it.")
    # This endpoint exists only to retry a scan that already spent a quota
    # slot. Requiring a recorded use in the window (and a sane payload
    # size) stops it from being a free, unmetered side door to the AI.
    if len(str(req.case)) > 100_000:
        raise HTTPException(status_code=413, detail="Case payload too large.")
    used, _ = db.ai_usage(user["id"])
    if used == 0:
        raise HTTPException(
            status_code=400,
            detail="Nothing to retry: run a scan first.")
    heuristic = req.case.get("score")
    if type(heuristic) is not int or heuristic < 0 or heuristic > 100:
        raise HTTPException(status_code=400,
                            detail="The case is missing its 0-100 score.")
    # Rebuilt before the AI call so a malformed case is a 400 about the
    # case, not a 502 blaming the AI.
    try:
        case = case_from_dict(req.case)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Malformed case: {e}")
    try:
        opinion = ai.analyze_case(req.case)
        # Same rule as a fresh scan: the AI's score (within the floor)
        # becomes the shown score, and the verdict is derived from it.
        shown = ai.apply_opinion(heuristic, opinion)
    except ValueError:
        raise HTTPException(status_code=502,
                            detail="The AI analyst gave an unusable answer. "
                                   "Try again.")
    except anthropic.RateLimitError:
        raise HTTPException(status_code=429,
                            detail="The AI analyst is busy. Try again in a "
                                   "minute.")
    except anthropic.APIStatusError as e:
        raise HTTPException(status_code=502,
                            detail=f"AI analyst error ({e.status_code}).")
    except anthropic.APIConnectionError:
        raise HTTPException(status_code=502,
                            detail="Couldn't reach the AI analyst. Check the "
                                   "server's network connection.")

    # Everything downstream of the score has to follow it, as on a fresh
    # scan: the advice list, the exported report, and the history row.
    # Before this, a retry changed only the badge, so the downloaded report
    # still carried the old score and no AI summary.
    case.score = shown["score"]
    case.verdict = shown["verdict"]
    case.confidence = shown["confidence"]
    case.recommendations = advice_for(case.kind, case.verdict, case.findings)
    report = markdown_report(case, reporter=user, ai_summary=opinion["summary"])
    db.update_scan_result(user["id"], case.case_id, case.verdict,
                          case.confidence, case.score)
    return {"score": case.score, "verdict": case.verdict,
            "confidence": case.confidence,
            "summary": opinion["summary"], "actions": opinion["actions"],
            "recommendations": case.recommendations,
            "report_markdown": report}


# The longest one deep investigation may run, start to finish. The agent's
# step limit normally ends it well before this; this is the backstop that
# guarantees the person gets an answer or an error, never an endless spinner.
_DEEP_BUDGET_S = float(os.environ.get("REPORTIT_DEEP_BUDGET_S", "180"))
# Largest case a page may send back. A case with its findings and sandbox
# results is a few KB; the page strips screenshots before sending.
_MAX_CASE_CHARS = 200_000


async def _agent_open_page(url: str) -> dict:
    """Open one page for the agent through the same one-at-a-time queue as
    scans, so an investigation can never run a second browser on the small
    VM. A busy or missing browser gives the agent a "not opened" result to
    work around rather than an error that ends the investigation."""
    domain = urlparse(url).hostname or ""
    if not sandbox.is_available():
        return sandbox.skipped_result(url, domain, "unavailable")
    got_slot = await sandbox.acquire_within(_DETONATION_GATE, _SANDBOX_QUEUE_WAIT_S)
    if not got_slot:
        return sandbox.skipped_result(url, domain, "skipped")
    try:
        async with sandbox.browser_session() as browser:
            return await sandbox.detonate_bounded(
                url, timeout_ms=_SANDBOX_TIMEOUT_MS, browser=browser)
    finally:
        _DETONATION_GATE.release()


@app.websocket("/ws/investigate")
async def ws_investigate(websocket: WebSocket,
                         session_cookie: str = Cookie(default="", alias=_COOKIE)):
    """Deep investigation of a case the person has already scanned.

    The page sends {"case": <the case it is showing>}. The agent then
    investigates on its own, and each step is streamed as it finishes, so
    the person watches the work happen instead of a spinner. The result
    replaces the case's score, advice, report and history row, exactly as
    the AI retry does.
    """
    user = db.user_for_session(session_cookie)
    if not user:
        await websocket.close(code=1008)
        return
    await websocket.accept()

    async def send(kind: str, **payload) -> bool:
        try:
            await websocket.send_json({"type": kind, **payload})
            return True
        except (WebSocketDisconnect, RuntimeError):
            return False

    async def fail(message: str) -> None:
        await send("error", message=message)
        try:
            await websocket.close()
        except RuntimeError:
            pass

    try:
        req = await websocket.receive_json()
    except (WebSocketDisconnect, ValueError):
        return
    if type(req) is not dict or type(req.get("case")) is not dict:
        await fail("Send the case to investigate.")
        return
    case_data = req["case"]
    if len(str(case_data)) > _MAX_CASE_CHARS:
        await fail("That case is too large to investigate.")
        return
    try:
        case = case_from_dict(case_data)
    except ValueError as e:
        await fail(f"Malformed case: {e}")
        return
    if case.score < 0 or case.score > 100:
        await fail("The case's score must be between 0 and 100.")
        return
    if not agent.is_configured():
        await fail("The AI agent isn't set up on this server.")
        return

    used, refresh_at = db.deep_usage(user["id"])
    if used >= _DEEP_DAILY_LIMIT:
        await send("quota", refresh_at=refresh_at,
                   message=f"You've used your {_DEEP_DAILY_LIMIT} deep "
                           "investigations for today.")
        await websocket.close()
        return
    # Counted before it runs, so opening several tabs at once can't start
    # more investigations than the allowance.
    db.record_deep_use(user["id"])
    await send("investigation_started", max_steps=agent.MAX_TOOL_CALLS)

    async def on_step(step: dict) -> None:
        # The person left, so stop spending on an answer nobody will see.
        if not await send("investigation_step", step=step):
            raise WebSocketDisconnect(code=1001)

    try:
        result = await asyncio.wait_for(
            agent.investigate(case_data, _agent_open_page, on_step),
            timeout=_DEEP_BUDGET_S)
    except WebSocketDisconnect:
        return
    except asyncio.TimeoutError:
        await fail("The investigation took too long and was stopped. The scan "
                   "result above still stands.")
        return
    except ValueError:
        await fail("The AI agent didn't reach a usable verdict. The scan "
                   "result above still stands.")
        return
    except anthropic.RateLimitError:
        await fail("The AI agent is busy. Try again in a minute.")
        return
    except anthropic.APIStatusError as e:
        await fail(f"AI agent error ({e.status_code}).")
        return
    except anthropic.APIConnectionError:
        await fail("Couldn't reach the AI agent. Try again shortly.")
        return
    except Exception:
        logger.exception("deep investigation failed")
        await fail("The investigation failed unexpectedly. The scan result "
                   "above still stands.")
        return

    # Same rules as every other AI result: the floor applies, the verdict
    # comes from the score, and the advice, report and history follow it.
    opinion = result["opinion"]
    shown = ai.apply_opinion(case.score, opinion)
    case.score = shown["score"]
    case.verdict = shown["verdict"]
    case.confidence = shown["confidence"]
    case.recommendations = advice_for(case.kind, case.verdict, case.findings)
    report = markdown_report(case, reporter=user, ai_summary=opinion["summary"])
    db.update_scan_result(user["id"], case.case_id, case.verdict,
                          case.confidence, case.score)
    await send("investigation_complete", data={
        "score": case.score, "verdict": case.verdict,
        "confidence": case.confidence,
        "summary": opinion["summary"], "actions": opinion["actions"],
        "recommendations": case.recommendations,
        "report_markdown": report,
        "steps": result["steps"],
        "deep_uses_left": max(_DEEP_DAILY_LIMIT - used - 1, 0),
    })
    try:
        await websocket.close()
    except RuntimeError:
        pass


@app.get("/api/stats")
def api_stats() -> dict:
    return db.public_stats()


# --------------------------------------------------------------------------
# Pages
# --------------------------------------------------------------------------

_PAGES = {"/": "index.html", "/login": "auth.html", "/scan": "scan.html",
          "/history": "history.html", "/dashboard": "dashboard.html",
          "/privacy": "privacy.html"}


@app.get("/healthz")
def health() -> dict:
    """Liveness probe for self-hosted deployments.

    Deliberately touches nothing: no database, no session, no outbound
    call. It answers "did this process come up and is it still serving?"
    and nothing else, so a slow threat-intel API or an expired API key can
    never make Docker think the app is dead and restart it mid-scan.
    """
    return {"status": "ok"}


@app.get("/favicon.ico")
def page_favicon() -> FileResponse:
    return FileResponse(STATIC / "favicon.ico", media_type="image/x-icon")


@app.get("/")
def page_index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@app.get("/login")
def page_login() -> FileResponse:
    return FileResponse(STATIC / "auth.html")


@app.get("/scan")
def page_scan() -> FileResponse:
    return FileResponse(STATIC / "scan.html")


@app.get("/history")
def page_history() -> FileResponse:
    return FileResponse(STATIC / "history.html")


@app.get("/privacy")
def page_privacy() -> FileResponse:
    return FileResponse(STATIC / "privacy.html")


@app.get("/dashboard")
def page_dashboard() -> FileResponse:
    return FileResponse(STATIC / "dashboard.html")
