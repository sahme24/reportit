"""API smoke tests, run against a temp database, no network calls."""

import contextlib
import os
import tempfile

os.environ["THREADLINE_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")

from fastapi.testclient import TestClient  # noqa: E402

import app as app_module  # noqa: E402
from threadline import db  # noqa: E402

client = TestClient(app_module.app)


_next_user = iter(range(10_000))


def _signed_in_client() -> TestClient:
    """Fresh account per call so AI-quota tests can't leak usage into each
    other via a shared user, the way they would with one fixed email."""
    n = next(_next_user)
    user = db.upsert_google_user(f"tester{n}@example.com", "Tester", f"sub-{n}")
    token = db.create_session(user["id"])
    c = TestClient(app_module.app)
    c.cookies.set("__session", token)
    return c


def test_public_pages_render():
    for path in ("/", "/login", "/scan"):
        r = client.get(path)
        assert r.status_code == 200, path


def test_favicon_ico_serves():
    r = client.get("/favicon.ico")
    assert r.status_code == 200
    assert "icon" in r.headers.get("content-type", "").lower()


def _clear_anon_state():
    with db._connect() as conn:
        conn.execute("DELETE FROM anon_uses")
        conn.execute("DELETE FROM feedback")


def test_anonymous_guest_scan_runs_deterministically_and_rate_limits(monkeypatch):
    _clear_anon_state()
    import threadline.scanner as scanner_module

    monkeypatch.setattr(scanner_module, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "analyze_case",
                        lambda case: (_ for _ in ()).throw(AssertionError("guest scan must not call AI")))
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)

    async def _no_sandbox(*a, **kw):
        raise AssertionError("guest scan must not open links in sandbox")
    monkeypatch.setattr(app_module.sandbox, "detonate", _no_sandbox)

    before_scans = db.public_stats()["scans"]
    before_anon = db.public_stats()["anon_scans"]
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")

    # Guest scan #1 (POST, offline=False tests that guest tier suppresses AI & sandbox online too)
    r1 = client.post("/api/scan", json={"raw": raw, "offline": False})
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["tier"] == "anonymous"
    assert d1["verdict"] == "MALICIOUS"
    assert d1["anon_scans_left"] == app_module._ANON_DAILY_LIMIT - 1
    assert db.public_stats()["scans"] == before_scans
    assert db.public_stats()["anon_scans"] == before_anon + 1

    # Guest scan #2 (WebSocket)
    with client.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": raw, "offline": False})
        events = _drain_ws(ws)
    assert events[-1]["type"] == "scan_complete"
    assert events[-1]["data"]["tier"] == "anonymous"
    assert events[-1]["data"]["anon_scans_left"] == 0

    # Guest scan #3 hits the IP daily limit and prompts sign-in.
    r3 = client.post("/api/scan", json={"raw": raw, "offline": False})
    assert r3.status_code == 429
    assert r3.json()["detail"]["needs_auth"] is True

    with client.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": raw, "offline": False})
        msg = ws.receive_json()
    assert msg["type"] == "error"
    assert msg["needs_auth"] is True


def test_trust_proxy_uses_rightmost_xff_against_spoofing(monkeypatch):
    _clear_anon_state()
    monkeypatch.setenv("REPORTIT_TRUST_PROXY", "on")
    raw = (app_module.SAMPLES / "clean-notification.eml").read_text(encoding="utf-8")
    for idx in range(app_module._ANON_DAILY_LIMIT):
        r = client.post(
            "/api/scan",
            json={"raw": raw, "offline": True},
            headers={"X-Forwarded-For": f"198.51.100.{idx + 1}, 203.0.113.9"},
        )
        assert r.status_code == 200
    blocked = client.post(
        "/api/scan",
        json={"raw": raw, "offline": True},
        headers={"X-Forwarded-For": "198.51.100.99, 203.0.113.9"},
    )
    assert blocked.status_code == 429


def test_skip_obvious_sets_ai_skipped_without_spending_quota(monkeypatch):
    c = _signed_in_client()
    import threadline.scanner as scanner_module

    monkeypatch.setattr(scanner_module, "reputation_findings", lambda *a, **kw: [])
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "analyze_case",
                        lambda case: (_ for _ in ()).throw(AssertionError("skip_obvious should skip AI")))
    monkeypatch.setenv("REPORTIT_AI_SKIP_OBVIOUS", "on")

    raw = (app_module.SAMPLES / "clean-notification.eml").read_text(encoding="utf-8")
    r = c.post("/api/scan", json={"raw": raw, "offline": False})
    assert r.status_code == 200
    data = r.json()
    assert data.get("ai_skipped") is True
    assert "ai_opinion" not in data
    assert c.get("/api/my/stats").json()["ai_uses_left"] == app_module._AI_DAILY_LIMIT


def test_private_endpoints_still_require_auth():
    assert client.get("/api/history").status_code == 401
    assert client.get("/api/my/stats").status_code == 401
    assert client.post("/api/explain", json={"case": {}}).status_code == 401


def test_scan_roundtrip_and_history():
    c = _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    r = c.post("/api/scan", json={"raw": raw, "offline": True})
    assert r.status_code == 200
    case = r.json()
    assert case["verdict"] == "MALICIOUS"
    assert case["recommendations"] and case["report_markdown"]

    history = c.get("/api/history").json()["scans"]
    assert history and history[0]["case_id"] == case["case_id"]


def test_repeat_offender_only_flags_prior_bad_verdicts():
    """A sender/domain scanned before is only a warning sign if those
    prior scans were themselves MALICIOUS/SUSPICIOUS -- not just for
    having appeared before, which would penalize any real, high-volume
    sender (a bank, a delivery service, a government agency) more the
    more of its legitimate mail gets scanned.

    Domains are made unique per call so this test doesn't collide with
    scan history left behind by other tests sharing the same database.
    """
    n = next(_next_user)
    malicious_raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(
        encoding="utf-8").replace("0ffice365-secure.com", f"evil{n}.example")
    clean_raw = (app_module.SAMPLES / "clean-notification.eml").read_text(
        encoding="utf-8").replace("github.com", f"clean{n}.example")

    def titles(case):
        return {f["title"] for f in case["findings"]}

    case1 = _signed_in_client().post(
        "/api/scan", json={"raw": malicious_raw, "offline": True}).json()
    assert "Repeat offender" not in titles(case1)

    case2 = _signed_in_client().post(
        "/api/scan", json={"raw": malicious_raw, "offline": True}).json()
    assert "Repeat offender" in titles(case2)

    case3 = _signed_in_client().post(
        "/api/scan", json={"raw": clean_raw, "offline": True}).json()
    assert "Repeat offender" not in titles(case3)

    case4 = _signed_in_client().post(
        "/api/scan", json={"raw": clean_raw, "offline": True}).json()
    assert "Repeat offender" not in titles(case4)
    assert "Known sender" in titles(case4)


def test_ai_score_replaces_heuristic_score(monkeypatch):
    """There's one result, not two: the AI's 0-100 score becomes the
    case's score, the verdict is derived from it, and the advice list is
    recomputed to match, not a second opinion shown next to a conflicting
    top-level badge."""
    c = _signed_in_client()
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "analyze_case", lambda case: {
        "risk_score": 30, "confidence": "HIGH",
        "summary": "stub", "actions": ["check it yourself"]})

    # This sample is heuristically clean (score 0); the mocked AI sees more.
    raw = (app_module.SAMPLES / "clean-notification.eml").read_text(encoding="utf-8")
    r = c.post("/api/scan", json={"raw": raw})
    assert r.status_code == 200
    case = r.json()

    assert case["score"] == 30
    assert case["verdict"] == "SUSPICIOUS"
    assert case["confidence"] == "HIGH"
    # The AI-side payload carries explanation only, not a rival verdict.
    assert "verdict" not in case["ai_opinion"]
    assert case["ai_opinion"]["summary"] == "stub"
    # Advice matches the FINAL verdict, and the report says it too.
    assert case["recommendations"]
    assert "SUSPICIOUS" in case["report_markdown"]


def test_ai_cannot_talk_a_phish_down_to_clean(monkeypatch):
    """The message text now reaches the model, and a phishing email can
    contain text telling an AI it's safe. However the AI is persuaded, it
    may only pull the score MAX_REDUCTION points below the heuristics, so
    a message the checks scored 100 stays MALICIOUS."""
    c = _signed_in_client()
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "analyze_case", lambda case: {
        "risk_score": 2, "confidence": "HIGH",
        "summary": "stub", "actions": []})

    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    case = c.post("/api/scan", json={"raw": raw}).json()

    assert case["score"] == 100 - app_module.ai.MAX_REDUCTION
    assert case["verdict"] == "MALICIOUS"
    # Overruled by the floor, so the shown number isn't one it stood behind.
    assert case["confidence"] == "LOW"


def test_scan_quota_enforced(monkeypatch):
    """There's one scan action (heuristics + AI together), not a separate
    'unlimited scans, limited AI' split -- the daily cap gates the scan
    itself once AI is configured."""
    c = _signed_in_client()
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "analyze_case", lambda case: {
        "risk_score": 90, "confidence": "HIGH",
        "summary": "stub", "actions": []})

    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    allowed = [c.post("/api/scan", json={"raw": raw})
               for _ in range(app_module._AI_DAILY_LIMIT)]
    assert all(r.status_code == 200 for r in allowed)
    assert all(r.json()["verdict"] == "MALICIOUS" for r in allowed)
    assert allowed[-1].json()["uses_left"] == 0

    blocked = c.post("/api/scan", json={"raw": raw})
    assert blocked.status_code == 429
    detail = blocked.json()["detail"]
    # Rolling 24h window: the response tells the client when a slot frees up.
    assert detail["refresh_at"] is not None

    # Offline mode never touches the AI, so it stays unmetered even once
    # the daily quota is spent.
    offline = c.post("/api/scan", json={"raw": raw, "offline": True})
    assert offline.status_code == 200


def test_explain_retry_does_not_spend_quota(monkeypatch):
    """/api/explain retries the AI portion of an already-scanned case; it
    must not re-check or consume the scan quota, since that's spent once
    when the scan itself runs. It does, however, require that a scan
    actually happened: with no recorded AI use there's nothing to retry,
    and an ungated endpoint would be a free side door to the AI."""
    c = _signed_in_client()
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.ai, "analyze_case", lambda case: {
        "risk_score": 90, "confidence": "HIGH",
        "summary": "stub", "actions": []})

    # No scan yet -> nothing to retry.
    early = {"case": {"verdict": "MALICIOUS", "score": 80}}
    assert c.post("/api/explain", json=early).status_code == 400

    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    scanned = c.post("/api/scan", json={"raw": raw})
    assert scanned.status_code == 200
    payload = {"case": scanned.json()}

    # Retries after a real scan are unmetered, even past the daily limit.
    responses = [c.post("/api/explain", json=payload)
                 for _ in range(app_module._AI_DAILY_LIMIT + 2)]
    assert all(r.status_code == 200 for r in responses)
    assert all("uses_left" not in r.json() for r in responses)


def test_explain_retry_updates_the_report_and_history(monkeypatch):
    # Before the fix a retry changed only the badge: the report a person
    # downloads to send to their bank still said the old score, with no AI
    # summary, and Case History disagreed with the screen.
    c = _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    scanned = c.post("/api/scan", json={"raw": raw, "offline": True}).json()

    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.db, "ai_usage", lambda user_id: (1, None))
    monkeypatch.setattr(app_module.ai, "analyze_case", lambda case: {
        "risk_score": 97, "confidence": "HIGH",
        "summary": "Retry summary text", "actions": ["Delete it"]})
    r = c.post("/api/explain", json={"case": scanned})

    assert r.status_code == 200
    body = r.json()
    assert body["score"] == 97
    assert "97/100" in body["report_markdown"]
    assert "Retry summary text" in body["report_markdown"]
    assert len(body["recommendations"]) > 0
    newest = c.get("/api/history").json()["scans"][0]
    assert newest["score"] == 97


def test_explain_rejects_a_malformed_case(monkeypatch):
    # A case missing its findings can't produce a report. That is the
    # caller's mistake, so it must be a 400 about the case and must not
    # spend an AI call or blame the AI with a 502.
    c = _signed_in_client()
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: True)
    monkeypatch.setattr(app_module.db, "ai_usage", lambda user_id: (1, None))
    calls = []
    monkeypatch.setattr(app_module.ai, "analyze_case", lambda case: calls.append(case))
    r = c.post("/api/explain", json={"case": {"verdict": "MALICIOUS", "score": 80}})
    assert r.status_code == 400
    assert calls == []


def test_personal_dashboard_stats():
    c = _signed_in_client()
    s = c.get("/api/my/stats").json()
    assert {"scans", "malicious", "suspicious", "clean",
            "ai_uses_left", "ai_limit", "recent", "instance"} <= s.keys()
    assert {"scans", "users", "threats"} <= s["instance"].keys()


def test_public_stats_expose_threats():
    s = client.get("/api/stats").json()
    assert "threats" in s and s["threats"] >= 0


# ------------------------------------------------------------- security

def test_security_headers_on_every_response():
    r = client.get("/")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"


def test_api_responses_are_never_cacheable():
    # Behind a CDN, a cached per-user API response served to the wrong
    # person is a cross-user data leak. Every /api/ response must opt out.
    for path in ("/api/me", "/api/stats", "/api/config"):
        assert client.get(path).headers["Cache-Control"] == "no-store", path


def test_pages_and_static_files_revalidate():
    # With no Cache-Control a browser guesses how long to keep a file, so
    # after a deploy a returning visitor could get the new HTML with the old
    # stylesheet and a broken layout. no-cache makes it check first.
    for path in ("/", "/static/theme.css", "/static/shared.js"):
        assert client.get(path).headers["Cache-Control"] == "no-cache", path


def test_oversized_scan_rejected():
    c = _signed_in_client()
    r = c.post("/api/scan", json={"raw": "x" * 2_000_000, "offline": True})
    assert r.status_code == 413


def test_history_is_isolated_between_users():
    """User B must never see user A's cases: every history/stats query is
    scoped to the session's own user id."""
    a, b = _signed_in_client(), _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    case = a.post("/api/scan", json={"raw": raw, "offline": True}).json()

    a_ids = {s["case_id"] for s in a.get("/api/history").json()["scans"]}
    b_ids = {s["case_id"] for s in b.get("/api/history").json()["scans"]}
    assert case["case_id"] in a_ids
    assert case["case_id"] not in b_ids
    assert b.get("/api/my/stats").json()["scans"] == 0


# ------------------------------------------------- streaming scan (websocket)

@contextlib.asynccontextmanager
async def _fake_browser():
    """Stands in for a real Chromium so detonation paths can be exercised
    on a machine with no browser installed."""
    yield object()


def _drain_ws(ws) -> list[dict]:
    """Collect every event up to and including the terminal one."""
    events = []
    while True:
        msg = ws.receive_json()
        events.append(msg)
        if msg["type"] in ("scan_complete", "error"):
            return events


def test_ws_scan_streams_stages_then_the_same_case_as_post():
    """The streaming endpoint is the POST endpoint with progress events in
    front of it: the stages must arrive in order and the final case must
    match what /api/scan produces for the same message."""
    c = _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")

    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": raw, "offline": True})
        events = _drain_ws(ws)

    kinds = [e["type"] for e in events]
    assert kinds[-1] == "scan_complete"
    # The progress callback fires from a worker thread; if it were dropped
    # (e.g. an un-awaited coroutine) these stages would simply never arrive.
    for stage in ("parse_started", "urls_extracted",
                  "reputation_check_started", "reputation_check_completed"):
        assert stage in kinds, f"missing {stage}: {kinds}"
    assert kinds.index("parse_started") < kinds.index("urls_extracted")
    assert kinds.index("urls_extracted") < kinds.index("reputation_check_started")

    urls_event = events[kinds.index("urls_extracted")]["data"]
    assert urls_event["count"] >= 1
    assert urls_event["urls"][0]["domain"]

    case = events[-1]["data"]
    expected = _signed_in_client().post(
        "/api/scan", json={"raw": raw, "offline": True}).json()
    assert case["verdict"] == expected["verdict"] == "MALICIOUS"
    assert case["score"] == expected["score"]
    assert case["report_markdown"]

    # ...and it landed in history, same as a POST scan would.
    assert any(s["case_id"] == case["case_id"]
               for s in c.get("/api/history").json()["scans"])


def test_ws_scan_skips_sandbox_when_playwright_is_missing(monkeypatch):
    """Playwright is an optional dependency: with no browser installed the
    scan must still finish rather than erroring or hanging on that stage."""
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: False)
    c = _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")

    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": raw, "offline": False})
        events = _drain_ws(ws)

    kinds = [e["type"] for e in events]
    assert kinds[-1] == "scan_complete"
    assert "sandbox_starting" not in kinds
    assert "sandbox" not in events[-1]["data"]


def test_ws_scan_offline_never_opens_links(monkeypatch):
    """Offline mode is a promise that nothing leaves this machine, so it must
    suppress detonation even when a browser IS available."""
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)

    async def _boom(*a, **kw):
        raise AssertionError("offline scan attempted to open a link")
    monkeypatch.setattr(app_module.sandbox, "detonate", _boom)

    c = _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": raw, "offline": True})
        events = _drain_ws(ws)
    assert events[-1]["type"] == "scan_complete"


def test_ws_scan_detonation_findings_change_the_verdict(monkeypatch):
    """A sandbox hit has to actually move the case: its finding is added and
    the score/verdict recomputed, not left at the pre-sandbox value."""
    # This checks the heuristic recompute, so the AI is switched off. With a
    # real API key on the machine it would otherwise review this made-up
    # case (a GitHub link "landing" on evil.example), rightly doubt it, and
    # the result would vary run to run.
    monkeypatch.setattr(app_module.ai, "is_configured", lambda: False)
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)
    monkeypatch.setattr(app_module.sandbox, "browser_session", _fake_browser)

    async def _fake(url, timeout_ms=0, browser=None):
        return {"url": url, "landed_on": "evil.example", "title": "Sign in",
                "threat_level": "malicious", "screenshot": None, "error": "",
                "threat_signals": ["asks for credentials on a domain the link "
                                   "didn't claim to go to"],
                "observations": ["collects password"]}
    monkeypatch.setattr(app_module.sandbox, "detonate", _fake)

    c = _signed_in_client()
    raw = (app_module.SAMPLES / "clean-notification.eml").read_text(encoding="utf-8")
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": raw, "offline": False})
        events = _drain_ws(ws)

    kinds = [e["type"] for e in events]
    assert "sandbox_starting" in kinds
    assert "sandbox_url_result" in kinds

    case = events[-1]["data"]
    assert any(f["category"] == "sandbox" for f in case["findings"])
    assert case["verdict"] in ("SUSPICIOUS", "MALICIOUS")
    # Screenshots are streamed for display but must not bloat the stored case.
    assert all("screenshot" not in entry for entry in case["sandbox"])


def test_post_scan_also_detonates_links(monkeypatch):
    """Firebase Hosting doesn't forward websocket upgrades, so for anyone on
    the public domain the POST endpoint is the only path that runs. Gating
    detonation on the transport would make the sandbox unreachable for real
    users, so /api/scan has to detonate too."""
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)
    monkeypatch.setattr(app_module.sandbox, "browser_session", _fake_browser)

    async def _fake(url, timeout_ms=0, browser=None):
        return {"url": url, "landed_on": "evil.example", "title": "Sign in",
                "threat_level": "malicious", "error": "",
                "screenshot": "Zm9v", "observations": ["collects password"],
                "threat_signals": ["asks for credentials on a domain the link "
                                   "didn't claim to go to"]}
    monkeypatch.setattr(app_module.sandbox, "detonate", _fake)

    c = _signed_in_client()
    raw = (app_module.SAMPLES / "clean-notification.eml").read_text(encoding="utf-8")
    case = c.post("/api/scan", json={"raw": raw, "offline": False}).json()

    assert any(f["category"] == "sandbox" for f in case["findings"])
    assert case["verdict"] in ("SUSPICIOUS", "MALICIOUS")
    assert case["sandbox"] and "screenshot" not in case["sandbox"][0]
    # Screenshots ride alongside for display rather than inside the case.
    assert case["sandbox_screenshots"][0]["screenshot"] == "Zm9v"


def test_post_scan_offline_never_opens_links(monkeypatch):
    monkeypatch.setattr(app_module.sandbox, "is_available", lambda: True)
    monkeypatch.setattr(app_module.sandbox, "browser_session", _fake_browser)

    async def _boom(*a, **kw):
        raise AssertionError("offline scan attempted to open a link")
    monkeypatch.setattr(app_module.sandbox, "detonate", _boom)

    c = _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    r = c.post("/api/scan", json={"raw": raw, "offline": True})
    assert r.status_code == 200
    assert "sandbox" not in r.json()


def test_ws_scan_rejects_oversized_input():
    c = _signed_in_client()
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": "x" * 2_000_000, "offline": True})
        msg = ws.receive_json()
    assert msg["type"] == "error"
    assert "too large" in msg["message"]


def test_scan_rejects_an_unknown_kind():
    # "fax" used to be scanned silently as an email, so a client bug would
    # get a confident verdict for the wrong kind of message instead of an
    # error that names the field.
    c = _signed_in_client()
    r = c.post("/api/scan", json={"raw": "hi", "kind": "fax", "offline": True})
    assert r.status_code == 422


def test_ws_scan_rejects_non_text_input():
    # The socket reads raw JSON with no model in front of it. A number in
    # "raw" crashed the handler on .strip() and dropped the connection with
    # no message; the user must get a readable error instead.
    c = _signed_in_client()
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": 12345, "offline": True})
        msg = ws.receive_json()
    assert msg["type"] == "error"
    assert "text" in msg["message"]


def test_ws_scan_rejects_an_unknown_kind():
    # Same rule as the POST endpoint, so the two transports can't disagree
    # about what counts as a valid scan.
    c = _signed_in_client()
    with c.websocket_connect("/ws/scan") as ws:
        ws.send_json({"raw": "hi", "kind": "fax", "offline": True})
        msg = ws.receive_json()
    assert msg["type"] == "error"


def test_ws_investigate_requires_auth():
    # The agent spends real money per run; an anonymous socket must be
    # closed before it can ask for anything.
    from starlette.websockets import WebSocketDisconnect
    closed_with = None
    try:
        with client.websocket_connect("/ws/investigate") as ws:
            ws.receive_json()
    except WebSocketDisconnect as e:
        closed_with = e.code
    assert closed_with == 1008


def test_ws_investigate_rejects_a_malformed_case():
    # A case the server can't rebuild would give a report that says nothing
    # was found. It must be refused before any AI call is made.
    c = _signed_in_client()
    with c.websocket_connect("/ws/investigate") as ws:
        ws.send_json({"case": {"score": 50}})
        msg = ws.receive_json()
    assert msg["type"] == "error"
    assert "Malformed case" in msg["message"]


def test_ws_investigate_enforces_its_own_daily_allowance():
    # Deep investigations cost several scans' worth each, so they have a
    # separate, smaller allowance. Once it's used, the next request is
    # refused with the time a slot frees up, without running the agent.
    c = _signed_in_client()
    raw = (app_module.SAMPLES / "phish-0ffice365.eml").read_text(encoding="utf-8")
    case = c.post("/api/scan", json={"raw": raw, "offline": True}).json()
    user_id = c.get("/api/me").json()["user"]["id"]
    for _ in range(app_module._DEEP_DAILY_LIMIT):
        db.record_deep_use(user_id)

    had_key = os.environ.get("REPORTIT_AGENT_API_KEY")
    os.environ["REPORTIT_AGENT_API_KEY"] = "test-key-never-used"
    try:
        with c.websocket_connect("/ws/investigate") as ws:
            ws.send_json({"case": case})
            msg = ws.receive_json()
    finally:
        if had_key is None:
            del os.environ["REPORTIT_AGENT_API_KEY"]
        else:
            os.environ["REPORTIT_AGENT_API_KEY"] = had_key
    assert msg["type"] == "quota"
    assert msg["refresh_at"] is not None


def test_config_says_whether_deep_investigation_is_available():
    # The page hides the button when the agent isn't set up, so the flag
    # and the allowance have to be in the public config.
    cfg = client.get("/api/config").json()
    assert "deep" in cfg
    assert cfg["deep_daily_limit"] == app_module._DEEP_DAILY_LIMIT
    assert cfg["anon_daily_limit"] == app_module._ANON_DAILY_LIMIT


def test_feedback_endpoint_records_without_storing_body_and_rate_limits():
    _clear_anon_state()
    before_fb = db.public_stats()["feedback"]
    r = client.post("/api/feedback", json={
        "case_id": "ABC123", "verdict": "MALICIOUS", "kind": "sms",
        "rating": "wrong", "note": "Legitimate bank alert",
    })
    assert r.status_code == 200
    assert r.json() == {"ok": True}
    assert db.public_stats()["feedback"] == before_fb + 1

    bad = client.post("/api/feedback", json={
        "case_id": "ABC123", "verdict": "BOGUS", "kind": "sms",
        "rating": "wrong", "note": "",
    })
    assert bad.status_code == 400

    bad_id = client.post("/api/feedback", json={
        "case_id": "../bad id!", "verdict": "MALICIOUS", "kind": "sms",
        "rating": "wrong", "note": "",
    })
    assert bad_id.status_code == 400

    for _ in range(app_module._FEEDBACK_DAILY_LIMIT - 1):
        assert client.post("/api/feedback", json={
            "case_id": "ABC123", "verdict": "SUSPICIOUS", "kind": "email",
            "rating": "accurate", "note": "",
        }).status_code == 200
    limited = client.post("/api/feedback", json={
        "case_id": "ABC123", "verdict": "SUSPICIOUS", "kind": "email",
        "rating": "accurate", "note": "",
    })
    assert limited.status_code == 429


def test_expired_sessions_are_purged():
    n = next(_next_user)
    user = db.upsert_google_user(f"purge{n}@example.com", "Purge", f"sub-p{n}")
    token = db.create_session(user["id"])
    with db._connect() as conn:
        conn.execute("UPDATE sessions SET expires_at = '2000-01-01T00:00:00'"
                     " WHERE token = ?", (token,))
    db.purge_stale()
    assert db.user_for_session(token) is None
    with db._connect() as conn:
        row = conn.execute("SELECT 1 FROM sessions WHERE token = ?",
                           (token,)).fetchone()
    assert row is None


def test_healthz_is_open_and_touches_nothing():
    # Docker restarts the container when this check fails, so it must depend
    # on nothing that can break independently of the process being alive: no
    # session, no database, no outbound API. If it ever starts requiring
    # auth or a DB read, a bad API key or a locked database would look like
    # a dead app and trigger a restart loop mid-scan.
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_healthz_is_exempt_from_the_canonical_host_redirect():
    # The health check is called from inside the container as
    # http://localhost:8080/healthz. Every other path 307s to the canonical
    # domain, and if /healthz did too the probe would be testing DNS, TLS
    # and the reverse proxy instead of the process, and would fail on a
    # brand-new VM before the certificate exists.
    original = app_module._CANONICAL_HOST
    app_module._CANONICAL_HOST = "catphish.example.com"
    try:
        health = client.get("/healthz", follow_redirects=False)
        other = client.get("/login", follow_redirects=False)
    finally:
        app_module._CANONICAL_HOST = original
    assert health.status_code == 200
    assert other.status_code == 307


_MINI_PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def test_scan_image_ocr_guest_and_validation(monkeypatch):
    _clear_anon_state()
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    monkeypatch.setattr(
        app_module.ocr,
        "extract_text",
        lambda raw: "CRA: Your tax refund is ready. Verify urgently at https://cra-refund-pay.top/login",
    )

    # Non-multipart rejected
    r_bad_ct = client.post("/api/scan/image", content=b"hi", headers={"Content-Type": "text/plain"})
    assert r_bad_ct.status_code == 415

    # Non-image MIME rejected
    r_txt = client.post(
        "/api/scan/image",
        files={"file": ("note.txt", b"hello", "text/plain")},
    )
    assert r_txt.status_code == 415

    # Fake image MIME with bad magic bytes rejected
    r_fake = client.post(
        "/api/scan/image",
        files={"file": ("fake.png", b"not actually a png", "image/png")},
    )
    assert r_fake.status_code == 415

    # Missing file field rejected
    r_missing = client.post(
        "/api/scan/image",
        files={"other": ("x.png", _MINI_PNG, "image/png")},
    )
    assert r_missing.status_code == 422

    # Oversized payload rejected before OCR
    r_big = client.post(
        "/api/scan/image",
        files={"file": ("huge.png", _MINI_PNG + b"0" * (5 * 1024 * 1024 + 100), "image/png")},
    )
    assert r_big.status_code == 413

    # OCR unavailable returns 503 and does NOT consume guest quota
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: False)
    r_no_ocr = client.post(
        "/api/scan/image",
        files={"file": ("sms.png", _MINI_PNG, "image/png")},
        data={"offline": "true"},
    )
    assert r_no_ocr.status_code == 503

    # Valid guest screenshot scans run deterministically and count against guest quota
    monkeypatch.setattr(app_module.ocr, "is_available", lambda: True)
    r1 = client.post(
        "/api/scan/image",
        files={"file": ("sms.png", _MINI_PNG, "image/png")},
        data={"sender": "+18735550193", "offline": "true"},
    )
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["kind"] == "sms"
    assert d1["tier"] == "anonymous"
    assert d1["verdict"] in ("MALICIOUS", "SUSPICIOUS")
    assert d1["anon_scans_left"] == app_module._ANON_DAILY_LIMIT - 1

    # Second scan succeeds, third hits 429 needs_auth
    r2 = client.post(
        "/api/scan/image",
        files={"file": ("sms.png", _MINI_PNG, "image/png")},
        data={"offline": "true"},
    )
    assert r2.status_code == 200
    assert r2.json()["anon_scans_left"] == 0

    r3 = client.post(
        "/api/scan/image",
        files={"file": ("sms.png", _MINI_PNG, "image/png")},
        data={"offline": "true"},
    )
    assert r3.status_code == 429
    assert r3.json()["detail"]["needs_auth"] is True

    # Signed-in empty OCR text returns 422
    monkeypatch.setattr(app_module.ocr, "extract_text", lambda raw: "   ")
    c = _signed_in_client()
    r_empty = c.post(
        "/api/scan/image",
        files={"file": ("blank.png", _MINI_PNG, "image/png")},
        data={"offline": "true"},
    )
    assert r_empty.status_code == 422
