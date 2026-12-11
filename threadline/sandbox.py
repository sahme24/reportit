"""Sandboxed link detonation: open a URL in a throwaway headless browser and
report what the landing page actually does.

Everything here is observation, not judgement-by-keyword. A login form is not
suspicious on its own -- real banks have login forms. What's suspicious is a
credential form somewhere the link didn't claim to go, or served over plain
HTTP, or on a throwaway TLD. The scoring below only fires on those
*combinations*, so a legitimate sign-in page scores zero.

Playwright is an optional dependency: when it isn't installed, `is_available()`
returns False and the scan simply skips this stage.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import os
from contextlib import AsyncExitStack, asynccontextmanager

from .auth import URGENCY_PHRASES
from .models import BAD, INFO, OK, WARN, ChainNode, Finding
from .redirects import PRIVATE, host_problem
from .urlscan import SUSPICIOUS_TLDS, _registered_domain, _safe_urlparse

logger = logging.getLogger(__name__)

_PLAYWRIGHT_AVAILABLE = False
try:
    from playwright.async_api import Error as PlaywrightError
    from playwright.async_api import TimeoutError as PlaywrightTimeout
    from playwright.async_api import async_playwright
    _PLAYWRIGHT_AVAILABLE = True
except ImportError:  # pragma: no cover - depends on the deployment image
    PlaywrightError = PlaywrightTimeout = Exception

# A real browser UA: many phishing kits serve a blank decoy page to anything
# that self-identifies as automation, which would make every scan look clean.
_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

# Required to run Chromium inside a container:
#   --no-sandbox            Chromium's own sandbox needs privileges the
#                           container doesn't have; without this it won't start
#                           at all on Cloud Run.
#   --disable-dev-shm-usage Docker gives /dev/shm 64 MB by default and Chromium
#                           crashes mid-page-load when it runs out. This puts
#                           shared memory on disk instead.
# Dropping our own sandboxing is acceptable here only because the container is
# itself the isolation boundary, and it's discarded after each request.
_LAUNCH_ARGS = ["--no-sandbox", "--disable-dev-shm-usage",
                "--disable-gpu", "--mute-audio"]

# Form fields that mean "this page is collecting credentials or payment data".
_CREDENTIAL_FIELDS = ("password", "passwd", "pwd", "cvv", "cvc", "card",
                      "cardnumber", "ssn", "sin", "socialsecurity", "iban",
                      "routing", "accountnumber", "pin", "otp", "mfa", "2fa")

# Console text that indicates deliberately obfuscated payloads.
_OBFUSCATION_MARKERS = ("eval(", "unescape(", "atob(", "fromcharcode",
                        "document.write(")


# Set REPORTIT_SANDBOX=off to keep the server from ever opening a link.
_ENABLED = os.environ.get("REPORTIT_SANDBOX", "on").lower() not in (
    "off", "0", "false", "no")

# Flipped to False the first time a launch fails because the browser binary
# isn't there (`pip install playwright` installs the bindings, not Chromium).
# Without this every scan would burn the full per-URL timeout re-discovering
# the same missing browser.
_BROWSER_USABLE = True


# Deadlines for the steps of a browser session that have none of their own. A
# renderer starved of memory on a small box stops answering, and calls such as
# closing its context then wait indefinitely, so one stuck link holds the whole
# scan. Measured on the production VM: a batch that normally takes 20s
# occasionally went silent for minutes with nothing in the log.
_START_S = 25          # starting the driver and launching the browser
_CLEANUP_S = 5         # closing a context, the browser, or the driver
_OBSERVE_S = 10        # reading the loaded page
_LINK_GRACE_S = 20     # on top of the page timeout: settle, observe, screenshot


async def _bounded(awaitable, seconds, what):
    """Wait for an awaitable, but give up after `seconds`.

    Returns its result, or None when it timed out or raised. Meant for
    cleanup, where a failure should be logged and walked past rather than
    allowed to hang or abort the scan.
    """
    try:
        return await asyncio.wait_for(awaitable, timeout=seconds)
    except asyncio.TimeoutError:
        logger.warning("%s did not finish within %ss; abandoning it", what, seconds)
    except Exception as e:
        logger.warning("%s failed: %s", what, e)
    return None


async def acquire_within(gate, seconds):
    """Take a slot from an asyncio.Semaphore, waiting at most `seconds`.

    Returns True when a slot was taken (the caller must release it) and False
    when none became free in time. Used to let only one batch of links open
    at a time: two Chromium instances at once do not fit on the production VM.
    """
    if type(gate) is not asyncio.Semaphore:
        raise ValueError("gate must be an asyncio.Semaphore, got " + type(gate).__name__)
    if type(seconds) is not int and type(seconds) is not float:
        raise ValueError("seconds must be a number, got " + repr(seconds))
    if seconds < 0:
        raise ValueError("seconds must not be negative, got " + repr(seconds))
    try:
        await asyncio.wait_for(gate.acquire(), timeout=seconds)
        return True
    except asyncio.TimeoutError:
        return False


def is_available() -> bool:
    """True when detonation can actually run: bindings importable, a browser
    that has launched at least once, and not disabled by config."""
    return _PLAYWRIGHT_AVAILABLE and _ENABLED and _BROWSER_USABLE


def detect_bot_challenge(title: str, body_text: str) -> str:
    """Detect Cloudflare / Turnstile / anti-bot interstitial pages.

    Returns a short reason when the loaded page appears to be an anti-bot
    challenge rather than the real destination, or "" otherwise.
    """
    t = (title or "").lower()
    b = (body_text or "").lower()
    combined = t + "\n" + b

    if "just a moment" in t:
        return "Cloudflare browser check"

    markers = (
        ("attention required! | cloudflare", "Cloudflare interstitial"),
        ("cf-browser-verification", "Cloudflare browser verification"),
        ("verify you are human", "human verification challenge"),
        ("checking your browser", "browser verification challenge"),
        ("ddos-guard", "DDoS-Guard interstitial"),
        ("enable javascript and cookies to continue", "JS/cookie challenge"),
    )
    for phrase, reason in markers:
        if phrase in combined:
            return reason
    if "cloudflare" in combined and "ray id" in combined:
        return "Cloudflare challenge page"
    return ""


def _blank_result() -> dict:
    return {
        "url": "",
        "final_url": "",
        "title": "",
        "screenshot": None,
        "landed_on": "",
        "cross_domain": False,
        "insecure": False,
        "has_password_field": False,
        "credential_fields": [],
        "iframe_count": 0,
        "urgent_text": "",
        "bot_blocked": False,
        "bot_challenge_reason": "",
        "redirects": [],
        "third_party_hosts": [],
        "console_errors": [],
        "observations": [],
        "threat_level": "none",
        "threat_signals": [],
        "blocked_hosts": [],
        "error": "",
    }


def skipped_result(url: str, domain: str, reason: str = "skipped") -> dict:
    """The result for a link that was never opened. It is a real result rather
    than silence, so the person sees "not opened" instead of assuming every
    link in their email was checked.

    reason  "skipped"      ran out of time, or the server was busy
            "unavailable"  the browser itself could not be used
    """
    if type(url) is not str:
        raise ValueError("url must be a str, got " + type(url).__name__)
    if type(domain) is not str:
        raise ValueError("domain must be a str, got " + type(domain).__name__)
    if reason != "skipped" and reason != "unavailable":
        raise ValueError("reason must be 'skipped' or 'unavailable', got " + repr(reason))
    result = _blank_result()
    result["url"] = url
    result["landed_on"] = domain
    result["error"] = reason
    return result


def prioritize(urls: list) -> list:
    """Put links with warning signs ahead of links with none.

    Only a handful of links get opened, and the time budget can cut that
    further. The order links appear in an email says nothing about which one
    is dangerous: the logo, the social icons and the unsubscribe link come
    first, and the phishing link is often the eighth. Worse, an attacker who
    knows only the first five are opened can simply put five harmless links
    in front of it. Flagged links go first; within each group the original
    order is kept, so the result is predictable.
    """
    if type(urls) is not list:
        raise ValueError("urls must be a list, got " + type(urls).__name__)
    flagged = []
    unflagged = []
    for url_info in urls:
        if len(url_info.flags) > 0:
            flagged.append(url_info)
        else:
            unflagged.append(url_info)
    return flagged + unflagged


async def run_with_budget(jobs, concurrency, budget_s, on_done=None):
    """Run async jobs a few at a time, and stop waiting once the budget is spent.

    Without a total limit, N slow links cost N times the per-link timeout, and
    the person watching a phone screen has long since left. A per-link timeout
    bounds one link; this bounds the whole batch.

    jobs        a list of zero-argument async functions
    concurrency how many may run at once
    budget_s    seconds after which unfinished jobs are cancelled
    on_done     optional async function called as on_done(index, value) when a
                job finishes; returning False stops everything

    Returns (finished, skipped, aborted):
      finished  indexes of the jobs that completed, in completion order
      skipped   indexes of jobs cancelled or never started (budget spent, or
                on_done asked to stop)
      aborted   True when on_done asked to stop
    A job that raises is logged and appears in neither list.
    """
    if type(jobs) is not list:
        raise ValueError("jobs must be a list, got " + type(jobs).__name__)
    if type(concurrency) is not int or concurrency < 1:
        raise ValueError("concurrency must be a whole number of at least 1, got "
                         + repr(concurrency))
    if type(budget_s) is not int and type(budget_s) is not float:
        raise ValueError("budget_s must be a number of seconds, got " + repr(budget_s))
    if budget_s <= 0:
        raise ValueError("budget_s must be greater than 0, got " + repr(budget_s))

    loop = asyncio.get_running_loop()
    deadline = loop.time() + budget_s
    limiter = asyncio.Semaphore(concurrency)

    async def guarded(index):
        # The slot is taken inside the task, so a task still waiting for one
        # holds nothing and cancels instantly.
        async with limiter:
            return await jobs[index]()

    index_of = {}
    pending = set()
    for index in range(len(jobs)):
        task = asyncio.ensure_future(guarded(index))
        index_of[task] = index
        pending.add(task)

    finished = []
    aborted = False
    while len(pending) > 0 and not aborted:
        remaining = deadline - loop.time()
        if remaining <= 0:
            break
        done, pending = await asyncio.wait(
            pending, timeout=remaining, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            index = index_of[task]
            if task.exception() is not None:
                logger.warning("job %d failed: %s", index, task.exception())
                continue
            finished.append(index)
            if on_done is not None and not aborted:
                keep_going = await on_done(index, task.result())
                if keep_going is False:
                    aborted = True

    skipped = []
    for task in pending:
        task.cancel()
        skipped.append(index_of[task])
    skipped.sort()
    if len(pending) > 0:
        # Wait for the cancellations to land so each page closes its browser
        # context before the shared browser is shut down underneath it.
        await asyncio.gather(*pending, return_exceptions=True)
    return finished, skipped, aborted


async def _observe_page(page) -> dict:
    """Read the loaded page. Pure observation -- no scoring here."""
    out = {
        "title": "",
        "has_password_field": False,
        "credential_fields": [],
        "iframe_count": 0,
        "urgent_text": "",
        "bot_blocked": False,
        "bot_challenge_reason": "",
    }
    try:
        out["title"] = await page.title()
    except Exception:
        pass

    # Credential inputs: check the type plus the name/placeholder/id, since
    # kits routinely use type="text" with a name of "passwd" to dodge scanners.
    try:
        fields: set[str] = set()
        for handle in await page.query_selector_all("input"):
            attrs = []
            for attr in ("type", "name", "id", "placeholder", "autocomplete"):
                try:
                    value = await handle.get_attribute(attr)
                except Exception:
                    value = None
                if value:
                    attrs.append(value.lower())
            if "password" in attrs:
                out["has_password_field"] = True
                fields.add("password")
            blob = " ".join(attrs).replace("-", "").replace("_", "")
            for name in _CREDENTIAL_FIELDS:
                if name in blob:
                    fields.add(name)
                    if name in ("password", "passwd", "pwd"):
                        out["has_password_field"] = True
        out["credential_fields"] = sorted(fields)
    except Exception as e:
        logger.debug("input inspection failed: %s", e)

    try:
        out["iframe_count"] = len(await page.query_selector_all("iframe"))
    except Exception:
        pass

    # Urgency wording on the landing page itself, using the same phrase list
    # the message-content analyzer already uses.
    body = ""
    try:
        body = (await page.inner_text("body", timeout=5000)).lower()
        hit = next((p for p in URGENCY_PHRASES if p in body), "")
        out["urgent_text"] = hit
    except Exception:
        pass

    challenge = detect_bot_challenge(out["title"], body)
    if challenge:
        out["bot_blocked"] = True
        out["bot_challenge_reason"] = challenge

    return out


def _score(result: dict) -> tuple[int, list[str]]:
    """Turn observations into a score. Only combinations score -- a plain
    credential form on its own domain over HTTPS is worth nothing."""
    score = 0
    signals: list[str] = []
    creds = result["has_password_field"] or bool(result["credential_fields"])
    tld = result["landed_on"].rsplit(".", 1)[-1] if result["landed_on"] else ""
    bad_tld = tld in SUSPICIOUS_TLDS

    if result["cross_domain"]:
        score += 20
        signals.append(
            f"the link silently landed on {result['landed_on']}, a different "
            "registered domain than the one in the message")

    if creds and result["insecure"]:
        score += 35
        signals.append("asks for credentials over an unencrypted http "
                       "connection")
    if creds and result["cross_domain"]:
        score += 30
        signals.append("asks for credentials on a domain the link didn't "
                       "claim to go to")
    if creds and bad_tld:
        score += 30
        signals.append(f"asks for credentials on a high-abuse .{tld} domain")
    if creds and result["urgent_text"]:
        score += 20
        signals.append("pairs a credential form with pressure wording "
                       f'("{result["urgent_text"]}")')
    if creds and result["iframe_count"]:
        score += 15
        signals.append("credential form sits alongside embedded frames, a "
                       "common overlay trick")

    if bad_tld and not creds:
        score += 15
        signals.append(f"landing page sits on a high-abuse .{tld} domain")

    obfuscated = [e for e in result["console_errors"]
                  if any(m in e.lower() for m in _OBFUSCATION_MARKERS)]
    if obfuscated:
        score += 15
        signals.append("landing page runs obfuscated script")

    return score, signals


@asynccontextmanager
async def browser_session():
    """One browser for a whole batch of links.

    Launching a browser per URL costs a few hundred MB each, which OOMs a
    modestly sized container as soon as two links are detonated at once. A
    context per link is cheap and still gives each one its own cookie jar,
    cache and storage, which is the isolation that actually matters here.
    """
    # Started and stopped by hand rather than with `async with`, so the
    # shutdown can be given a deadline: a wedged browser otherwise makes the
    # context manager's exit wait forever and the scan never finishes.
    playwright = await asyncio.wait_for(async_playwright().start(), timeout=_START_S)
    try:
        browser = await playwright.chromium.launch(
            headless=True, args=_LAUNCH_ARGS, timeout=_START_S * 1000)
        try:
            yield browser
        finally:
            await _bounded(browser.close(), _CLEANUP_S, "browser close")
    finally:
        await _bounded(playwright.stop(), _CLEANUP_S, "playwright stop")


async def detonate(url: str, timeout_ms: int = 30000, browser=None) -> dict:
    """Open `url` in a disposable browser context and report what it does.

    Pass `browser` from `browser_session()` to share one browser across a
    batch; without it this launches (and closes) its own.

    Never raises: any failure comes back as a result with `error` set, so one
    dead link can't take a scan down.
    """
    result = _blank_result()
    result["url"] = url
    if not _PLAYWRIGHT_AVAILABLE:
        return result

    origin_domain = _registered_domain(
        (_safe_urlparse(url).hostname or "").lower())

    requests_seen: list[str] = []
    redirects: list[dict] = []
    console_errors: list[str] = []

    # Every request the page makes (the link itself, each redirect, every
    # image and script) is checked before it leaves the browser, and any
    # host that resolves to a private or internal address is refused. The
    # link is attacker-chosen: without this, a scam link to 169.254.169.254
    # (the cloud metadata service) or to a router's admin page would be
    # opened by our browser and its contents screenshotted back to the
    # person scanning. Same rule as redirects.host_problem uses for the
    # plain-HTTP tracer. One DNS lookup per distinct host, cached.
    host_verdicts: dict = {}
    blocked_hosts: list[str] = []

    async def refuse_private_hosts(route):
        host = (_safe_urlparse(route.request.url).hostname or "").lower()
        if host == "":
            # data:, blob: and about: URLs never touch the network.
            await route.continue_()
            return
        if host not in host_verdicts:
            host_verdicts[host] = await asyncio.to_thread(host_problem, host)
        if host_verdicts[host] == PRIVATE:
            if host not in blocked_hosts:
                blocked_hosts.append(host)
            await route.abort("blockedbyclient")
            return
        await route.continue_()

    try:
        async with AsyncExitStack() as stack:
            if browser is None:
                browser = await stack.enter_async_context(browser_session())
            # Service workers are blocked because their requests bypass
            # context.route, which would let a page slip past the guard.
            context = await browser.new_context(
                user_agent=_UA, ignore_https_errors=True,
                viewport={"width": 1280, "height": 800},
                service_workers="block")
            try:
                await context.route("**/*", refuse_private_hosts)
                page = await context.new_page()

                page.on("request", lambda r: requests_seen.append(r.url))
                page.on("response", lambda r: redirects.append({
                    "from": r.request.url,
                    "to": r.headers.get("location", ""),
                    "status": r.status,
                }) if 300 <= r.status < 400 else None)
                page.on("console", lambda m: console_errors.append(m.text)
                        if m.type in ("error", "warning") else None)

                try:
                    await page.goto(url, wait_until="domcontentloaded",
                                    timeout=timeout_ms)
                    # Let client-side redirects and injected forms settle.
                    await asyncio.sleep(2)
                    try:
                        observed = await asyncio.wait_for(
                            _observe_page(page), timeout=_OBSERVE_S)
                    except asyncio.TimeoutError:
                        # A page this unresponsive still gets its screenshot
                        # attempt; it just reports nothing about its forms.
                        logger.warning("reading %s timed out", url)
                        observed = {}
                    result.update(observed)
                    result["final_url"] = page.url

                    try:
                        shot = await page.screenshot(
                            type="jpeg", quality=60, timeout=8000)
                        result["screenshot"] = base64.b64encode(shot).decode()
                    except Exception as e:
                        logger.debug("screenshot failed for %s: %s", url, e)

                except PlaywrightTimeout:
                    result["error"] = "timeout"
                    result["final_url"] = page.url or url
                except PlaywrightError as e:
                    # Unreachable host, DNS failure, cert refusal, etc.
                    result["error"] = str(e).splitlines()[0][:160]
                    if "ERR_BLOCKED_BY_CLIENT" in str(e) and len(blocked_hosts) > 0:
                        # Our own guard stopped the navigation: say so
                        # plainly instead of passing on Chromium's error code.
                        result["error"] = "blocked: the link leads to a private network address"

            finally:
                # Close the CONTEXT only. The browser may be shared with the
                # other links in this batch; closing it here would kill them.
                await _bounded(context.close(), _CLEANUP_S, "context close")
    except Exception as e:  # launch failure, missing browser binary, ...
        global _BROWSER_USABLE
        if "executable doesn't exist" in str(e).lower():
            # No Chromium on this host. Stop trying: otherwise every URL of
            # every later scan pays the same failure again.
            _BROWSER_USABLE = False
            logger.error("sandbox disabled: no Chromium. Run "
                         "`playwright install chromium`.")
        else:
            logger.warning("detonation failed for %s: %s", url, e)
        result["error"] = type(e).__name__
        return result

    final_host = (_safe_urlparse(result["final_url"] or url).hostname or "").lower()
    result["landed_on"] = _registered_domain(final_host)
    result["cross_domain"] = bool(
        result["landed_on"] and origin_domain
        and result["landed_on"] != origin_domain)
    result["insecure"] = (result["final_url"] or url).lower().startswith("http://")
    result["redirects"] = redirects[:10]
    result["blocked_hosts"] = blocked_hosts[:10]
    result["console_errors"] = [e[:200] for e in console_errors[:5]]
    result["third_party_hosts"] = sorted({
        h for h in ((_safe_urlparse(r).hostname or "").lower()
                    for r in requests_seen)
        if h and _registered_domain(h) != result["landed_on"]})[:15]

    # Plain-language observations, shown whether or not anything scored.
    obs = []
    if result["credential_fields"]:
        obs.append("collects " + ", ".join(result["credential_fields"][:4]))
    if result["cross_domain"]:
        obs.append(f"redirected to {result['landed_on']}")
    if result["iframe_count"]:
        obs.append(f"{result['iframe_count']} embedded frame(s)")
    if result["third_party_hosts"]:
        obs.append(f"{len(result['third_party_hosts'])} third-party host(s)")
    result["observations"] = obs

    if result["error"] == "timeout":
        result["threat_signals"] = ["page never finished loading within "
                                    f"{timeout_ms // 1000}s"]
        result["threat_level"] = "none"
        return result
    if result["error"]:
        return result

    score, signals = _score(result)
    result["threat_signals"] = signals
    result["threat_level"] = ("malicious" if score >= 55
                              else "suspicious" if score >= 25 else "none")
    if result.get("bot_blocked") and result["threat_level"] == "none":
        result["threat_level"] = "unverified"
        msg = "blocked by anti-bot challenge (landing page contents unverified)"
        if msg not in result["observations"]:
            result["observations"].append(msg)
        if msg not in result["threat_signals"]:
            result["threat_signals"].append(msg)
    return result


async def detonate_bounded(url: str, timeout_ms: int = 30000, browser=None) -> dict:
    """detonate() with a hard ceiling on the whole link.

    The page timeout only covers loading. Everything after it (settling,
    reading the page, the screenshot, closing the context) has its own limit
    now, but this is the backstop: whatever goes wrong inside, one link
    cannot hold the batch for longer than its page timeout plus a grace
    period, and it comes back as an ordinary result with an error.
    """
    limit = timeout_ms / 1000 + _LINK_GRACE_S
    try:
        return await asyncio.wait_for(
            detonate(url, timeout_ms=timeout_ms, browser=browser), timeout=limit)
    except asyncio.TimeoutError:
        logger.warning("%s ran past its %.0fs ceiling and was cut off", url, limit)
        result = _blank_result()
        result["url"] = url
        result["error"] = "timeout"
        return result


# Back-compat alias for the original name.
sandbox_analyze_url = detonate


_LEVEL_RANK = {"malicious": 3, "suspicious": 2, "unverified": 1, "none": 0}


def _clip(text: str, limit: int) -> str:
    # Chain captions are one short mono line under each step.
    if len(text) <= limit:
        return text
    return text[:limit - 1] + "…"


def chain_after_detonation(chain: list, results: list) -> list:
    """The attack chain, with its Redirect and Landing Page steps rewritten
    from what the sandbox actually saw.

    The chain is built before any link is opened, so those two steps could
    only ever say "not traced" and "not visited", even on a scan that had
    just followed the link and screenshotted where it landed. Every other
    step is returned unchanged.

    The step shown is the worst page that loaded: if one of three links is a
    credential trap, that is the one the chain should describe.
    """
    if type(chain) is not list:
        raise ValueError("chain must be a list, got " + type(chain).__name__)
    if type(results) is not list:
        raise ValueError("results must be a list, got " + type(results).__name__)

    worst = None
    any_failed = False
    for res in results:
        if type(res) is not dict:
            raise ValueError("each result must be a dict, got " + type(res).__name__)
        error = res.get("error", "")
        if error:
            # "skipped" and "unavailable" mean the link was never tried;
            # anything else means it was tried and the page didn't load.
            if error != "skipped" and error != "unavailable":
                any_failed = True
            continue
        if worst is None:
            worst = res
            continue
        rank = _LEVEL_RANK.get(res.get("threat_level", "none"), 0)
        worst_rank = _LEVEL_RANK.get(worst.get("threat_level", "none"), 0)
        if rank > worst_rank:
            worst = res

    updated = []
    for node in chain:
        if node.label == "Redirect":
            updated.append(_redirect_node(worst))
        elif node.label == "Landing Page":
            updated.append(_landing_node(node, worst, any_failed))
        else:
            updated.append(node)
    return updated


def _redirect_node(worst: dict | None) -> ChainNode:
    if worst is None:
        return ChainNode("Redirect", "not followed", INFO)
    level = worst.get("threat_level", "none")
    if worst.get("cross_domain"):
        # Leaving the original site is normal for tracked newsletter links,
        # so it is only coloured when the page it led to was itself flagged.
        sev = INFO
        if level == "malicious":
            sev = BAD
        elif level == "suspicious":
            sev = WARN
        return ChainNode("Redirect", _clip("to " + worst.get("landed_on", ""), 22), sev)
    if worst.get("redirects"):
        return ChainNode("Redirect", "same site", OK)
    return ChainNode("Redirect", "none", OK)


def _landing_node(before: ChainNode, worst: dict | None, any_failed: bool) -> ChainNode:
    if worst is None:
        # Nothing loaded. A "suspected phish" worked out from the link itself
        # is still the best information there is, so it stays.
        if before.severity == BAD:
            return before
        if any_failed:
            return ChainNode("Landing Page", "couldn't load", INFO)
        return ChainNode("Landing Page", "not opened", INFO)
    level = worst.get("threat_level", "none")
    if level == "malicious":
        return ChainNode("Landing Page", "credential trap", BAD)
    if level == "suspicious":
        return ChainNode("Landing Page", "suspicious page", WARN)
    if level == "unverified":
        if before.severity == BAD:
            return before
        return ChainNode("Landing Page", "bot-blocked", INFO)
    return ChainNode("Landing Page", "nothing flagged", OK)


def sandbox_finding(result: dict, url: str) -> Finding | None:
    """A Finding for a detonated link, or None when nothing notable happened."""
    signals = result.get("threat_signals") or []
    level = result.get("threat_level", "none")

    if level == "malicious":
        return Finding(BAD, f"Landing page is a credential trap: {result['landed_on']}",
                       f"Opened {url} in a sandbox: " + "; ".join(signals) + ".",
                       weight=30, category="sandbox")
    if level == "suspicious":
        return Finding(WARN, f"Landing page behaved suspiciously: {result['landed_on']}",
                       f"Opened {url} in a sandbox: " + "; ".join(signals) + ".",
                       weight=15, category="sandbox")
    if level == "unverified":
        reason = result.get("bot_challenge_reason") or "anti-bot challenge"
        return Finding(INFO, f"Landing page blocked inspection: {result['landed_on']}",
                       f"Opened {url} in a sandbox, but {reason} prevented "
                       "inspecting the destination page.", category="sandbox")
    return None
