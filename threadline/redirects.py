"""Follow a link's redirects one hop at a time, without a browser.

A phishing link almost never points straight at the phishing page. It goes
through a shortener, a "tracking" hop or a compromised site first, so the
domain in the message is not the domain that asks for your password. The
sandbox (sandbox.py) also follows redirects, but it needs Chromium, which
the production VM can barely hold. This module does the same job with
plain HTTP requests: a few kilobytes of memory per link instead of
hundreds of megabytes, and it records every hop, which the browser hides.

It also catches the two redirects that are not HTTP redirects at all: a
<meta http-equiv="refresh"> tag and a script that sets window.location.
Phishing kits use both because some link scanners only follow 3xx codes.

SAFETY: this fetches URLs chosen by whoever wrote the message. Before
every hop the hostname is resolved and refused if ANY address it resolves
to is not a public internet address. Without that, a link to
http://169.254.169.254/ (the Azure metadata service) or http://localhost
would make the server request its own internals on the attacker's behalf.
Known gap: the address is checked, then `requests` resolves the name again
to connect, so a hostile DNS server could answer differently the second
time (DNS rebinding). Closing that needs connecting to the checked IP
directly; the hop limit, short timeouts and GET-only requests keep the
damage of that narrow case small.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import time
from urllib.parse import urljoin, urlparse

import requests

from .models import INFO, WARN, Finding
from .urlscan import SHORTENERS, _registered_domain, analyze_url

# How many links per message get traced. Matches the sandbox's default
# link count, so the two stages look at the same links.
MAX_URLS = 5

# Defaults for one trace. Eight redirects is far more than any legitimate
# link uses (one or two is normal); anything past that is either a loop or
# deliberate obfuscation, and either way the answer is already "suspicious".
DEFAULT_MAX_HOPS = 8
# Per request, and for the whole chain. The budget is what bounds a scan:
# eight slow hops at four seconds each would otherwise be half a minute.
DEFAULT_TIMEOUT_S = 4.0
DEFAULT_BUDGET_S = 8.0

# Only this much of an HTML page is read when looking for a meta refresh
# or a script redirect. Both sit near the top of a redirect page; reading
# a whole page would let a hostile server stream megabytes at us.
_PAGE_BYTES = 65536

_REDIRECT_CODES = (301, 302, 303, 307, 308)

# A normal desktop browser's user agent. Phishing kits commonly serve a
# harmless page to anything that looks like a bot, which would hide the
# very redirect we are trying to see.
_HEADERS = {
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

_META_TAG = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
_META_REFRESH = re.compile(r"http-equiv\s*=\s*[\"']?\s*refresh", re.IGNORECASE)
_META_URL = re.compile(r"content\s*=\s*[\"']?\s*\d*\s*;?\s*url\s*=\s*[\"']?([^\"'>\s]+)",
                       re.IGNORECASE)
_SCRIPT_ASSIGN = re.compile(
    r"(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*[\"']([^\"']+)[\"']")
_SCRIPT_CALL = re.compile(r"location\.(?:replace|assign)\(\s*[\"']([^\"']+)[\"']")


# The reasons host_problem() can give. Named so the tracer can tell "this
# host is off limits" (a safety stop) apart from "this host doesn't exist"
# (an ordinary dead link) without comparing free text.
NO_RESOLVE = "the domain does not resolve"
MALFORMED = "the domain name is malformed"
PRIVATE = "it points to a private or internal network address"


# Title of the cross-domain finding. Named because app.py looks for it:
# when the sandbox also saw the same link land somewhere else, the sandbox
# score already counts that, and this finding's weight is dropped to zero
# so one piece of evidence isn't scored twice.
CROSS_DOMAIN_TITLE = "Link redirects to a different site"


def same_evidence_as_sandbox(finding: Finding, domain: str) -> bool:
    """True if `finding` is this module's cross-domain finding for a link
    on `domain`. Used to stop it double-counting with the sandbox."""
    if type(finding) is not Finding:
        raise ValueError("finding must be a Finding")
    if type(domain) is not str or domain == "":
        raise ValueError("domain must be a non-empty string")
    if finding.title != CROSS_DOMAIN_TITLE:
        return False
    return finding.detail.startswith("The link says %s " % domain)


def is_enabled() -> bool:
    """REPORTIT_REDIRECTS=off turns tracing off without a code change, the
    same switch style as REPORTIT_SANDBOX."""
    value = os.environ.get("REPORTIT_REDIRECTS", "on").strip().lower()
    return value != "off"


def host_problem(host: str) -> str:
    """Why this host must not be fetched, or "" if it is safe to fetch.

    Returns a reason rather than True/False because the reason ends up in
    the trace, and "points to a private address" is worth showing the user:
    a public link that resolves to a private address is itself odd.
    """
    if type(host) is not str or host == "":
        raise ValueError("host must be a non-empty string")
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return NO_RESOLVE
    except UnicodeError:
        return MALFORMED
    if len(infos) == 0:
        return NO_RESOLVE
    for info in infos:
        address = info[4][0]
        # IPv6 link-local addresses can carry a zone suffix ("fe80::1%eth0")
        # that ipaddress refuses to parse; the part before % is the address.
        percent = address.find("%")
        if percent != -1:
            address = address[:percent]
        ip = ipaddress.ip_address(address)
        # is_global is False for private, loopback, link-local (which is
        # where cloud metadata services live), carrier-grade NAT, reserved
        # and documentation ranges: everything that isn't the open internet.
        if not ip.is_global:
            return PRIVATE
    return ""


def _is_web_url(url: str) -> bool:
    scheme = urlparse(url).scheme.lower()
    return scheme == "http" or scheme == "https"


def page_redirect(html: str, base_url: str) -> tuple[str, str]:
    """Find a redirect written into a page rather than sent as a header.

    Returns (kind, absolute_url) where kind is "meta" or "script", or
    ("", "") when the page doesn't redirect. A meta refresh wins over a
    script because it fires without JavaScript, so it is what every
    visitor gets.
    """
    if type(html) is not str:
        raise ValueError("html must be a string")
    if type(base_url) is not str or not _is_web_url(base_url):
        raise ValueError("base_url must be an http(s) URL")

    for tag in _META_TAG.findall(html):
        if _META_REFRESH.search(tag):
            found = _META_URL.search(tag)
            if found:
                return "meta", urljoin(base_url, found.group(1))

    found = _SCRIPT_ASSIGN.search(html)
    if found is None:
        found = _SCRIPT_CALL.search(html)
    if found:
        return "script", urljoin(base_url, found.group(1))
    return "", ""


def _read_start_of_page(response) -> str:
    """Up to _PAGE_BYTES of the body, decoded leniently."""
    chunks = []
    total = 0
    for chunk in response.iter_content(chunk_size=8192):
        chunks.append(chunk)
        total = total + len(chunk)
        if total >= _PAGE_BYTES:
            break
    raw = b"".join(chunks)[:_PAGE_BYTES]
    encoding = response.encoding
    if not encoding:
        encoding = "utf-8"
    try:
        return raw.decode(encoding, errors="replace")
    except LookupError:
        # An unknown charset name in the header; fall back rather than fail.
        return raw.decode("utf-8", errors="replace")


def trace_redirects(url: str, max_hops: int = DEFAULT_MAX_HOPS,
                    timeout_s: float = DEFAULT_TIMEOUT_S,
                    budget_s: float = DEFAULT_BUDGET_S) -> dict:
    """Follow `url` hop by hop and return the whole chain.

    The returned dict:
      start_url     the URL given
      final_url     the last URL actually reached (the landing page)
      hops          one entry per URL visited, in order:
                    {"url", "status", "kind", "next"}
                    status is the HTTP code (None if the request failed);
                    kind says how this hop sent us on: "http" (3xx),
                    "meta", "script", or "" for the landing page
      redirects     how many times we were sent somewhere else
      stopped       why it ended: "landed", "too_many_hops", "loop",
                    "blocked", "timeout", "error" or "not_web"
      error         a human-readable reason when stopped isn't "landed"
      cross_domain  True if the landing page is on a different registered
                    domain from the one in the message
    """
    if type(url) is not str or not _is_web_url(url):
        raise ValueError("url must be an http:// or https:// URL")
    if type(max_hops) is not int or max_hops < 1:
        raise ValueError("max_hops must be a positive integer")
    for name, value in (("timeout_s", timeout_s), ("budget_s", budget_s)):
        if type(value) is not int and type(value) is not float:
            raise ValueError(name + " must be a number")
        if value <= 0:
            raise ValueError(name + " must be greater than zero")

    hops = []
    seen = set()
    current = url
    stopped = "too_many_hops"
    error = "gave up after %d redirects" % max_hops
    deadline = time.monotonic() + budget_s
    session = requests.Session()

    try:
        # max_hops redirects means max_hops + 1 pages: the start plus one
        # per redirect followed.
        for _step in range(max_hops + 1):
            if current in seen:
                stopped = "loop"
                error = "the chain loops back to a page it already visited"
                break
            seen.add(current)

            host = urlparse(current).hostname or ""
            if host == "":
                stopped = "error"
                error = "a hop has no hostname"
                break
            problem = host_problem(host)
            if problem != "":
                hops.append({"url": current, "status": None, "kind": "", "next": ""})
                if problem == PRIVATE:
                    stopped = "blocked"
                else:
                    stopped = "error"
                error = "not followed: " + problem
                break

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                stopped = "timeout"
                error = "ran out of time after %d redirects" % len(hops)
                break

            try:
                response = session.get(current, headers=_HEADERS, allow_redirects=False,
                                       timeout=min(timeout_s, remaining), stream=True)
            except requests.RequestException as exc:
                hops.append({"url": current, "status": None, "kind": "", "next": ""})
                stopped = "error"
                error = "request failed: " + type(exc).__name__
                break

            status = response.status_code
            kind = ""
            next_url = ""
            try:
                location = response.headers.get("Location", "")
                if status in _REDIRECT_CODES and location != "":
                    kind = "http"
                    next_url = urljoin(current, location)
                elif status == 200:
                    content_type = response.headers.get("Content-Type", "").lower()
                    if "html" in content_type:
                        html = _read_start_of_page(response)
                        kind, next_url = page_redirect(html, current)
            except requests.RequestException:
                # The headers arrived but the body didn't; treat this page
                # as where the chain landed rather than losing the hop.
                kind = ""
                next_url = ""
            finally:
                response.close()

            hops.append({"url": current, "status": status, "kind": kind, "next": next_url})

            if next_url == "":
                stopped = "landed"
                error = ""
                break
            if not _is_web_url(next_url):
                # mailto:, tel:, intent:, javascript: ... nothing to fetch.
                stopped = "not_web"
                error = "the last hop points to a non-web address"
                break
            current = next_url
    finally:
        session.close()

    final_url = url
    if len(hops) > 0:
        final_url = hops[-1]["url"]

    redirects = 0
    for hop in hops:
        if hop["next"] != "":
            redirects = redirects + 1

    start_domain = _registered_domain((urlparse(url).hostname or "").lower())
    final_domain = _registered_domain((urlparse(final_url).hostname or "").lower())

    return {
        "start_url": url,
        "final_url": final_url,
        "hops": hops,
        "redirects": redirects,
        "stopped": stopped,
        "error": error,
        "cross_domain": start_domain != final_domain,
    }


def redirect_findings(trace: dict) -> list[Finding]:
    """Turn a trace into findings for the case.

    Silent when nothing redirected: one finding per link saying "no
    redirects" would bury the findings that matter. Weights are modest
    because a redirect on its own is normal (newsletters track clicks);
    what scores is where the chain ends up and how it got there.
    """
    if type(trace) is not dict:
        raise ValueError("trace must be the dict returned by trace_redirects")
    for key in ("start_url", "final_url", "hops", "redirects", "stopped", "cross_domain"):
        if key not in trace:
            raise ValueError("trace is missing '" + key + "'")

    findings = []
    start_host = (urlparse(trace["start_url"]).hostname or "").lower()
    final_host = (urlparse(trace["final_url"]).hostname or "").lower()
    start_domain = _registered_domain(start_host)
    final_domain = _registered_domain(final_host)

    if trace["stopped"] == "blocked" and trace["redirects"] > 0:
        # A public link that forwards into a private address is an attack
        # on whoever follows it (or on us), not a normal redirect.
        findings.append(Finding(
            WARN, "Redirect into a private network",
            "%s forwards to %s, an address on a private or internal "
            "network. It was not opened." % (start_domain, final_host),
            weight=15, category="url"))

    if trace["redirects"] == 0:
        return findings

    hop_word = "redirect"
    if trace["redirects"] != 1:
        hop_word = "redirects"

    if trace["cross_domain"]:
        if start_domain in SHORTENERS:
            # The shortener is already flagged by the URL heuristics. Here
            # the useful thing is simply revealing where it goes.
            findings.append(Finding(
                INFO, "Shortened link revealed",
                "%s leads to %s after %d %s." % (start_domain, final_domain,
                                                 trace["redirects"], hop_word),
                category="url"))
        else:
            # Context, not risk. Almost every marketing email wraps its links
            # in a click tracker on another domain (a clean Uber Eats promo
            # was scored SUSPICIOUS for exactly this), so the hop itself adds
            # nothing. Risk comes from WHERE it lands: a suspicious landing
            # site is scored just below, and a newly registered landing
            # domain is scored by the reputation stage.
            findings.append(Finding(
                INFO, CROSS_DOMAIN_TITLE,
                "The link says %s but sends you through %d %s to %s. That "
                "alone is normal for newsletters that track clicks; what "
                "matters is the site it lands on." % (
                    start_domain, trace["redirects"], hop_word, final_domain),
                weight=0, category="url"))

        # The landing page gets the same offline heuristics as a link in
        # the message would: a lookalike or a .top domain is just as bad
        # when it's hidden behind a redirect. Only when the domain changed,
        # since an unchanged domain was already checked as the original link.
        landed = analyze_url(trace["final_url"])
        # Plain http on its own is left out: plenty of old, harmless sites
        # still serve it, and calling them "suspicious" for that alone
        # would teach people to ignore this finding.
        serious = []
        for flag in landed.flags:
            if flag != "unencrypted http link":
                serious.append(flag)
        if len(serious) > 0:
            # 20, up from 15, because this finding now carries the risk the
            # cross-domain hop used to share: a hidden lookalike is as bad as
            # a visible one (scanner gives a flagged link 10-20).
            findings.append(Finding(
                WARN, "Redirect lands on a suspicious site",
                "%s: %s." % (final_domain, "; ".join(serious)),
                weight=20, category="url"))

    hidden_kinds = []
    for hop in trace["hops"]:
        if hop["kind"] == "meta" and "a meta refresh tag" not in hidden_kinds:
            hidden_kinds.append("a meta refresh tag")
        if hop["kind"] == "script" and "a script" not in hidden_kinds:
            hidden_kinds.append("a script")
    if len(hidden_kinds) > 0:
        findings.append(Finding(
            WARN, "Redirect hidden in page code",
            "A page in the chain forwards you with %s instead of a normal "
            "redirect, a common way to get past link scanners." % " and ".join(hidden_kinds),
            weight=10, category="url"))

    if trace["redirects"] >= 4:
        # Context only. Ad and email trackers chain three or four hops
        # (tracker, then campaign link, then http -> https, then www), so
        # length alone can't separate a promo from a scam. The landing site
        # decides that.
        findings.append(Finding(
            INFO, "Long redirect chain",
            "The link bounces through %d redirects before landing. Common "
            "with ad and email click trackers; judge it by where it lands."
            % trace["redirects"],
            weight=0, category="url"))

    return findings


def landing_domain(trace: dict) -> str:
    """The registered domain a trace landed on, when it differs from the
    domain the link started on. Empty string otherwise (no redirect off the
    site, or the chain never reached a page).

    The reputation stage looks up this domain's age: a promo that lands on
    a 15-year-old site and a parcel scam that lands on a 3-day-old one look
    identical hop by hop, and age is what tells them apart.
    """
    if type(trace) is not dict:
        raise ValueError("trace must be the dict returned by trace_redirects")
    for key in ("final_url", "stopped", "cross_domain"):
        if key not in trace:
            raise ValueError("trace is missing '" + key + "'")
    if trace["cross_domain"] is not True:
        return ""
    if trace["stopped"] != "landed":
        return ""
    host = (urlparse(trace["final_url"]).hostname or "").lower()
    return _registered_domain(host)


def trace_url(url: str) -> dict | None:
    """Trace one link taken from a message, or None if it isn't a web link.

    Like findings_for_url, a mailto: or tel: link is skipped rather than
    raised, because one odd link in untrusted message text must not fail
    the whole scan.
    """
    if type(url) is not str:
        raise ValueError("url must be a string")
    if not _is_web_url(url):
        return None
    return trace_redirects(url)


def findings_for_url(url: str) -> list[Finding]:
    """Trace one link from a message and return its findings.

    Links come out of untrusted message text, so one that isn't a plain
    http(s) URL is skipped here (it has nothing to follow) rather than
    raised: a single odd link must not fail the whole scan. Bad *arguments*
    from code still raise in trace_redirects itself.
    """
    if type(url) is not str:
        raise ValueError("url must be a string")
    if not _is_web_url(url):
        return []
    return redirect_findings(trace_redirects(url))
