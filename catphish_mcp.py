"""CatPhish's checks as MCP tools, for an AI agent running on your own machine.

This is how CatPhish gets an "agent" without putting one on the website.
An agent such as OpenCode (on your own subscription) starts this file
over stdio, and can then call the same checks the website runs, one at a
time and in whatever order its reasoning calls for:

    scan_message    the full CatPhish investigation of an email or text
    check_link      offline lookalike / bad-TLD / shortener heuristics
    trace_link      follow a link's redirects hop by hop (no browser)
    domain_age      how many days ago a domain was registered (RDAP)
    open_in_sandbox open a link in headless Chromium, screenshot included

Why not run the agent on the website: a personal coding-plan subscription
is for your own use, the server would need your login, and the VM has no
memory to spare. Run locally, it's just you using your own tools.

Privacy note for whoever runs this: trace_link and open_in_sandbox
contact the scammer's server FROM YOUR MACHINE, which tells them your IP
address and that the message was read. scan_message with offline=True
and check_link never touch the network.

Start it by hand to check it loads:  python catphish_mcp.py
(it then waits silently for an MCP client on stdin; Ctrl+C to stop).
"""

from __future__ import annotations

import base64
import os
import tempfile
import time

from mcp.server.fastmcp import FastMCP

from threadline import redirects, reputation, sandbox
from threadline.scanner import scan
from threadline.sms import scan_sms
from threadline.urlscan import analyze_url

# Generous for any real message, but stops a pasted mailbox export from
# tying the parser up. The same ceiling the website uses.
_MAX_RAW_CHARS = 1_500_000

# Screenshots are written here, so the agent gets a file path it can open
# instead of half a megabyte of base64 in its context.
_SHOT_DIR = os.path.join(tempfile.gettempdir(), "catphish-shots")


def scan_message(raw: str, kind: str = "email", sender: str = "",
                 offline: bool = False) -> dict:
    """Run CatPhish's full investigation on one message and return the case.

    raw: for an email, the ORIGINAL SOURCE (headers + body, e.g. Gmail's
      "Show original"); for a text, just the message text.
    kind: "email" or "sms".
    sender: for a text, the number or address it came from (optional).
    offline: True runs only the built-in checks with no network at all.

    Returns verdict, score (0-100), confidence, findings (each with
    severity, title, detail, weight), the extracted links, header
    authentication results, and recommendations. When online, findings
    include domain age, threat-intel lookups (if keys are set) and where
    each link redirects. It does NOT open links in a browser: call
    open_in_sandbox for the links that matter.
    """
    if type(raw) is not str or raw.strip() == "":
        raise ValueError("raw must be the message text, and not empty")
    if len(raw) > _MAX_RAW_CHARS:
        raise ValueError("message is over 1.5 MB; paste the headers and visible body only")
    if kind != "email" and kind != "sms":
        raise ValueError('kind must be "email" or "sms"')
    if type(sender) is not str:
        raise ValueError("sender must be a string")
    if type(offline) is not bool:
        raise ValueError("offline must be true or false")

    if kind == "sms":
        case = scan_sms(raw, sender=sender, offline=offline)
    else:
        case = scan(raw, offline=offline)
    return case.to_dict()


def check_link(url: str) -> dict:
    """Offline heuristics for one link: no network, instant.

    Flags lookalike brand domains (paypa1.com, rn-for-m swaps, punycode),
    high-abuse TLDs, URL shorteners, raw IP addresses, '@' tricks, deep
    subdomain nesting and plain http. Returns the registered domain, a
    defanged copy safe to show people, and the list of flags.
    """
    if type(url) is not str or url.strip() == "":
        raise ValueError("url must be a non-empty string")
    info = analyze_url(url.strip())
    return {"url": info.url, "domain": info.domain,
            "defanged": info.defanged, "flags": info.flags}


def trace_link(url: str) -> dict:
    """Follow a link's redirects hop by hop with plain HTTP (no browser).

    Records every hop (HTTP 3xx, meta refresh and script redirects),
    where it finally lands, and whether that is a different site from the
    one in the message. Private and internal addresses are never
    contacted. Also returns the findings CatPhish would add for the chain.
    Contacts the link's server from this machine.
    """
    if type(url) is not str or url.strip() == "":
        raise ValueError("url must be a non-empty string")
    trace = redirects.trace_redirects(url.strip())
    found = []
    for f in redirects.redirect_findings(trace):
        found.append({"severity": f.severity, "title": f.title,
                      "detail": f.detail, "weight": f.weight})
    trace["findings"] = found
    return trace


def domain_age(domain: str) -> dict:
    """How long ago a domain was registered, from the public RDAP registry.

    Phishing domains are usually days old; a bank's domain is decades old.
    age_days is null when the registry has no answer (unknown TLD, a
    lookup failure, or a domain that doesn't exist).
    """
    if type(domain) is not str or domain.strip() == "" or "/" in domain:
        raise ValueError("domain must be a bare domain like example.com, not a URL")
    clean = domain.strip().lower()
    return {"domain": clean, "age_days": reputation.domain_age_days(clean)}


async def open_in_sandbox(url: str) -> dict:
    """Open a link in a throwaway headless Chromium and report what it does.

    Returns where it landed, the page title, any password/card fields,
    redirects seen, third-party hosts, a threat level with reasons, and
    screenshot_path: a JPEG of the page on disk that you can open to SEE
    it. Requests to private or internal addresses are blocked.
    Contacts the link's server from this machine. Takes up to ~30s.
    """
    if type(url) is not str or url.strip() == "":
        raise ValueError("url must be a non-empty string")
    if not sandbox.is_available():
        raise ValueError("Chromium isn't installed: run `playwright install chromium`")

    result = await sandbox.detonate_bounded(url.strip(), timeout_ms=20000)

    # Swap the base64 screenshot for a file path: a path costs the agent a
    # few tokens, the image itself would cost thousands.
    shot = result.pop("screenshot", None)
    result["screenshot_path"] = None
    if shot:
        os.makedirs(_SHOT_DIR, exist_ok=True)
        name = "shot-%d.jpg" % int(time.time() * 1000)
        path = os.path.join(_SHOT_DIR, name)
        with open(path, "wb") as handle:
            handle.write(base64.b64decode(shot))
        result["screenshot_path"] = path
    return result


def build_server() -> FastMCP:
    """The MCP server with every tool registered.

    Tools are added with add_tool() rather than the @mcp.tool() decorator
    so each one stays a plain function you can also import and call
    directly (and test) without an MCP client.
    """
    server = FastMCP("catphish")
    server.add_tool(scan_message)
    server.add_tool(check_link)
    server.add_tool(trace_link)
    server.add_tool(domain_age)
    server.add_tool(open_in_sandbox)
    return server


if __name__ == "__main__":
    build_server().run()
