"""Tests for threadline/redirects.py.

No mocking: the pure parts (page parsing, turning a trace into findings)
get hand-built input, and the safety checks run for real against
addresses that need no internet (localhost, the cloud metadata IP, and
the reserved .invalid domain, which never resolves anywhere).
"""

import http.server
import os
import threading

from threadline import redirects
from threadline.models import INFO, WARN


def make_trace(start, final, hops, stopped="landed", cross_domain=True):
    # Builds the same dict shape trace_redirects returns, so the findings
    # logic can be tested without any network.
    count = 0
    for hop in hops:
        if hop["next"] != "":
            count = count + 1
    return {"start_url": start, "final_url": final, "hops": hops,
            "redirects": count, "stopped": stopped, "error": "",
            "cross_domain": cross_domain}


def hop(url, kind, next_url, status=302):
    return {"url": url, "status": status, "kind": kind, "next": next_url}


def raises_value_error(func, *args, **kwargs):
    # Same check as the try/except blocks in test_sandbox.py, written once:
    # True only if calling func with these arguments raises ValueError.
    try:
        func(*args, **kwargs)
    except ValueError:
        return True
    return False


def titles(findings):
    names = []
    for f in findings:
        names.append(f.title)
    return names


# ----------------------------------------------------------- page_redirect

def test_meta_refresh_is_found():
    # Phishing kits use a meta refresh precisely because some scanners only
    # follow 3xx headers; missing it would let the real destination hide.
    html = '<html><head><meta http-equiv="refresh" content="0; url=https://evil.example/login"></head></html>'
    assert redirects.page_redirect(html, "https://start.example/") == ("meta", "https://evil.example/login")


def test_meta_refresh_with_attributes_in_either_order():
    # Attribute order is the author's choice; a parser that only accepts
    # http-equiv first is trivially dodged by swapping them.
    html = "<meta content='3;URL=/next' http-equiv='Refresh'>"
    assert redirects.page_redirect(html, "https://start.example/a/b") == ("meta", "https://start.example/next")


def test_script_location_redirect_is_found():
    # window.location is the other common hidden redirect, and relative
    # targets must resolve against the page they came from.
    html = "<script>window.location.href = '/pay';</script>"
    assert redirects.page_redirect(html, "https://start.example/x") == ("script", "https://start.example/pay")


def test_location_replace_is_found():
    # location.replace() also erases the hop from the back button, which is
    # exactly why scam pages favour it.
    html = '<script>location.replace("https://other.example/")</script>'
    assert redirects.page_redirect(html, "https://start.example/") == ("script", "https://other.example/")


def test_meta_refresh_wins_over_script():
    # A meta refresh fires even with JavaScript off, so it is what every
    # visitor actually gets; reporting the script target instead would
    # name the wrong landing page.
    html = ('<meta http-equiv="refresh" content="0;url=https://meta.example/">'
            '<script>location.href="https://script.example/"</script>')
    assert redirects.page_redirect(html, "https://start.example/")[0] == "meta"


def test_ordinary_page_has_no_redirect():
    # Most pages don't redirect; a false positive here would invent hops.
    html = "<html><body><a href='https://elsewhere.example'>link</a></body></html>"
    assert redirects.page_redirect(html, "https://start.example/") == ("", "")


def test_page_redirect_rejects_bad_input():
    # Passing bytes or a non-web base URL is a programming mistake, and
    # urljoin would quietly produce nonsense from it rather than failing.
    assert raises_value_error(redirects.page_redirect, b"<html>", "https://start.example/")
    assert raises_value_error(redirects.page_redirect, "<html>", "ftp://start.example/")


# ------------------------------------------------------------ host safety

def test_localhost_is_refused():
    # The server fetching http://localhost on an attacker's behalf would
    # expose internal services; this is the core safety rule.
    assert redirects.host_problem("localhost") == redirects.PRIVATE


def test_cloud_metadata_address_is_refused():
    # 169.254.169.254 is where Azure (and other clouds) hand out machine
    # credentials. A link pointing there must never be fetched.
    assert redirects.host_problem("169.254.169.254") == redirects.PRIVATE


def test_private_lan_address_is_refused():
    # 10.x, 172.16-31.x and 192.168.x are other machines on the private
    # network the server sits on.
    assert redirects.host_problem("10.0.0.5") == redirects.PRIVATE
    assert redirects.host_problem("192.168.1.1") == redirects.PRIVATE


def test_unresolvable_domain_is_reported_as_such():
    # A dead link is an ordinary outcome, not a safety stop, so it gets its
    # own reason and must not be confused with PRIVATE.
    assert redirects.host_problem("no-such-host.invalid") == redirects.NO_RESOLVE


def test_host_problem_rejects_empty_and_wrong_type():
    # An empty or non-string host can only come from a bug upstream, and
    # getaddrinfo("") would resolve to the local machine.
    assert raises_value_error(redirects.host_problem, "")
    assert raises_value_error(redirects.host_problem, None)


def test_private_server_is_never_contacted():
    # The strongest form of the safety rule: a real server listening on
    # localhost must receive zero requests, proving the check happens
    # BEFORE any connection rather than after.
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = "http://127.0.0.1:%d/secret" % server.server_address[1]
        trace = redirects.trace_redirects(url)
    finally:
        server.shutdown()
        server.server_close()
    assert hits == []
    assert trace["stopped"] == "blocked"


# ---------------------------------------------------------- trace_redirects

def test_dead_link_stops_with_error_not_crash():
    # A link that no longer resolves is common in old scams; the trace must
    # end cleanly so the rest of the scan still runs.
    trace = redirects.trace_redirects("https://no-such-host.invalid/path")
    assert trace["stopped"] == "error"
    assert trace["redirects"] == 0
    assert trace["final_url"] == "https://no-such-host.invalid/path"


def test_trace_rejects_non_web_urls():
    # mailto:, file: and javascript: links have nothing to follow, and
    # file: in particular must never be handed to an HTTP client.
    for bad in ["mailto:a@b.com", "file:///etc/passwd", "javascript:alert(1)", "", None]:
        assert raises_value_error(redirects.trace_redirects, bad), "accepted " + repr(bad)


def test_trace_rejects_bad_limits():
    # Zero or negative limits would make the loop never run (silently
    # reporting "too many hops") or the budget already expired.
    url = "https://example.com"
    assert raises_value_error(redirects.trace_redirects, url, max_hops=0)
    assert raises_value_error(redirects.trace_redirects, url, max_hops=2.5)
    assert raises_value_error(redirects.trace_redirects, url, timeout_s=0)
    assert raises_value_error(redirects.trace_redirects, url, budget_s=-1)
    assert raises_value_error(redirects.trace_redirects, url, budget_s="8")


# --------------------------------------------------------- redirect_findings

def test_no_redirect_means_no_findings():
    # One "no redirects" line per link would bury the findings that matter.
    trace = make_trace("https://shop.example/", "https://shop.example/",
                       [hop("https://shop.example/", "", "", status=200)], cross_domain=False)
    assert redirects.redirect_findings(trace) == []


def test_cross_domain_redirect_is_flagged():
    # The headline signal: the message names one site and the link lands on
    # another. That is exactly what a parcel-fee scam does.
    trace = make_trace("https://parcelpost-redeliver.top/p/1", "https://pay-parcelpost.top/checkout", [
        hop("https://parcelpost-redeliver.top/p/1", "http", "https://pay-parcelpost.top/checkout"),
        hop("https://pay-parcelpost.top/checkout", "", "", status=200),
    ])
    found = redirects.redirect_findings(trace)
    assert "Link redirects to a different site" in titles(found)
    # .top on the landing page is flagged too, so a bad TLD can't hide
    # behind a redirect.
    assert "Redirect lands on a suspicious site" in titles(found)


def test_same_site_redirect_is_not_flagged():
    # http -> https on the same site is what nearly every real link does;
    # flagging it would make every scan look suspicious.
    trace = make_trace("http://example.com/", "https://www.example.com/", [
        hop("http://example.com/", "http", "https://www.example.com/"),
        hop("https://www.example.com/", "", "", status=200),
    ], cross_domain=False)
    assert redirects.redirect_findings(trace) == []


def test_shortener_is_revealed_not_double_scored():
    # bit.ly is already scored by the URL heuristics; the redirect stage
    # should say where it goes (INFO) rather than score it a second time.
    trace = make_trace("https://bit.ly/abc", "https://example.org/page", [
        hop("https://bit.ly/abc", "http", "https://example.org/page"),
        hop("https://example.org/page", "", "", status=200),
    ])
    found = redirects.redirect_findings(trace)
    assert titles(found) == ["Shortened link revealed"]
    assert found[0].severity == INFO
    assert found[0].weight == 0


def test_plain_http_landing_is_not_called_suspicious():
    # Plenty of harmless old sites are still http-only; on its own that
    # must not produce "lands on a suspicious site".
    trace = make_trace("https://bit.ly/abc", "http://old-blog.example.org/post", [
        hop("https://bit.ly/abc", "http", "http://old-blog.example.org/post"),
        hop("http://old-blog.example.org/post", "", "", status=200),
    ])
    assert "Redirect lands on a suspicious site" not in titles(redirects.redirect_findings(trace))


def test_hidden_redirect_is_flagged():
    # A meta refresh in the chain is deliberate evasion, worth its own
    # finding even when the domain doesn't change.
    trace = make_trace("https://a.example/", "https://a.example/next", [
        hop("https://a.example/", "meta", "https://a.example/next", status=200),
        hop("https://a.example/next", "", "", status=200),
    ], cross_domain=False)
    found = redirects.redirect_findings(trace)
    assert titles(found) == ["Redirect hidden in page code"]
    assert "meta refresh" in found[0].detail


def test_long_chain_is_flagged():
    # Four or more bounces is obfuscation; real links need one or two.
    hops = []
    for n in range(4):
        hops.append(hop("https://a.example/%d" % n, "http", "https://a.example/%d" % (n + 1)))
    hops.append(hop("https://a.example/4", "", "", status=200))
    trace = make_trace("https://a.example/0", "https://a.example/4", hops, cross_domain=False)
    assert "Long redirect chain" in titles(redirects.redirect_findings(trace))


def test_redirect_into_private_network_is_flagged():
    # A public link forwarding to an internal address is an attack on
    # whoever follows it; the tracer refused it, and the case should say so.
    trace = make_trace("https://evil.example/", "http://169.254.169.254/", [
        hop("https://evil.example/", "http", "http://169.254.169.254/"),
        hop("http://169.254.169.254/", "", "", status=None),
    ], stopped="blocked")
    found = redirects.redirect_findings(trace)
    assert "Redirect into a private network" in titles(found)
    assert found[0].severity == WARN


def test_findings_reject_malformed_trace():
    # A dict missing keys means a caller built it by hand wrongly; failing
    # loudly beats reporting "no redirects" for a link never traced.
    assert raises_value_error(redirects.redirect_findings, {"start_url": "https://a.example/"})
    assert raises_value_error(redirects.redirect_findings, "not a trace")


def test_findings_for_url_skips_non_web_links():
    # Links come from untrusted message text; a mailto: link in a message
    # is normal and must not fail the scan.
    assert redirects.findings_for_url("mailto:help@example.com") == []


def test_switch_turns_tracing_off():
    # REPORTIT_REDIRECTS=off is the escape hatch if tracing ever misbehaves
    # in production; it must actually switch the stage off.
    old = os.environ.get("REPORTIT_REDIRECTS")
    try:
        os.environ["REPORTIT_REDIRECTS"] = "off"
        assert redirects.is_enabled() is False
        os.environ["REPORTIT_REDIRECTS"] = "on"
        assert redirects.is_enabled() is True
    finally:
        if old is None:
            del os.environ["REPORTIT_REDIRECTS"]
        else:
            os.environ["REPORTIT_REDIRECTS"] = old


def test_click_tracker_redirect_adds_no_risk():
    # A clean Uber Eats promo scored SUSPICIOUS because its links went
    # through a click tracker on another domain. Every newsletter does that,
    # so the hop is shown as context but must add nothing to the score.
    trace = make_trace("https://click.mailer.example/ls/abc", "https://www.ubereats.com/deals", [
        hop("https://click.mailer.example/ls/abc", "http", "https://www.ubereats.com/deals"),
        hop("https://www.ubereats.com/deals", "", "", status=200),
    ])
    found = redirects.redirect_findings(trace)
    assert titles(found) == [redirects.CROSS_DOMAIN_TITLE]
    assert found[0].severity == INFO
    assert found[0].weight == 0


def test_suspicious_landing_still_scores():
    # With the hop itself free, the landing site carries the risk: a .top
    # domain hidden behind a redirect must still count.
    trace = make_trace("https://click.mailer.example/ls/abc", "https://pay-parcelpost.top/checkout", [
        hop("https://click.mailer.example/ls/abc", "http", "https://pay-parcelpost.top/checkout"),
        hop("https://pay-parcelpost.top/checkout", "", "", status=200),
    ])
    total = 0
    for f in redirects.redirect_findings(trace):
        total = total + f.weight
    assert total == 20


def test_long_chain_alone_adds_no_risk():
    # Ad trackers chain four or more hops; length on its own can't tell a
    # promo from a scam, so it's context with no weight.
    hops = []
    for n in range(4):
        hops.append(hop("https://a.example/%d" % n, "http", "https://a.example/%d" % (n + 1)))
    hops.append(hop("https://a.example/4", "", "", status=200))
    trace = make_trace("https://a.example/0", "https://a.example/4", hops, cross_domain=False)
    found = redirects.redirect_findings(trace)
    assert found[0].weight == 0


def test_landing_domain_for_cross_domain_trace():
    # The reputation stage ages this domain, which is what separates a
    # promo landing on a 15-year-old site from a scam on a 3-day-old one.
    trace = make_trace("https://click.mailer.example/x", "https://shop.brand.co.uk/sale", [
        hop("https://click.mailer.example/x", "http", "https://shop.brand.co.uk/sale"),
        hop("https://shop.brand.co.uk/sale", "", "", status=200),
    ])
    assert redirects.landing_domain(trace) == "brand.co.uk"


def test_landing_domain_empty_when_nothing_to_age():
    # Same-site redirects were already aged as the original link, and a
    # chain that never reached a page has no landing site to look up.
    same = make_trace("http://a.example/", "https://a.example/", [
        hop("http://a.example/", "http", "https://a.example/"),
        hop("https://a.example/", "", "", status=200),
    ], cross_domain=False)
    assert redirects.landing_domain(same) == ""
    stuck = make_trace("https://a.example/", "https://b.example/", [
        hop("https://a.example/", "http", "https://b.example/"),
    ], stopped="timeout")
    assert redirects.landing_domain(stuck) == ""
    assert raises_value_error(redirects.landing_domain, "not a trace")
    assert raises_value_error(redirects.landing_domain, {"final_url": "https://a.example/"})


def test_trace_url_skips_non_web_links():
    # mailto: and tel: links are normal in messages; they have nothing to
    # follow and must not fail the scan. A non-string is a caller bug.
    assert redirects.trace_url("mailto:help@example.com") is None
    assert redirects.trace_url("tel:+441234567890") is None
    assert raises_value_error(redirects.trace_url, None)


def test_cross_domain_finding_is_recognised_for_dedupe():
    # When the sandbox also sees a link land on another domain, app.py
    # zeroes this finding's weight so one fact isn't scored twice. That
    # only works if it is recognised for the right link and no other.
    trace = make_trace("https://parcelpost-redeliver.top/p/1", "https://pay-parcelpost.top/x", [
        hop("https://parcelpost-redeliver.top/p/1", "http", "https://pay-parcelpost.top/x"),
        hop("https://pay-parcelpost.top/x", "", "", status=200),
    ])
    cross = None
    for f in redirects.redirect_findings(trace):
        if f.title == redirects.CROSS_DOMAIN_TITLE:
            cross = f
    assert cross is not None
    assert redirects.same_evidence_as_sandbox(cross, "parcelpost-redeliver.top") is True
    assert redirects.same_evidence_as_sandbox(cross, "other.example") is False
    assert raises_value_error(redirects.same_evidence_as_sandbox, "not a finding", "a.example")
    assert raises_value_error(redirects.same_evidence_as_sandbox, cross, "")
