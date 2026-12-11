"""Reputation lookups: what the report says when a lookup gets no answer.

These cover the finding shown when VirusTotal, AbuseIPDB or URLhaus is
called but doesn't answer, and the rule that repeats of it are listed
once. Nothing here touches the network; the live services were checked by
hand on the server.
"""

from threadline import reputation
from threadline.models import BAD, INFO, OK, WARN, Finding


def test_a_rejected_key_says_so():
    # A wrong or expired key is the fault the owner can fix, so the report
    # has to name it rather than a vague "unavailable".
    f = reputation.lookup_failed("VirusTotal", 401)
    assert "key was rejected" in f.detail
    assert f.title == "VirusTotal lookup unavailable"


def test_a_forbidden_response_is_also_a_rejected_key():
    # AbuseIPDB and others answer 403 rather than 401 for a bad key; both
    # mean the same thing to the person reading the report.
    f = reputation.lookup_failed("AbuseIPDB", 403)
    assert "key was rejected" in f.detail


def test_a_rate_limit_says_so():
    # The free VirusTotal plan allows about 4 lookups a minute. When busy
    # scans hit that, the owner needs to see it was the plan's limit, not a
    # broken key, to know that upgrading the plan is the fix.
    f = reputation.lookup_failed("VirusTotal", 429)
    assert "request limit" in f.detail


def test_any_other_status_is_reported_with_its_code():
    # An unexpected answer (a 500 during an outage) should still be visible,
    # with the code, so it can be looked up.
    f = reputation.lookup_failed("URLhaus", 503)
    assert "HTTP 503" in f.detail


def test_a_timeout_reads_as_no_answer_in_time():
    # A timeout is the most common failure on a slow network, and "the
    # request failed (ReadTimeout)" means little to most readers.
    f = reputation.lookup_failed("URLhaus", "ReadTimeout")
    assert "didn't answer in time" in f.detail


def test_other_exceptions_are_named():
    # A connection error or bad JSON should still say what went wrong.
    f = reputation.lookup_failed("AbuseIPDB", "ConnectionError")
    assert "ConnectionError" in f.detail


def test_a_failed_lookup_never_changes_the_score():
    # No answer is not evidence either way. If this carried weight, an
    # outage at VirusTotal would make every scan look more (or less)
    # dangerous than it is.
    f = reputation.lookup_failed("VirusTotal", 429)
    assert f.severity == INFO
    assert f.weight == 0
    assert f.category == "reputation"


def test_the_detail_names_no_link_so_repeats_match():
    # One rate limit across four domains must read as one line. That only
    # works if the detail is the same for every domain, so it must not
    # include the domain itself.
    first = reputation.lookup_failed("VirusTotal", 429)
    second = reputation.lookup_failed("VirusTotal", 429)
    assert first.detail == second.detail


def test_lookup_failed_rejects_an_empty_service_name():
    # A blank name would give a finding titled " lookup unavailable", a
    # mistake that should surface while coding, not in a user's report.
    raised = False
    try:
        reputation.lookup_failed("", 429)
    except ValueError:
        raised = True
    assert raised


def test_lookup_failed_rejects_a_problem_of_the_wrong_type():
    # None or a float means the caller passed the wrong thing; guessing a
    # message for it would hide that bug.
    for bad in (None, 4.29, ""):
        raised = False
        try:
            reputation.lookup_failed("VirusTotal", bad)
        except ValueError:
            raised = True
        assert raised


def test_already_reported_spots_an_identical_finding():
    # This is what stops the same failure from being listed once per link.
    listed = [reputation.lookup_failed("VirusTotal", 429)]
    again = reputation.lookup_failed("VirusTotal", 429)
    assert reputation._already_reported(listed, again)


def test_already_reported_keeps_different_findings():
    # Two different domains' results must both stay; only exact repeats
    # are dropped.
    listed = [Finding(INFO, "Domain age", "a.example registered 3 year(s) ago.")]
    other = Finding(INFO, "Domain age", "b.example registered 9 year(s) ago.")
    assert not reputation._already_reported(listed, other)


def test_user_agent_does_not_announce_scanner():
    ua = reputation._UA["User-Agent"].lower()
    assert "phishing" not in ua
    assert "threadline" not in ua
    assert "mozilla/" in ua


class _FakeResp:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


def test_hybrid_analysis_hash_lookup_outcomes(monkeypatch):
    monkeypatch.setattr(reputation.requests, "get", lambda *a, **kw: _FakeResp(
        200, [{"verdict": "malicious", "threat_score": 95}]))
    bad = reputation._hybrid_analysis_hash("a" * 64, "key")
    assert bad is not None and bad.severity == BAD and bad.category == "attachment"

    monkeypatch.setattr(reputation.requests, "get", lambda *a, **kw: _FakeResp(
        200, [{"verdict": "suspicious", "threat_score": 45}]))
    warn = reputation._hybrid_analysis_hash("b" * 64, "key")
    assert warn is not None and warn.severity == WARN

    monkeypatch.setattr(reputation.requests, "get", lambda *a, **kw: _FakeResp(
        200, [{"verdict": "no specific threat", "threat_score": 0}]))
    ok = reputation._hybrid_analysis_hash("c" * 64, "key")
    assert ok is not None and ok.severity == OK

    monkeypatch.setattr(reputation.requests, "get", lambda *a, **kw: _FakeResp(404, []))
    assert reputation._hybrid_analysis_hash("d" * 64, "key") is None

    monkeypatch.setattr(reputation.requests, "get", lambda *a, **kw: _FakeResp(200, [None]))
    assert reputation._hybrid_analysis_hash("f" * 64, "key") is None

    monkeypatch.setattr(reputation.requests, "get", lambda *a, **kw: _FakeResp(429, {}))
    failed = reputation._hybrid_analysis_hash("e" * 64, "key")
    assert failed is not None and failed.severity == INFO and "Hybrid Analysis" in failed.title


def test_skipped_providers_mentions_hybrid_analysis_only_with_attachments(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    monkeypatch.delenv("URLHAUS_API_KEY", raising=False)
    monkeypatch.delenv("HYBRID_ANALYSIS_API_KEY", raising=False)
    monkeypatch.setattr(reputation, "load_dotenv", lambda *a, **kw: None)

    no_att = reputation.reputation_findings("", [], offline=False)
    skipped_no_att = [f.detail for f in no_att if f.title == "Some providers skipped"][0]
    assert "Hybrid Analysis" not in skipped_no_att

    with_att = reputation.reputation_findings(
        "", [], offline=False, attachment_hashes=["f" * 64])
    skipped_att = [f.detail for f in with_att if f.title == "Some providers skipped"][0]
    assert "Hybrid Analysis" in skipped_att
