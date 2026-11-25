"""Tests for the Return-Path check in threadline/auth.py.

Each test scans a small hand-written email offline, so nothing touches the
network.
"""

from threadline.scanner import scan


def make_email(dmarc):
    # A marketing-style email whose bounce address is on a mailing service,
    # with the DMARC result chosen by the test.
    return (
        "Return-Path: <bounce-123@em.mailservice.example>\r\n"
        "Authentication-Results: mx.example.net; spf=pass "
        "smtp.mailfrom=em.mailservice.example; dkim=pass header.d=brand.example; "
        "dmarc=" + dmarc + " header.from=brand.example\r\n"
        "From: Brand <news@brand.example>\r\n"
        "To: you@example.net\r\n"
        "Subject: This week's offers\r\n"
        "Content-Type: text/plain\r\n"
        "\r\n"
        "Hello, here are this week's offers.\r\n"
    )


def finding(case, title):
    for f in case.findings:
        if f.title == title:
            return f
    return None


def test_return_path_on_mailing_service_is_not_risk_when_dmarc_passes():
    # Every company that sends through a mailing service has a bounce
    # address there. DMARC passing proves the brand sent it, so scoring the
    # mismatch is what made a clean Uber Eats promo look suspicious.
    case = scan(make_email("pass"), offline=True)
    assert finding(case, "Return-Path mismatch") is None
    info = finding(case, "Return-Path on a mailing service")
    assert info is not None
    assert info.weight == 0


def test_return_path_mismatch_still_scores_without_dmarc():
    # Without DMARC there's no proof the From domain sent it, so a bounce
    # address elsewhere is still a warning sign worth points.
    case = scan(make_email("fail"), offline=True)
    warn = finding(case, "Return-Path mismatch")
    assert warn is not None
    assert warn.weight == 10
