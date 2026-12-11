"""Forward-to-scan email ingestion tests, all offline and no network."""

import base64
import os
import tempfile

os.environ.setdefault("THREADLINE_DB", os.path.join(tempfile.mkdtemp(), "test.db"))

from fastapi.testclient import TestClient  # noqa: E402

import app as app_module  # noqa: E402
from threadline.inbound import render_reply  # noqa: E402

client = TestClient(app_module.app)

_SECRET = "inbound-test-secret"


def _sample(name: str) -> bytes:
    return (app_module.SAMPLES / name).read_bytes()


def _post(raw: bytes, *, encoding: str = "base64",
          secret: str | None = _SECRET) -> dict:
    if encoding == "base64":
        payload = base64.b64encode(raw).decode("ascii")
    else:
        payload = raw.decode("utf-8", errors="replace")
    headers = {"X-Inbound-Secret": secret} if secret is not None else {}
    return client.post("/api/inbound/email",
                       json={"raw": payload, "encoding": encoding},
                       headers=headers)


def test_clean_sample_returns_clean_verdict(monkeypatch):
    monkeypatch.setenv("INBOUND_SHARED_SECRET", _SECRET)
    r = _post(_sample("clean-notification.eml"))
    assert r.status_code == 200
    data = r.json()
    assert data["verdict"] == "LIKELY CLEAN"
    assert data["score"] < 10
    assert data["case_id"]
    assert "Clean" in data["reply"]
    assert "not a guarantee" in data["reply"]


def test_phishing_sample_returns_malicious_with_reasons(monkeypatch):
    monkeypatch.setenv("INBOUND_SHARED_SECRET", _SECRET)
    r = _post(_sample("phish-0ffice365.eml"))
    assert r.status_code == 200
    data = r.json()
    assert data["verdict"] == "MALICIOUS"
    assert data["score"] >= 70
    assert 1 <= len(data["reasons"]) <= 5
    assert "Malicious" in data["reply"]
    assert "authentication failed" in data["reply"].lower()


def test_route_is_disabled_without_a_secret(monkeypatch):
    monkeypatch.delenv("INBOUND_SHARED_SECRET", raising=False)
    assert _post(_sample("clean-notification.eml")).status_code == 503


def test_shared_secret_is_enforced(monkeypatch):
    monkeypatch.setenv("INBOUND_SHARED_SECRET", _SECRET)
    raw = _sample("clean-notification.eml")
    assert _post(raw, secret=None).status_code == 401
    assert _post(raw, secret="wrong-secret").status_code == 401
    assert _post(raw, secret=_SECRET).status_code == 200


def test_oversize_payload_is_rejected(monkeypatch):
    monkeypatch.setenv("INBOUND_SHARED_SECRET", _SECRET)
    text = client.post("/api/inbound/email",
                       json={"raw": "x" * 1_600_000, "encoding": "text"},
                       headers={"X-Inbound-Secret": _SECRET})
    assert text.status_code == 413

    encoded = base64.b64encode(b"x" * 1_600_000).decode("ascii")
    b64 = client.post("/api/inbound/email",
                      json={"raw": encoded, "encoding": "base64"},
                      headers={"X-Inbound-Secret": _SECRET})
    assert b64.status_code == 413


def test_render_reply_defangs_urls_and_emails():
    result = {
        "verdict": "MALICIOUS",
        "score": 80,
        "case_id": "1234",
        "findings": [{
            "severity": "bad",
            "title": "Malicious link",
            "detail": "Visit https://evil.example/login or email "
                      "scam@evil.example",
            "weight": 20,
            "category": "url",
        }],
    }
    reply = render_reply(result)
    assert "https://evil.example" not in reply
    assert "hxxps://evil[.]example/login" in reply
    assert "scam@evil.example" not in reply
    assert "scam[at]evil[.]example" in reply
