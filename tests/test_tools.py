"""The benchmark and traction tools, the privacy page, and the extension's API address."""

import json
import shutil
from pathlib import Path
from urllib.parse import urlparse

from fastapi.testclient import TestClient

from threadline import db
from tools import benchmark, traction

ROOT = Path(__file__).resolve().parent.parent


def test_benchmark_scores_the_samples(tmp_path):
    for label, name in (("phish", "phish-0ffice365.eml"), ("phish", "smish-cra.txt"),
                        ("legit", "clean-notification.eml")):
        (tmp_path / label).mkdir(exist_ok=True)
        shutil.copy(ROOT / "samples" / name, tmp_path / label / name)
    result = benchmark.run(tmp_path)
    assert (result["phish"], result["legit"]) == (2, 1)
    assert result["recall"] == 1.0
    assert result["false_positive_rate"] == 0.0


def test_traction_counts_returning_accounts(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "t.db"))
    db.init_db()
    users = [db.upsert_google_user(f"{n}@example.com", n, n)["id"] for n in "ab"]
    now = db.datetime.now(db.timezone.utc)
    with db._connect() as conn:
        for user, days_ago in ((users[0], 0), (users[0], 10), (users[1], 0), (users[1], 0)):
            conn.execute(
                "INSERT INTO scans (user_id, case_id, verdict, confidence, score, created_at)"
                " VALUES (?, 'c', 'SUSPICIOUS', 'HIGH', 50, ?)",
                (user, (now - db.timedelta(days=days_ago)).isoformat()))
    numbers = traction.report(now)
    assert numbers["accounts that came back another day"] == 1
    assert numbers["account scans, last 7 days"] == 3
    assert numbers["active accounts, last 7 days"] == 2


def test_old_feedback_forgets_the_ip_hash(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "t.db"))
    db.init_db()
    old = (db.datetime.now(db.timezone.utc) - db.timedelta(days=3)).isoformat()
    with db._connect() as conn:
        for stamp in (old, db._now()):
            conn.execute("INSERT INTO feedback (case_id, verdict, kind, rating, ip_hash, created_at)"
                         " VALUES ('c', 'SUSPICIOUS', 'email', 'wrong', 'hash', ?)", (stamp,))
    db.purge_stale()
    with db._connect() as conn:
        assert [r[0] for r in conn.execute("SELECT ip_hash FROM feedback ORDER BY id")] == ["", "hash"]


def test_privacy_page_is_public(monkeypatch, tmp_path):
    monkeypatch.setenv("REPORTIT_DB_PATH", str(tmp_path / "t.db"))
    import app
    response = TestClient(app.app).get("/privacy")
    assert response.status_code == 200
    assert "Privacy policy" in response.text


def test_extension_calls_the_app_not_the_redirect():
    # catphish.web.app answers with a redirect, which breaks the scan's POST.
    worker = (ROOT / "extension/background/service-worker.js").read_text()
    base = worker.split('DEFAULT_API_BASE = "')[1].split('"')[0]
    target = json.loads((ROOT / "firebase.json").read_text())["hosting"]["redirects"][0]["destination"]
    assert urlparse(base).hostname == urlparse(target).hostname
    manifest = json.loads((ROOT / "extension/manifest.json").read_text())
    assert f"{base}/*" in manifest["host_permissions"]
