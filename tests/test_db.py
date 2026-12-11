"""Tests for the configurable SQLite location in threadline.db.

Every test that opens a file points REPORTIT_DB_PATH at tmp_path, so the
repo's real threadline.db is never touched.
"""

from pathlib import Path

from threadline import db


def _clear_db_env(monkeypatch):
    monkeypatch.delenv("REPORTIT_DB_PATH", raising=False)
    monkeypatch.delenv("THREADLINE_DB", raising=False)


def test_default_path_is_threadline_db(monkeypatch):
    _clear_db_env(monkeypatch)
    assert db._db_path() == Path("threadline.db")


def test_reportit_db_path_override_is_honored(monkeypatch, tmp_path):
    _clear_db_env(monkeypatch)
    target = tmp_path / "nested" / "catphish.db"
    monkeypatch.setenv("REPORTIT_DB_PATH", str(target))

    db.init_db()

    assert target.is_file()


def test_legacy_threadline_db_is_still_honored(monkeypatch, tmp_path):
    # Older deployments (and tests/test_api.py) set THREADLINE_DB; it must
    # keep working now that REPORTIT_DB_PATH is the documented name.
    _clear_db_env(monkeypatch)
    target = tmp_path / "legacy.db"
    monkeypatch.setenv("THREADLINE_DB", str(target))

    db.init_db()

    assert target.is_file()


def test_wal_mode_is_enabled(monkeypatch, tmp_path):
    _clear_db_env(monkeypatch)
    target = tmp_path / "wal.db"
    monkeypatch.setenv("REPORTIT_DB_PATH", str(target))

    db.init_db()

    conn = db._connect()
    try:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    finally:
        conn.close()
    assert mode.lower() == "wal"
