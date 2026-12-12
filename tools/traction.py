"""Print the usage numbers a funding application asks for.

    python -m tools.traction

Reads the database the app uses (REPORTIT_DB_PATH). Totals only: no names,
addresses or subjects. Guests can't be counted as people, because their IP
hashes are deleted after two days, so they appear only as a scan total.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from threadline import db


def report(now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    week = (now - timedelta(days=7)).isoformat()
    with db._connect() as conn:
        def one(sql, *args):
            return conn.execute(sql, args).fetchone()[0]
        return {
            "guest scans, all time": one(
                "SELECT COALESCE(SUM(value), 0) FROM metrics WHERE key = 'anon_scans'"),
            "accounts": one("SELECT COUNT(*) FROM users"),
            "accounts that scanned": one(
                "SELECT COUNT(DISTINCT user_id) FROM scans WHERE user_id IS NOT NULL"),
            "account scans, all time": one("SELECT COUNT(*) FROM scans"),
            "account scans, last 7 days": one(
                "SELECT COUNT(*) FROM scans WHERE created_at >= ?", week),
            "active accounts, last 7 days": one(
                "SELECT COUNT(DISTINCT user_id) FROM scans WHERE created_at >= ?", week),
            "accounts that came back another day": one(
                "SELECT COUNT(*) FROM (SELECT user_id FROM scans WHERE user_id IS NOT NULL"
                " GROUP BY user_id HAVING COUNT(DISTINCT substr(created_at, 1, 10)) > 1)"),
            "results rated accurate": one(
                "SELECT COUNT(*) FROM feedback WHERE rating = 'accurate'"),
            "results rated wrong": one(
                "SELECT COUNT(*) FROM feedback WHERE rating = 'wrong'"),
        }


if __name__ == "__main__":
    db.init_db()
    for name, value in report().items():
        print(f"{value:>7}  {name}")
