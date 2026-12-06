"""
scan_history.py

Stores a local record of every scan performed, using SQLite (a single
file-based database - no server, no internet, fully consistent with the
platform's offline-first design). Enables:

    - A "Scan History" page showing past scans
    - Detecting when the SAME app (by package name) has been re-scanned,
      so the report can show whether its risk score improved or worsened
      since the last scan (an "innovative extra" beyond the core SRS scope)

This module is intentionally optional / additive: the core pipeline
(analyzer/pipeline.py) works perfectly well without it. app.py calls
record_scan() after each analysis and reads history for the /history page.
"""

import os
import sqlite3
import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "data", "scan_history.db")


def _get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = _get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            app_name TEXT NOT NULL,
            package_name TEXT NOT NULL,
            category TEXT,
            risk_score INTEGER NOT NULL,
            prediction TEXT NOT NULL,
            privacy_score INTEGER NOT NULL,
            privacy_level TEXT,
            permission_count INTEGER,
            advisory_flag_count INTEGER,
            scanned_at TEXT NOT NULL
        )
    """)
    # lightweight migration for databases created by the earlier version
    cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
    for name, ddl in (("risk_level", "TEXT"), ("projected_risk", "INTEGER"),
                      ("feature_count", "INTEGER")):
        if name not in cols:
            conn.execute(f"ALTER TABLE scans ADD COLUMN {name} {ddl}")
    conn.commit()
    conn.close()


def record_scan(report: dict) -> int:
    """Insert one completed report into the history table. Returns the new row id."""
    conn = _get_connection()
    cur = conn.execute(
        """
        INSERT INTO scans (
            app_name, package_name, category, risk_score, prediction,
            privacy_score, privacy_level, permission_count,
            advisory_flag_count, scanned_at, risk_level, projected_risk, feature_count
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            report["app_name"],
            report["package_name"],
            report.get("category", "unknown"),
            report["risk_score"],
            report["prediction"],
            report["privacy"]["score"],
            report["privacy"]["level"],
            report.get("permission_count", 0),
            report["advisory"]["flag_count"],
            datetime.datetime.now().isoformat(timespec="seconds"),
            report.get("risk_level"),
            report.get("remediation", {}).get("risk_after"),
            sum(1 for k, v in report.get("feature_dict", {}).items() if v),
        ),
    )
    conn.commit()
    new_id = cur.lastrowid
    conn.close()
    return new_id


def get_previous_scan(package_name: str, exclude_id: int = None):
    """
    Returns the most recent PRIOR scan of the same package_name (if any),
    excluding the row just inserted for the current scan. Used to show
    "risk score improved/worsened since last scan" (FR-11-adjacent extra).
    """
    conn = _get_connection()
    query = "SELECT * FROM scans WHERE package_name = ?"
    params = [package_name]
    if exclude_id is not None:
        query += " AND id != ?"
        params.append(exclude_id)
    query += " ORDER BY scanned_at DESC LIMIT 1"
    row = conn.execute(query, params).fetchone()
    conn.close()
    return dict(row) if row else None


def get_all_scans(limit: int = 100):
    """Returns the most recent scans, newest first, for the /history page."""
    conn = _get_connection()
    rows = conn.execute(
        "SELECT * FROM scans ORDER BY scanned_at DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def clear_history():
    """Wipe all scan history (offered as a privacy control on the /history page)."""
    conn = _get_connection()
    conn.execute("DELETE FROM scans")
    conn.commit()
    conn.close()


# Ensure the table exists as soon as this module is imported.
init_db()
