"""SQLite persistence for CognitionX."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

STATUSES = [
    "New",
    "Needs review",
    "Contacted",
    "Awaiting response",
    "Meeting booked",
    "Closed",
    "Do not contact",
]

CREATE_SQL = """
CREATE TABLE IF NOT EXISTS leads (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    company TEXT DEFAULT '',
    website_url TEXT DEFAULT '',
    service_requested TEXT DEFAULT '',
    project_description TEXT DEFAULT '',
    budget_range TEXT DEFAULT '',
    timeline TEXT DEFAULT '',
    intent TEXT DEFAULT '',
    lead_score TEXT DEFAULT 'medium',
    score_reason TEXT DEFAULT '',
    missing_information TEXT DEFAULT '[]',
    next_action TEXT DEFAULT '',
    draft_subject TEXT DEFAULT '',
    draft_body TEXT DEFAULT '',
    status TEXT DEFAULT 'Needs review',
    next_follow_up_at TEXT DEFAULT '',
    last_contacted_at TEXT DEFAULT '',
    do_not_contact INTEGER DEFAULT 0,
    notes TEXT DEFAULT '',
    analysis_mode TEXT DEFAULT 'Rule-based (free)'
);
"""


def connect(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(CREATE_SQL)
    conn.commit()
    return conn


@contextmanager
def db_session(db_path: str | Path) -> Iterator[sqlite3.Connection]:
    """Open and reliably close a SQLite connection for one unit of work."""
    conn = connect(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def insert_lead(db_path: str | Path, lead: dict[str, Any]) -> None:
    with db_session(db_path) as conn:
        columns = [
            "id", "created_at", "full_name", "email", "company", "website_url",
            "service_requested", "project_description", "budget_range", "timeline", "intent",
            "lead_score", "score_reason", "missing_information", "next_action", "draft_subject",
            "draft_body", "status", "next_follow_up_at", "last_contacted_at", "do_not_contact",
            "notes", "analysis_mode",
        ]
        payload = dict(lead)
        if isinstance(payload.get("missing_information"), list):
            payload["missing_information"] = json.dumps(payload["missing_information"])
        defaults = {
            "company": "", "website_url": "", "service_requested": "", "project_description": "",
            "budget_range": "", "timeline": "", "intent": "", "lead_score": "medium",
            "score_reason": "", "missing_information": "[]", "next_action": "", "draft_subject": "",
            "draft_body": "", "status": "Needs review", "next_follow_up_at": "", "last_contacted_at": "",
            "do_not_contact": 0, "notes": "", "analysis_mode": "Rule-based (free)",
        }
        for key, value in defaults.items():
            payload.setdefault(key, value)
        values = [payload.get(col, "") for col in columns]
        placeholders = ",".join("?" for _ in columns)
        conn.execute(f"INSERT INTO leads ({','.join(columns)}) VALUES ({placeholders})", values)
        conn.commit()


def get_leads(db_path: str | Path) -> list[dict[str, Any]]:
    with db_session(db_path) as conn:
        rows = conn.execute("SELECT * FROM leads ORDER BY created_at DESC").fetchall()
    return [dict(row) for row in rows]


def get_lead(db_path: str | Path, lead_id: str) -> dict[str, Any] | None:
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM leads WHERE id = ?", (lead_id,)).fetchone()
    return dict(row) if row else None


def update_lead(db_path: str | Path, lead_id: str, changes: dict[str, Any]) -> bool:
    allowed = {
        "full_name", "email", "company", "website_url",
        "status", "next_follow_up_at", "last_contacted_at", "do_not_contact", "notes",
        "draft_subject", "draft_body", "lead_score", "score_reason", "missing_information", "next_action",
    }
    safe_changes = {k: v for k, v in changes.items() if k in allowed}
    if "missing_information" in safe_changes and isinstance(safe_changes["missing_information"], list):
        safe_changes["missing_information"] = json.dumps(safe_changes["missing_information"])
    if "do_not_contact" in safe_changes:
        safe_changes["do_not_contact"] = int(bool(safe_changes["do_not_contact"]))
    if not safe_changes:
        return False
    assignments = ", ".join(f"{key} = ?" for key in safe_changes)
    values = list(safe_changes.values()) + [lead_id]
    with db_session(db_path) as conn:
        cur = conn.execute(f"UPDATE leads SET {assignments} WHERE id = ?", values)
        conn.commit()
    return cur.rowcount > 0


def delete_lead(db_path: str | Path, lead_id: str) -> bool:
    """Delete one lead by ID from the database for the current tenant."""
    if not lead_id:
        return False
    with db_session(db_path) as conn:
        cur = conn.execute("DELETE FROM leads WHERE id = ?", (lead_id,))
        conn.commit()
        return cur.rowcount > 0


def delete_all_leads(db_path: str | Path) -> int:
    with db_session(db_path) as conn:
        cur = conn.execute("DELETE FROM leads")
        conn.commit()
        return cur.rowcount


def now_local_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def log_audit(db_path: str | Path, *, actor_id: str, actor_email: str, actor_role: str, action: str, entity_type: str = "", entity_id: str = "", details: str = "") -> None:
    """Append an audit event to the current tenant database; never store passwords or secrets."""
    with db_session(db_path) as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, actor_id TEXT NOT NULL,
            actor_email TEXT NOT NULL, actor_role TEXT NOT NULL, action TEXT NOT NULL,
            entity_type TEXT DEFAULT '', entity_id TEXT DEFAULT '', details TEXT DEFAULT ''
        )""")
        conn.execute(
            "INSERT INTO audit_logs (timestamp,actor_id,actor_email,actor_role,action,entity_type,entity_id,details) VALUES (?,?,?,?,?,?,?,?)",
            (now_local_iso(), actor_id, actor_email, actor_role, action, entity_type, entity_id, details[:500]),
        )

def get_audit_logs(db_path: str | Path, limit: int = 500) -> list[dict[str, Any]]:
    with db_session(db_path) as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, actor_id TEXT NOT NULL,
            actor_email TEXT NOT NULL, actor_role TEXT NOT NULL, action TEXT NOT NULL,
            entity_type TEXT DEFAULT '', entity_id TEXT DEFAULT '', details TEXT DEFAULT ''
        )""")
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (max(1, min(int(limit), 2000)),)).fetchall()
    return [dict(row) for row in rows]


def get_audit_logs_across_workspaces(
    workspaces: list[tuple[str | Path, str]], limit_per_workspace: int = 500
) -> list[dict[str, Any]]:
    """Aggregate audit events from explicitly supplied workspace DBs.

    Callers must enforce authorization before supplying paths. Missing databases are
    skipped rather than created, so an admin view cannot accidentally create tenant DBs.
    """
    combined: list[dict[str, Any]] = []
    for db_path, workspace_name in workspaces:
        path = Path(db_path)
        if not path.is_file():
            continue
        try:
            for row in get_audit_logs(path, limit_per_workspace):
                row["workspace"] = workspace_name
                combined.append(row)
        except (sqlite3.Error, OSError):
            # A damaged tenant DB should not prevent viewing other tenants' logs.
            continue
    combined.sort(key=lambda row: str(row.get("timestamp", "")), reverse=True)
    return combined[: max(1, min(int(limit_per_workspace), 2000))]
