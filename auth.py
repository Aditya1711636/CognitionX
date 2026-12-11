
"""Authentication and tenant storage helpers for the CognitionX / LeadPilot AI MVP.

Features:
- SQLite-based user authentication
- PBKDF2-SHA256 password hashing with unique salts
- Administrator and client roles
- Forced password changes for new client accounts
- Account activation/deactivation checks
- Separate database and settings paths per tenant

Production deployment should additionally use HTTPS, rate limiting,
secure session management, managed secrets, and tested backups.
"""

from __future__ import annotations

import hashlib
import hmac
import base64
import struct
import json
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from cryptography.fernet import Fernet, InvalidToken


ITERATIONS = 310_000
MIN_PASSWORD_LENGTH = 12
MAX_FAILED_LOGIN_ATTEMPTS = 8
LOGIN_LOCKOUT_MINUTES = 15


def auth_connect(auth_db: str | Path) -> sqlite3.Connection:
    """Open auth DB and migrate older user tables without losing account hashes."""
    path = Path(auth_db)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    existing = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'").fetchone()
    target_roles = "'admin', 'client', 'team_member', 'manager', 'sales_agent'"
    if not existing:
        conn.execute(f"""CREATE TABLE users (
            id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL, salt TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ({target_roles})), tenant_id TEXT NOT NULL,
            company_name TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1,
            must_change_password INTEGER NOT NULL DEFAULT 0,
            permissions_json TEXT NOT NULL DEFAULT '{{}}', auth_version INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")
    else:
        schema = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='users'").fetchone()[0] or ''
        columns = {row[1] for row in conn.execute('PRAGMA table_info(users)').fetchall()}
        if any(role not in schema for role in ("'manager'", "'sales_agent'")) or 'permissions_json' not in columns or 'auth_version' not in columns:
            conn.execute('BEGIN IMMEDIATE')
            conn.execute(f"""CREATE TABLE users_migrating (
                id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL, salt TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ({target_roles})), tenant_id TEXT NOT NULL,
                company_name TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1,
                must_change_password INTEGER NOT NULL DEFAULT 0,
                permissions_json TEXT NOT NULL DEFAULT '{{}}', auth_version INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )""")
            permission_expr = 'permissions_json' if 'permissions_json' in columns else "'{}'"
            version_expr = 'auth_version' if 'auth_version' in columns else '0'
            conn.execute(f"""INSERT INTO users_migrating
                (id,email,password_hash,salt,role,tenant_id,company_name,active,must_change_password,permissions_json,auth_version,created_at)
                SELECT id,email,password_hash,salt,role,tenant_id,company_name,active,must_change_password,{permission_expr},{version_expr},created_at FROM users""")
            conn.execute('DROP TABLE users')
            conn.execute('ALTER TABLE users_migrating RENAME TO users')
    # Additive migration: preserve existing accounts and password hashes.
    user_columns = {row[1] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
    if "totp_secret" not in user_columns:
        conn.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT ''")
    if "totp_pending_secret" not in user_columns:
        conn.execute("ALTER TABLE users ADD COLUMN totp_pending_secret TEXT NOT NULL DEFAULT ''")
    if "totp_enabled" not in user_columns:
        conn.execute("ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0")
    conn.execute("""CREATE TABLE IF NOT EXISTS login_attempts (
        email TEXT PRIMARY KEY COLLATE NOCASE,
        failed_count INTEGER NOT NULL DEFAULT 0,
        window_started_at TEXT NOT NULL,
        locked_until TEXT NOT NULL DEFAULT ''
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS mfa_attempts (
        user_id TEXT PRIMARY KEY,
        failed_count INTEGER NOT NULL DEFAULT 0,
        window_started_at TEXT NOT NULL,
        locked_until TEXT NOT NULL DEFAULT ''
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS admin_recovery_codes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT NOT NULL,
        code_hash TEXT NOT NULL,
        used_at TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_recovery_user ON admin_recovery_codes(user_id)")
    conn.execute("""CREATE TABLE IF NOT EXISTS mfa_audit_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT NOT NULL DEFAULT '',
        event TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    )""")
    conn.commit()
    return conn


@contextmanager
def _auth_session(
    auth_db: str | Path,
) -> Iterator[sqlite3.Connection]:
    """Manage a database connection and reliably close it."""
    conn = auth_connect(auth_db)

    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _normalise_email(email: str) -> str:
    """Trim whitespace and normalize email casing."""
    return email.strip().lower()


def _validate_password(password: str) -> None:
    """Require a sufficiently long password."""
    if not isinstance(password, str):
        raise ValueError("Password must be text.")

    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
        )


def _hash_password(
    password: str,
    salt: bytes | None = None,
) -> tuple[str, str]:
    """Return a PBKDF2-SHA256 password hash and its salt, both as hex."""
    salt = salt or secrets.token_bytes(16)

    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        ITERATIONS,
    )

    return hashed.hex(), salt.hex()


def verify_password(
    password: str,
    stored_hash: str,
    salt_hex: str,
) -> bool:
    """Verify a password using a constant-time hash comparison."""
    try:
        candidate, _ = _hash_password(
            password,
            bytes.fromhex(salt_hex),
        )
        return hmac.compare_digest(candidate, stored_hash)
    except (ValueError, TypeError, AttributeError):
        return False


def user_count(auth_db: str | Path) -> int:
    """Return the number of registered users."""
    with _auth_session(auth_db) as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()

        return int(row[0])


def create_admin(
    auth_db: str | Path,
    email: str,
    password: str,
) -> None:
    """Create the initial administrator if setup has not been completed."""
    normalized_email = _normalise_email(email)

    if not normalized_email or "@" not in normalized_email:
        raise ValueError("Enter a valid administrator email address.")

    _validate_password(password)

    password_hash, salt = _hash_password(password)

    with _auth_session(auth_db) as conn:
        conn.execute("BEGIN IMMEDIATE")

        existing = conn.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        if existing:
            raise ValueError(
                "Initial setup is already complete."
            )

        conn.execute(
            """
            INSERT INTO users (
                id,
                email,
                password_hash,
                salt,
                role,
                tenant_id,
                company_name
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                normalized_email,
                password_hash,
                salt,
                "admin",
                "owner",
                "CognitionX",
            ),
        )



PERMISSION_KEYS = {
    "view_leads": "View leads",
    "add_leads": "Add leads",
    "edit_leads": "Edit leads and drafts",
    "delete_leads": "Delete leads",
    "manage_followups": "Manage follow-ups",
    "view_activity": "View activity log",
    "manage_settings": "Manage business settings and demo data",
}
DEFAULT_ROLE_PERMISSIONS = {
    "admin": {key: True for key in PERMISSION_KEYS},
    "client": {key: True for key in PERMISSION_KEYS},
    "manager": {"view_leads": True, "add_leads": True, "edit_leads": True, "delete_leads": False, "manage_followups": True, "view_activity": True, "manage_settings": False},
    "team_member": {"view_leads": True, "add_leads": True, "edit_leads": True, "delete_leads": False, "manage_followups": True, "view_activity": True, "manage_settings": False},
    "sales_agent": {"view_leads": True, "add_leads": True, "edit_leads": True, "delete_leads": False, "manage_followups": True, "view_activity": False, "manage_settings": False},
}

def get_user_permissions(auth_db: str | Path, user_id: str) -> dict[str, bool]:
    """Return effective permissions; role defaults are used until custom overrides are saved."""
    with _auth_session(auth_db) as conn:
        row = conn.execute("SELECT role, permissions_json FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        return {key: False for key in PERMISSION_KEYS}
    result = dict(DEFAULT_ROLE_PERMISSIONS.get(row["role"], {}))
    try:
        custom = json.loads(row["permissions_json"] or "{}")
        if isinstance(custom, dict):
            result.update({key: bool(value) for key, value in custom.items() if key in PERMISSION_KEYS})
    except (ValueError, TypeError):
        pass
    return {key: bool(result.get(key, False)) for key in PERMISSION_KEYS}

def set_user_permissions(auth_db: str | Path, user_id: str, permissions: dict[str, bool]) -> None:
    """Persist an explicit permission set for a workspace team account."""
    safe = {key: bool(permissions.get(key, False)) for key in PERMISSION_KEYS}
    with _auth_session(auth_db) as conn:
        cur = conn.execute("UPDATE users SET permissions_json = ? WHERE id = ? AND role IN ('team_member','manager','sales_agent')", (json.dumps(safe, sort_keys=True), user_id))
        if cur.rowcount == 0:
            raise ValueError("Team account was not found.")

def _totp_code(secret: str, timestamp: int | None = None, digits: int = 6, period: int = 30) -> str:
    """Generate a RFC 6238 TOTP code; secret is base32 encoded."""
    timestamp = int(datetime.now(timezone.utc).timestamp()) if timestamp is None else int(timestamp)
    key = base64.b32decode(secret.upper() + "=" * ((8 - len(secret) % 8) % 8), casefold=True)
    counter = timestamp // period
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10 ** digits)).zfill(digits)


def verify_totp_code(secret: str, code: str, *, now: int | None = None, window: int = 1) -> bool:
    """Constant-time verification with a small clock-drift window."""
    code = str(code or "").strip()
    if not secret or len(code) != 6 or not code.isdigit():
        return False
    current = int(datetime.now(timezone.utc).timestamp()) if now is None else int(now)
    return any(hmac.compare_digest(_totp_code(secret, current + step * 30), code) for step in range(-window, window + 1))


def _fernet() -> Fernet:
    """Load the persistent encryption key from the environment; never generate one at runtime."""
    key = __import__("os").getenv("LEADPILOT_MFA_ENCRYPTION_KEY", "").strip()
    if not key:
        raise RuntimeError("LEADPILOT_MFA_ENCRYPTION_KEY is missing. Generate a Fernet key and add it to your .env file before using Admin MFA.")
    try:
        return Fernet(key.encode("ascii"))
    except Exception as exc:
        raise RuntimeError("LEADPILOT_MFA_ENCRYPTION_KEY is invalid. Generate a valid Fernet key and keep the same key for future logins and backups.") from exc


def _encrypt_secret(secret: str) -> str:
    if not secret:
        return ""
    if secret.startswith("enc:"):
        return secret
    return "enc:" + _fernet().encrypt(secret.encode("utf-8")).decode("ascii")


def _decrypt_secret(value: str) -> str:
    if not value:
        return ""
    if not value.startswith("enc:"):
        # One-time safe migration of legacy plaintext TOTP values.
        encrypted = _encrypt_secret(value)
        return value
    try:
        return _fernet().decrypt(value[4:].encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise RuntimeError("Stored MFA secret could not be decrypted. Check that the original LEADPILOT_MFA_ENCRYPTION_KEY is configured.") from exc


def _mfa_event(conn: sqlite3.Connection, user_id: str, event: str, detail: str = "") -> None:
    conn.execute("INSERT INTO mfa_audit_events(user_id,event,detail,created_at) VALUES(?,?,?,?)",
                 (user_id, event, detail[:240], datetime.now(timezone.utc).isoformat(timespec="seconds")))


def get_mfa_audit_events(auth_db: str | Path, limit: int = 200) -> list[dict[str, Any]]:
    with _auth_session(auth_db) as conn:
        rows = conn.execute("SELECT user_id,event,detail,created_at FROM mfa_audit_events ORDER BY id DESC LIMIT ?", (max(1, min(int(limit), 1000)),)).fetchall()
    return [dict(row) for row in rows]


def totp_status(auth_db: str | Path, user_id: str) -> dict[str, Any]:
    with _auth_session(auth_db) as conn:
        row = conn.execute("SELECT role, totp_enabled, totp_pending_secret FROM users WHERE id=?", (user_id,)).fetchone()
        if not row:
            raise ValueError("User account was not found.")
        pending_raw = row["totp_pending_secret"] or ""
        pending = _decrypt_secret(pending_raw)
        if pending_raw and not pending_raw.startswith("enc:"):
            conn.execute("UPDATE users SET totp_pending_secret=? WHERE id=?", (_encrypt_secret(pending_raw), user_id))
    return {"role": row["role"], "enabled": bool(row["totp_enabled"]), "pending_secret": pending}


def begin_totp_enrollment(auth_db: str | Path, user_id: str) -> str:
    secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    encrypted = _encrypt_secret(secret)
    with _auth_session(auth_db) as conn:
        row = conn.execute("SELECT role, totp_enabled FROM users WHERE id=?", (user_id,)).fetchone()
        if not row or row["role"] != "admin":
            raise ValueError("Only administrators can enroll in this MFA flow.")
        if row["totp_enabled"]:
            raise ValueError("Authenticator MFA is already enabled.")
        conn.execute("UPDATE users SET totp_pending_secret=? WHERE id=?", (encrypted, user_id))
        _mfa_event(conn, user_id, "mfa.enrollment_started")
    return secret


def _mfa_attempt_allowed(conn: sqlite3.Connection, user_id: str, now_iso: str) -> bool:
    row = conn.execute("SELECT failed_count, window_started_at, locked_until FROM mfa_attempts WHERE user_id=?", (user_id,)).fetchone()
    if row and row["locked_until"] and row["locked_until"] > now_iso:
        return False
    return True


def _record_mfa_failure(conn: sqlite3.Connection, user_id: str, now: datetime) -> None:
    now_iso = now.isoformat(timespec="seconds")
    row = conn.execute("SELECT failed_count, window_started_at FROM mfa_attempts WHERE user_id=?", (user_id,)).fetchone()
    try:
        started = datetime.fromisoformat(row["window_started_at"]) if row else now
        if started.tzinfo is None:
            started = started.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        started = now
    count = (int(row["failed_count"]) + 1) if row and now - started <= timedelta(minutes=LOGIN_LOCKOUT_MINUTES) else 1
    locked = (now + timedelta(minutes=LOGIN_LOCKOUT_MINUTES)).isoformat(timespec="seconds") if count >= MAX_FAILED_LOGIN_ATTEMPTS else ""
    conn.execute("INSERT INTO mfa_attempts(user_id,failed_count,window_started_at,locked_until) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET failed_count=excluded.failed_count, window_started_at=excluded.window_started_at, locked_until=excluded.locked_until", (user_id, count, now_iso if count == 1 else started.isoformat(timespec="seconds"), locked))
    _mfa_event(conn, user_id, "mfa.lockout" if locked else "mfa.failed", f"Failed attempts: {count}")


def confirm_totp_enrollment(auth_db: str | Path, user_id: str, code: str) -> bool:
    now = datetime.now(timezone.utc)
    with _auth_session(auth_db) as conn:
        row = conn.execute("SELECT role, totp_pending_secret FROM users WHERE id=? AND active=1", (user_id,)).fetchone()
        if not row or row["role"] != "admin" or not row["totp_pending_secret"] or not _mfa_attempt_allowed(conn, user_id, now.isoformat(timespec="seconds")):
            return False
        secret = _decrypt_secret(row["totp_pending_secret"])
        if not verify_totp_code(secret, code):
            _record_mfa_failure(conn, user_id, now)
            return False
        conn.execute("UPDATE users SET totp_secret=?, totp_pending_secret='', totp_enabled=1, auth_version=auth_version+1 WHERE id=?", (_encrypt_secret(secret), user_id))
        conn.execute("DELETE FROM mfa_attempts WHERE user_id=?", (user_id,))
        _mfa_event(conn, user_id, "mfa.enrollment_completed")
        return True


def generate_admin_recovery_codes(auth_db: str | Path, user_id: str, count: int = 10) -> list[str]:
    """Replace recovery codes and return plaintext once; only hashes are stored."""
    codes = [secrets.token_hex(5).upper() for _ in range(max(5, min(count, 12)))]
    with _auth_session(auth_db) as conn:
        row = conn.execute("SELECT role,totp_enabled FROM users WHERE id=? AND active=1", (user_id,)).fetchone()
        if not row or row["role"] != "admin" or not row["totp_enabled"]:
            raise ValueError("Recovery codes can only be created for an MFA-enabled administrator.")
        conn.execute("DELETE FROM admin_recovery_codes WHERE user_id=?", (user_id,))
        conn.executemany("INSERT INTO admin_recovery_codes(user_id,code_hash) VALUES(?,?)",
                         [(user_id, hashlib.sha256(c.encode("ascii")).hexdigest()) for c in codes])
        _mfa_event(conn, user_id, "mfa.recovery_codes_generated", f"Generated {len(codes)} one-time recovery codes")
    return codes


def verify_admin_recovery_code(auth_db: str | Path, user_id: str, code: str) -> bool:
    now = datetime.now(timezone.utc)
    normalized = "".join(ch for ch in str(code or "").upper() if ch.isalnum())
    if len(normalized) != 10:
        return False
    digest = hashlib.sha256(normalized.encode("ascii")).hexdigest()
    with _auth_session(auth_db) as conn:
        user = conn.execute("SELECT role,totp_enabled FROM users WHERE id=? AND active=1", (user_id,)).fetchone()
        if not user or user["role"] != "admin" or not user["totp_enabled"] or not _mfa_attempt_allowed(conn, user_id, now.isoformat(timespec="seconds")):
            return False
        rec = conn.execute("SELECT id FROM admin_recovery_codes WHERE user_id=? AND code_hash=? AND used_at=''", (user_id, digest)).fetchone()
        if not rec:
            _record_mfa_failure(conn, user_id, now)
            return False
        conn.execute("UPDATE admin_recovery_codes SET used_at=? WHERE id=?", (now.isoformat(timespec="seconds"), rec["id"]))
        conn.execute("DELETE FROM mfa_attempts WHERE user_id=?", (user_id,))
        _mfa_event(conn, user_id, "mfa.recovery_code_used")
        return True


def verify_admin_totp(auth_db: str | Path, user_id: str, code: str) -> bool:
    now = datetime.now(timezone.utc)
    with _auth_session(auth_db) as conn:
        row = conn.execute("SELECT role, totp_secret, totp_enabled FROM users WHERE id=? AND active=1", (user_id,)).fetchone()
        if not row or row["role"] != "admin" or not row["totp_enabled"]:
            return False
        if not _mfa_attempt_allowed(conn, user_id, now.isoformat(timespec="seconds")):
            _mfa_event(conn, user_id, "mfa.verification_blocked", "MFA lockout is active")
            return False
        secret = _decrypt_secret(row["totp_secret"])
        if not row["totp_secret"].startswith("enc:"):
            conn.execute("UPDATE users SET totp_secret=? WHERE id=?", (_encrypt_secret(secret), user_id))
        if not verify_totp_code(secret, code):
            _record_mfa_failure(conn, user_id, now)
            return False
        conn.execute("DELETE FROM mfa_attempts WHERE user_id=?", (user_id,))
        _mfa_event(conn, user_id, "mfa.verification_succeeded")
        return True


def authenticate(
    auth_db: str | Path,
    email: str,
    password: str,
) -> dict[str, Any] | None:
    """Authenticate an active user with persistent per-email login throttling.

    Eight failed attempts within a 15-minute window temporarily lock the email.
    This is an additional safeguard, not a replacement for edge/IP rate limiting.
    """
    normalized_email = _normalise_email(email)
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat(timespec="seconds")
    with _auth_session(auth_db) as conn:
        attempt = conn.execute(
            "SELECT failed_count, window_started_at, locked_until FROM login_attempts WHERE email = ? COLLATE NOCASE",
            (normalized_email,),
        ).fetchone()
        if attempt and attempt["locked_until"] and attempt["locked_until"] > now_iso:
            return None

        row = conn.execute(
            """SELECT id,email,password_hash,salt,role,tenant_id,company_name,active,
                      must_change_password,permissions_json,auth_version,totp_enabled
               FROM users WHERE email = ? COLLATE NOCASE""",
            (normalized_email,),
        ).fetchone()
        eligible = bool(row and row["active"])
        if eligible and row["role"] in {"team_member", "manager", "sales_agent"}:
            parent = conn.execute(
                "SELECT active FROM users WHERE tenant_id = ? AND role = 'client' LIMIT 1",
                (row["tenant_id"],),
            ).fetchone()
            eligible = bool(parent and parent["active"])

        if eligible and verify_password(password, row["password_hash"], row["salt"]):
            conn.execute("DELETE FROM login_attempts WHERE email = ? COLLATE NOCASE", (normalized_email,))
            user_data = dict(row)
        else:
            # Perform a PBKDF2 operation even for unknown/disabled emails to reduce timing leaks.
            if not (eligible and row):
                try:
                    _hash_password(password if isinstance(password, str) else "", bytes(16))
                except (AttributeError, TypeError):
                    _hash_password("", bytes(16))
            window_started = attempt["window_started_at"] if attempt else now_iso
            try:
                window_time = datetime.fromisoformat(window_started)
            except (TypeError, ValueError):
                window_time = now
            if window_time.tzinfo is None:
                window_time = window_time.replace(tzinfo=timezone.utc)
            if now - window_time > timedelta(minutes=LOGIN_LOCKOUT_MINUTES):
                failed_count = 1
                window_started = now_iso
            else:
                failed_count = int(attempt["failed_count"] if attempt else 0) + 1
            locked_until = (now + timedelta(minutes=LOGIN_LOCKOUT_MINUTES)).isoformat(timespec="seconds") if failed_count >= MAX_FAILED_LOGIN_ATTEMPTS else ""
            conn.execute(
                """INSERT INTO login_attempts(email,failed_count,window_started_at,locked_until)
                   VALUES(?,?,?,?) ON CONFLICT(email) DO UPDATE SET
                   failed_count=excluded.failed_count, window_started_at=excluded.window_started_at,
                   locked_until=excluded.locked_until""",
                (normalized_email, failed_count, window_started, locked_until),
            )
            return None

    return {
        "id": user_data["id"],
        "email": user_data["email"],
        "role": user_data["role"],
        "tenant_id": user_data["tenant_id"],
        "company_name": user_data["company_name"],
        "must_change_password": user_data["must_change_password"],
        "permissions": get_user_permissions(auth_db, user_data["id"]),
        "auth_version": user_data["auth_version"],
        "totp_enabled": bool(user_data.get("totp_enabled", 0)),
    }


def is_user_active(
    auth_db: str | Path,
    user_id: str,
) -> bool:
    """Check whether an authenticated account still exists and is active."""
    if not user_id:
        return False

    with _auth_session(auth_db) as conn:
        row = conn.execute(
            "SELECT active, role, tenant_id FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not row or not row["active"]:
            return False
        if row["role"] in {"team_member", "manager", "sales_agent"}:
            parent = conn.execute(
                "SELECT active FROM users WHERE tenant_id = ? AND role = 'client' LIMIT 1",
                (row["tenant_id"],),
            ).fetchone()
            return bool(parent and parent["active"])
        return True


def list_users(auth_db: str | Path) -> list[dict[str, Any]]:
    """Return account information for the administrator dashboard."""
    with _auth_session(auth_db) as conn:
        rows = conn.execute(
            """
            SELECT
                id,
                email,
                role,
                tenant_id,
                company_name,
                active,
                permissions_json,
                auth_version,
                created_at
            FROM users
            ORDER BY created_at
            """
        ).fetchall()

    return [dict(row) for row in rows]


def create_client(
    auth_db: str | Path,
    email: str,
    company_name: str,
    password: str,
) -> str:
    """Create a client account with its own unique tenant ID."""
    normalized_email = _normalise_email(email)
    normalized_company = company_name.strip()

    if not normalized_email or "@" not in normalized_email:
        raise ValueError("Enter a valid client email address.")

    if not normalized_company:
        raise ValueError("Client or company name cannot be blank.")

    _validate_password(password)

    tenant_id = uuid.uuid4().hex
    user_id = str(uuid.uuid4())
    password_hash, salt = _hash_password(password)

    with _auth_session(auth_db) as conn:
        conn.execute(
            """
            INSERT INTO users (
                id,
                email,
                password_hash,
                salt,
                role,
                tenant_id,
                company_name,
                must_change_password
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                user_id,
                normalized_email,
                password_hash,
                salt,
                "client",
                tenant_id,
                normalized_company,
            ),
        )

    return tenant_id


def create_team_member(
    auth_db: str | Path,
    email: str,
    tenant_id: str,
    password: str,
    role: str = "manager",
) -> str:
    """Create a workspace team account with a selected role."""
    normalized_email = _normalise_email(email)
    if not normalized_email or "@" not in normalized_email:
        raise ValueError("Enter a valid team-member email address.")
    if not tenant_id or tenant_id == "owner":
        raise ValueError("Choose a valid client workspace.")
    if role not in {"team_member", "manager", "sales_agent"}:
        raise ValueError("Choose Manager or Sales Agent role.")
    _validate_password(password)
    password_hash, salt = _hash_password(password)
    user_id = str(uuid.uuid4())
    with _auth_session(auth_db) as conn:
        owner = conn.execute(
            "SELECT tenant_id, company_name, active FROM users WHERE tenant_id = ? AND role = 'client' LIMIT 1",
            (tenant_id,),
        ).fetchone()
        if not owner:
            raise ValueError("Client workspace was not found.")
        if not owner["active"]:
            raise ValueError("Cannot add a team member to a disabled client workspace.")
        conn.execute(
            """INSERT INTO users (id,email,password_hash,salt,role,tenant_id,company_name,must_change_password,permissions_json)
               VALUES (?,?,?,?,?,?,?,1,?)""",
            (user_id, normalized_email, password_hash, salt, role, tenant_id, owner["company_name"], json.dumps(DEFAULT_ROLE_PERMISSIONS[role], sort_keys=True)),
        )
    return user_id


def set_user_active(auth_db: str | Path, user_id: str, active: bool) -> None:
    """Activate/deactivate a specific team-member account."""
    with _auth_session(auth_db) as conn:
        cur = conn.execute("UPDATE users SET active = ? WHERE id = ? AND role IN ('team_member','manager','sales_agent')", (int(bool(active)), user_id))
        if cur.rowcount == 0:
            raise ValueError("Team-member account was not found.")


def reset_user_password(auth_db: str | Path, user_id: str, password: str) -> None:
    """Reset a specific team-member password and require change on next login."""
    _validate_password(password)
    password_hash, salt = _hash_password(password)
    with _auth_session(auth_db) as conn:
        cur = conn.execute(
            "UPDATE users SET password_hash=?, salt=?, must_change_password=1, auth_version=auth_version+1 WHERE id=? AND role IN ('team_member','manager','sales_agent')",
            (password_hash, salt, user_id),
        )
        if cur.rowcount == 0:
            raise ValueError("Team-member account was not found.")


def set_active(
    auth_db: str | Path,
    tenant_id: str,
    active: bool,
) -> None:
    """Enable or disable a client account by tenant ID."""
    if not tenant_id or tenant_id == "owner":
        raise ValueError("A valid client tenant ID is required.")

    with _auth_session(auth_db) as conn:
        cursor = conn.execute(
            """
            UPDATE users
            SET active = ?
            WHERE tenant_id = ?
              AND role = 'client'
            """,
            (int(bool(active)), tenant_id),
        )

        if cursor.rowcount == 0:
            raise ValueError("Client account was not found.")


def reset_password(
    auth_db: str | Path,
    tenant_id: str,
    password: str,
) -> None:
    """Reset a client password and require a change at next login."""
    if not tenant_id or tenant_id == "owner":
        raise ValueError("A valid client tenant ID is required.")

    _validate_password(password)

    password_hash, salt = _hash_password(password)

    with _auth_session(auth_db) as conn:
        cursor = conn.execute(
            """
            UPDATE users
            SET password_hash = ?,
                salt = ?,
                must_change_password = 1,
                auth_version = auth_version + 1
            WHERE tenant_id = ?
              AND role = 'client'
            """,
            (password_hash, salt, tenant_id),
        )

        if cursor.rowcount == 0:
            raise ValueError("Client account was not found.")


def change_password(
    auth_db: str | Path,
    user_id: str,
    password: str,
) -> None:
    """Change a user's password and clear the forced-change flag."""
    if not user_id:
        raise ValueError("A valid user ID is required.")

    _validate_password(password)

    password_hash, salt = _hash_password(password)

    with _auth_session(auth_db) as conn:
        cursor = conn.execute(
            """
            UPDATE users
            SET password_hash = ?,
                salt = ?,
                must_change_password = 0,
                auth_version = auth_version + 1
            WHERE id = ?
            """,
            (password_hash, salt, user_id),
        )

        if cursor.rowcount == 0:
            raise ValueError("User account was not found.")


def tenant_db_path(
    data_dir: str | Path,
    tenant_id: str,
    legacy_owner_db: str | Path,
) -> Path:
    """Resolve the SQLite file for the authenticated tenant."""
    if not tenant_id:
        raise ValueError("A valid tenant ID is required.")

    if tenant_id == "owner":
        return Path(legacy_owner_db)

    # Client tenant IDs are generated as UUID hex strings.
    try:
        parsed = uuid.UUID(hex=tenant_id)
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError("Invalid tenant ID.") from exc

    if parsed.hex != tenant_id:
        raise ValueError("Invalid tenant ID.")

    return (
        Path(data_dir)
        / "tenants"
        / f"tenant_{tenant_id}.sqlite3"
    )


def tenant_settings_path(
    data_dir: str | Path,
    tenant_id: str,
) -> Path:
    """Resolve the business settings file for the authenticated tenant."""
    if not tenant_id:
        raise ValueError("A valid tenant ID is required.")

    if tenant_id == "owner":
        return Path(data_dir) / "business_settings.json"

    try:
        parsed = uuid.UUID(hex=tenant_id)
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError("Invalid tenant ID.") from exc

    if parsed.hex != tenant_id:
        raise ValueError("Invalid tenant ID.")

    return (
        Path(data_dir)
        / "tenants"
        / f"settings_{tenant_id}.json"
    )


def get_auth_version(auth_db: str | Path, user_id: str) -> int | None:
    """Read the current account version used to invalidate old sessions after password changes."""
    with _auth_session(auth_db) as conn:
        row = conn.execute("SELECT auth_version FROM users WHERE id = ?", (user_id,)).fetchone()
    return int(row[0]) if row else None
