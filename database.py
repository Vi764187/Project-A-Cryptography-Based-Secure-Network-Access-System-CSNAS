"""
SQLite Persistence Layer for Users, Protected Resources, Active Sessions, and Replay Nonces.
"""
import sqlite3
import time
from typing import Any, Dict, List, Optional


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('guest', 'researcher', 'admin')),
    is_active INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0.0,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    session_key_b64 TEXT NOT NULL,
    last_seq INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(username) REFERENCES users(username)
);

CREATE TABLE IF NOT EXISTS resources (
    resource_id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    content_b64 TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    classification TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS seen_nonces (
    session_id TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    seen_at REAL NOT NULL,
    PRIMARY KEY(session_id, nonce_b64)
);
"""


class Database:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def create_user(
        self, username: str, password_hash: str, role: str, is_active: int = 1
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO users (username, password_hash, role, is_active, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (username, password_hash, role, is_active, time.time()),
            )

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
            return dict(row) if row else None

    def update_login_failure(
        self, username: str, failed_attempts: int, locked_until: float
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE username = ?",
                (failed_attempts, locked_until, username),
            )

    def reset_login_failures(self, username: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = 0.0 WHERE username = ?",
                (username,),
            )

    def set_user_active(self, username: str, is_active: bool) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET is_active = ? WHERE username = ?",
                (1 if is_active else 0, username),
            )
            if not is_active:
                conn.execute(
                    "UPDATE sessions SET revoked = 1 WHERE username = ?", (username,)
                )

    def create_session(
        self,
        session_id: str,
        username: str,
        role: str,
        session_key_b64: str,
        ttl_seconds: int,
    ) -> None:
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sessions (session_id, username, role, session_key_b64, last_seq, created_at, expires_at, revoked)
                VALUES (?, ?, ?, ?, 0, ?, ?, 0)
                """,
                (session_id, username, role, session_key_b64, now, now + ttl_seconds),
            )

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
            return dict(row) if row else None

    def advance_session_seq_and_record_nonce(
        self, session_id: str, new_seq: int, nonce_b64: str
    ) -> bool:
        """
        Atomically checks that nonce has never been used in this session and updates sequence number.
        Returns False if replay detected.
        """
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT 1 FROM seen_nonces WHERE session_id = ? AND nonce_b64 = ?",
                (session_id, nonce_b64),
            ).fetchone()
            if existing:
                return False
            conn.execute(
                "INSERT INTO seen_nonces (session_id, nonce_b64, seen_at) VALUES (?, ?, ?)",
                (session_id, nonce_b64, time.time()),
            )
            conn.execute(
                "UPDATE sessions SET last_seq = ? WHERE session_id = ?",
                (new_seq, session_id),
            )
            return True

    def revoke_session(self, session_id: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET revoked = 1 WHERE session_id = ?", (session_id,)
            )

    def upsert_resource(
        self,
        resource_id: str,
        filename: str,
        content_b64: str,
        sha256_hash: str,
        classification: str,
        updated_by: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO resources (resource_id, filename, content_b64, sha256_hash, classification, updated_by, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(resource_id) DO UPDATE SET
                    filename=excluded.filename,
                    content_b64=excluded.content_b64,
                    sha256_hash=excluded.sha256_hash,
                    classification=excluded.classification,
                    updated_by=excluded.updated_by,
                    updated_at=excluded.updated_at
                """,
                (
                    resource_id,
                    filename,
                    content_b64,
                    sha256_hash,
                    classification,
                    updated_by,
                    time.time(),
                ),
            )

    def get_resource(self, resource_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM resources WHERE resource_id = ?", (resource_id,)
            ).fetchone()
            return dict(row) if row else None

    def delete_resource(self, resource_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM resources WHERE resource_id = ?", (resource_id,)
            )
            return cur.rowcount > 0

    def list_resources_metadata(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT resource_id, filename, sha256_hash, classification, updated_by, updated_at FROM resources"
            ).fetchall()
            return [dict(r) for r in rows]
