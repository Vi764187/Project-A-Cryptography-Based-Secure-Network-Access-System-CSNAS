import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    db_path: str = os.getenv("CSNAS_DB_PATH", "csnas_lab.db")
    audit_log_path: str = os.getenv("CSNAS_AUDIT_LOG_PATH", "logs/csnas_audit.jsonl")
    session_ttl_seconds: int = int(os.getenv("CSNAS_SESSION_TTL_SECONDS", "900"))
    max_failed_attempts: int = int(os.getenv("CSNAS_MAX_FAILED_ATTEMPTS", "3"))
    lockout_seconds: int = int(os.getenv("CSNAS_LOCKOUT_SECONDS", "60"))
    nonce_window_seconds: int = int(os.getenv("CSNAS_NONCE_WINDOW_SECONDS", "120"))


settings = Settings()
