"""
CSNAS Server Application (FastAPI).
Provides user enrolment, X25519 + Argon2id authenticated session establishment,
AES-256-GCM encrypted command & file transfer channel, anti-replay enforcement,
RBAC authorization, and redacted administrative audit views.
"""
import base64
import json
import time
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field

from src.audit_logger import AuditLogger
from src.config import settings
from src.crypto_engine import (
    decrypt_payload,
    derive_session_key,
    encrypt_payload,
    generate_salt,
    generate_session_id,
    generate_x25519_keypair,
    hash_password,
    sha256_hex,
    verify_password,
)
from src.database import Database
from src.rbac import is_authorized


class EnrolRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=10, max_length=128)
    role: str = Field(..., pattern="^(guest|researcher|admin)$")


class AuthInitRequest(BaseModel):
    username: str
    password: str
    client_public_key_b64: str


class EncryptedEnvelope(BaseModel):
    session_id: str
    seq: int
    timestamp: float
    nonce_b64: str
    ciphertext_b64: str


class LogoutRequest(BaseModel):
    session_id: str


def create_app(
    db_path: Optional[str] = None, audit_log_path: Optional[str] = None
) -> FastAPI:
    app = FastAPI(
        title="CSNAS - Cryptography-Based Secure Network Access System",
        version="1.0.0",
    )
    db = Database(db_path or settings.db_path)
    audit = AuditLogger(audit_log_path or settings.audit_log_path)

    @app.get("/health")
    def health() -> Dict[str, str]:
        return {"status": "ok", "protocol": "CSNAS-X25519-HKDF-AES256GCM-v1"}

    @app.post("/auth/enrol", status_code=status.HTTP_201_CREATED)
    def enrol_user(req: EnrolRequest) -> Dict[str, str]:
        if db.get_user(req.username):
            audit.log_event(
                "ENROLMENT", req.username, "user_store", "DENY", "duplicate_username"
            )
            raise HTTPException(status_code=409, detail="User already exists.")
        pw_hash = hash_password(req.password)
        db.create_user(req.username, pw_hash, req.role)
        audit.log_event(
            "ENROLMENT",
            req.username,
            "user_store",
            "ALLOW",
            f"enrolled_role_{req.role}",
        )
        return {"message": "User enrolled successfully", "username": req.username}

    @app.post("/auth/session")
    def authenticate_and_establish_session(req: AuthInitRequest) -> Dict[str, Any]:
        now = time.time()
        user = db.get_user(req.username)

        # Generic failure response prevents username enumeration (A-FR-02)
        generic_auth_error = HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication failed.",
        )

        if not user:
            audit.log_event(
                "AUTH_LOGIN", req.username, "session", "DENY", "invalid_credentials"
            )
            raise generic_auth_error

        if not user["is_active"]:
            audit.log_event(
                "AUTH_LOGIN", req.username, "session", "DENY", "account_disabled"
            )
            raise generic_auth_error

        if user["locked_until"] > now:
            audit.log_event(
                "AUTH_LOGIN",
                req.username,
                "session",
                "DENY",
                "account_temporarily_locked",
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Authentication temporarily locked due to repeated failures.",
            )

        if not verify_password(user["password_hash"], req.password):
            attempts = user["failed_attempts"] + 1
            locked_until = (
                now + settings.lockout_seconds
                if attempts >= settings.max_failed_attempts
                else 0.0
            )
            db.update_login_failure(req.username, attempts, locked_until)
            audit.log_event(
                "AUTH_LOGIN",
                req.username,
                "session",
                "DENY",
                f"invalid_credentials_attempt_{attempts}",
            )
            raise generic_auth_error

        db.reset_login_failures(req.username)

        try:
            srv_priv, srv_pub_b64 = generate_x25519_keypair()
            salt = generate_salt()
            session_key = derive_session_key(srv_priv, req.client_public_key_b64, salt)
        except Exception:
            audit.log_event(
                "AUTH_LOGIN", req.username, "session", "DENY", "invalid_client_pubkey"
            )
            raise HTTPException(status_code=400, detail="Invalid key exchange parameters.")

        session_id = generate_session_id()
        db.create_session(
            session_id=session_id,
            username=user["username"],
            role=user["role"],
            session_key_b64=base64.b64encode(session_key).decode("ascii"),
            ttl_seconds=settings.session_ttl_seconds,
        )
        audit.log_event(
            "SESSION_ESTABLISHED",
            user["username"],
            f"session:{session_id[:8]}...",
            "ALLOW",
            "authenticated_x25519_session_created",
        )
        return {
            "session_id": session_id,
            "server_public_key_b64": srv_pub_b64,
            "hkdf_salt_b64": base64.b64encode(salt).decode("ascii"),
            "expires_in": settings.session_ttl_seconds,
            "role": user["role"],
        }

    @app.post("/auth/logout")
    def logout(req: LogoutRequest) -> Dict[str, str]:
        sess = db.get_session(req.session_id)
        if sess:
            db.revoke_session(req.session_id)
            audit.log_event(
                "SESSION_LOGOUT",
                sess["username"],
                f"session:{req.session_id[:8]}...",
                "ALLOW",
                "session_invalidated_by_user",
            )
        return {"status": "logged_out"}

    @app.post("/secure/execute")
    def execute_encrypted_command(env: EncryptedEnvelope) -> Dict[str, Any]:
        now = time.time()
        sess = db.get_session(env.session_id)
        if not sess:
            audit.log_event(
                "SECURE_CMD", "unknown", "unknown", "DENY", "unknown_session"
            )
            raise HTTPException(status_code=401, detail="Invalid or expired session.")

        actor = sess["username"]
        user = db.get_user(actor)
        if not user or not user["is_active"]:
            db.revoke_session(env.session_id)
            audit.log_event(
                "SECURE_CMD", actor, "session", "DENY", "account_disabled_session_revoked"
            )
            raise HTTPException(status_code=401, detail="Account disabled.")

        if sess["revoked"] or now > sess["expires_at"]:
            audit.log_event(
                "SECURE_CMD", actor, "session", "DENY", "session_expired_or_revoked"
            )
            raise HTTPException(status_code=401, detail="Session expired or revoked.")

        # Replay defense: timestamp freshness + strictly monotonic sequence + unique nonce
        if abs(now - env.timestamp) > settings.nonce_window_seconds:
            audit.log_event(
                "SECURE_CMD", actor, "envelope", "DENY", "stale_timestamp_replay_suspected"
            )
            raise HTTPException(status_code=400, detail="Stale message timestamp.")

        if env.seq <= sess["last_seq"]:
            audit.log_event(
                "SECURE_CMD",
                actor,
                "envelope",
                "DENY",
                f"replay_sequence_violation_seq_{env.seq}_le_{sess['last_seq']}",
            )
            raise HTTPException(status_code=400, detail="Replay sequence rejected.")

        session_key = base64.b64decode(sess["session_key_b64"])
        aad = f"{env.session_id}|{env.seq}|{env.timestamp}".encode("utf-8")

        try:
            plaintext_bytes = decrypt_payload(
                session_key, env.nonce_b64, env.ciphertext_b64, aad
            )
        except (InvalidTag, ValueError):
            audit.log_event(
                "INTEGRITY_FAILURE",
                actor,
                "envelope",
                "DENY",
                "aes_gcm_authentication_tag_failed",
            )
            raise HTTPException(
                status_code=400,
                detail="Message integrity verification failed.",
            )

        if not db.advance_session_seq_and_record_nonce(
            env.session_id, env.seq, env.nonce_b64
        ):
            audit.log_event(
                "REPLAY_DETECTED", actor, "envelope", "DENY", "duplicate_nonce_rejected"
            )
            raise HTTPException(status_code=400, detail="Duplicate nonce rejected.")

        try:
            command = json.loads(plaintext_bytes.decode("utf-8"))
        except Exception:
            audit.log_event(
                "SECURE_CMD", actor, "payload", "DENY", "malformed_command_json"
            )
            raise HTTPException(status_code=400, detail="Invalid command structure.")

        op = command.get("operation", "")
        resource_id = command.get("resource_id", "none")

        if not is_authorized(sess["role"], op):
            audit.log_event(
                "AUTHORIZATION",
                actor,
                f"{op}:{resource_id}",
                "DENY",
                f"role_{sess['role']}_lacks_permission_{op}",
            )
            raise HTTPException(
                status_code=403, detail="Access denied by RBAC policy."
            )

        # Execute permitted operation
        response_payload: Dict[str, Any] = {"status": "ok", "operation": op}

        if op == "list_resources":
            response_payload["resources"] = db.list_resources_metadata()

        elif op == "upload_resource":
            filename = command["filename"]
            content_b64 = command["content_b64"]
            expected_sha256 = command["sha256_hash"]
            classification = command.get("classification", "confidential")
            raw_bytes = base64.b64decode(content_b64)
            actual_sha256 = sha256_hex(raw_bytes)
            if actual_sha256 != expected_sha256:
                audit.log_event(
                    "FILE_INTEGRITY_FAILURE",
                    actor,
                    resource_id,
                    "DENY",
                    "uploaded_file_sha256_mismatch",
                )
                raise HTTPException(
                    status_code=400, detail="File SHA-256 integrity mismatch."
                )
            db.upsert_resource(
                resource_id,
                filename,
                content_b64,
                actual_sha256,
                classification,
                actor,
            )
            response_payload["resource_id"] = resource_id
            response_payload["sha256_hash"] = actual_sha256

        elif op == "download_resource":
            res = db.get_resource(resource_id)
            if not res:
                audit.log_event(
                    "RESOURCE_ACCESS", actor, resource_id, "DENY", "resource_not_found"
                )
                raise HTTPException(status_code=404, detail="Resource not found.")
            response_payload["resource"] = {
                "resource_id": res["resource_id"],
                "filename": res["filename"],
                "content_b64": res["content_b64"],
                "sha256_hash": res["sha256_hash"],
                "classification": res["classification"],
            }

        elif op == "delete_resource":
            deleted = db.delete_resource(resource_id)
            if not deleted:
                raise HTTPException(status_code=404, detail="Resource not found.")
            response_payload["deleted"] = resource_id

        elif op == "view_audit_logs":
            # Redacted administrative view: returns decision metadata, never plaintext file content
            response_payload["audit_events"] = audit.read_events(limit=100)

        elif op == "manage_users":
            target_user = command["target_username"]
            active_flag = bool(command["is_active"])
            db.set_user_active(target_user, active_flag)
            response_payload["updated_user"] = target_user
            response_payload["is_active"] = active_flag

        audit.log_event(
            "RESOURCE_ACCESS",
            actor,
            f"{op}:{resource_id}",
            "ALLOW",
            f"permitted_for_role_{sess['role']}",
        )

        # Encrypt server response under the same session key with new server nonce
        resp_seq = env.seq + 1000000
        resp_ts = time.time()
        resp_aad = f"{env.session_id}|{resp_seq}|{resp_ts}".encode("utf-8")
        resp_nonce, resp_ct = encrypt_payload(
            session_key, json.dumps(response_payload).encode("utf-8"), resp_aad
        )
        return {
            "session_id": env.session_id,
            "seq": resp_seq,
            "timestamp": resp_ts,
            "nonce_b64": resp_nonce,
            "ciphertext_b64": resp_ct,
        }

    app.state.db = db
    app.state.audit = audit
    return app


app = create_app()
