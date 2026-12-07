"""
CSNAS Client SDK & Interactive CLI Demo Runner.
Performs ephemeral X25519 key generation, session key derivation, AES-256-GCM encryption
of outbound commands, and decryption/verification of inbound server responses.
"""
import base64
import json
import time
from typing import Any, Dict

import httpx

from src.crypto_engine import (
    decrypt_payload,
    derive_session_key,
    encrypt_payload,
    generate_x25519_keypair,
    sha256_hex,
)


class CSNASClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8000", http_client: Any = None):
        self.base_url = base_url.rstrip("/")
        self.http = http_client or httpx.Client(base_url=self.base_url)
        self.session_id: str | None = None
        self.session_key: bytes | None = None
        self.seq: int = 0
        self.role: str | None = None

    def enrol(self, username: str, password: str, role: str) -> Dict[str, Any]:
        resp = self.http.post(
            "/auth/enrol",
            json={"username": username, "password": password, "role": role},
        )
        resp.raise_for_status()
        return resp.json()

    def login(self, username: str, password: str) -> Dict[str, Any]:
        priv_key, pub_b64 = generate_x25519_keypair()
        resp = self.http.post(
            "/auth/session",
            json={
                "username": username,
                "password": password,
                "client_public_key_b64": pub_b64,
            },
        )
        resp.raise_for_status()
        data = resp.json()
        salt = base64.b64decode(data["hkdf_salt_b64"])
        self.session_key = derive_session_key(
            priv_key, data["server_public_key_b64"], salt
        )
        self.session_id = data["session_id"]
        self.role = data["role"]
        self.seq = 0
        return data

    def build_encrypted_envelope(self, command: Dict[str, Any]) -> Dict[str, Any]:
        if not self.session_id or not self.session_key:
            raise RuntimeError("No active authenticated session.")
        self.seq += 1
        ts = time.time()
        aad = f"{self.session_id}|{self.seq}|{ts}".encode("utf-8")
        nonce_b64, ct_b64 = encrypt_payload(
            self.session_key, json.dumps(command).encode("utf-8"), aad
        )
        return {
            "session_id": self.session_id,
            "seq": self.seq,
            "timestamp": ts,
            "nonce_b64": nonce_b64,
            "ciphertext_b64": ct_b64,
        }

    def send_command(self, command: Dict[str, Any]) -> Dict[str, Any]:
        envelope = self.build_encrypted_envelope(command)
        resp = self.http.post("/secure/execute", json=envelope)
        resp.raise_for_status()
        enc_resp = resp.json()
        resp_aad = (
            f"{enc_resp['session_id']}|{enc_resp['seq']}|{enc_resp['timestamp']}"
        ).encode("utf-8")
        plaintext = decrypt_payload(
            self.session_key,
            enc_resp["nonce_b64"],
            enc_resp["ciphertext_b64"],
            resp_aad,
        )
        return json.loads(plaintext.decode("utf-8"))

    def upload_file(
        self,
        resource_id: str,
        filename: str,
        raw_bytes: bytes,
        classification: str = "confidential",
    ) -> Dict[str, Any]:
        return self.send_command(
            {
                "operation": "upload_resource",
                "resource_id": resource_id,
                "filename": filename,
                "content_b64": base64.b64encode(raw_bytes).decode("ascii"),
                "sha256_hash": sha256_hex(raw_bytes),
                "classification": classification,
            }
        )

    def download_file(self, resource_id: str) -> bytes:
        res = self.send_command(
            {"operation": "download_resource", "resource_id": resource_id}
        )
        item = res["resource"]
        recovered = base64.b64decode(item["content_b64"])
        if sha256_hex(recovered) != item["sha256_hash"]:
            raise ValueError("Downloaded file failed SHA-256 verification!")
        return recovered

    def logout(self) -> None:
        if self.session_id:
            self.http.post("/auth/logout", json={"session_id": self.session_id})
            self.session_id = None
            self.session_key = None
