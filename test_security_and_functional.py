"""
Comprehensive Pytest Suite for Project A (CSNAS).
Covers all 8 demonstration scenarios (Section 2.6) and security requirements (A-SR-01..A-SR-10).
"""
import base64
import time

import pytest
from fastapi.testclient import TestClient

from src.client import CSNASClient
from src.server import create_app


@pytest.fixture
def env(tmp_path):
    db_file = str(tmp_path / "test_csnas.db")
    log_file = str(tmp_path / "audit.jsonl")
    app = create_app(db_path=db_file, audit_log_path=log_file)
    tc = TestClient(app)
    client = CSNASClient(http_client=tc)
    client.enrol("alice_res", "ResearchPass#2026", "researcher")
    client.enrol("bob_guest", "GuestPass#2026!!", "guest")
    client.enrol("sec_admin", "AdminPass#2026!!", "admin")
    return {"app": app, "tc": tc, "client": client}


def test_01_valid_login_and_permitted_resource_transfer(env):
    c: CSNASClient = env["client"]
    c.login("alice_res", "ResearchPass#2026")
    payload = b"CONFIDENTIAL_LAB_DATASET_V1: [0.91, 0.88, 0.95]"
    up_res = c.upload_file("DS-001", "experiment_results.csv", payload)
    assert up_res["status"] == "ok"

    recovered = c.download_file("DS-001")
    assert recovered == payload


def test_02_valid_login_prohibited_operation_default_deny(env):
    c: CSNASClient = env["client"]
    c.login("bob_guest", "GuestPass#2026!!")
    # Guest is allowed to list_resources
    listing = c.send_command({"operation": "list_resources"})
    assert listing["status"] == "ok"

    # Guest is denied delete_resource
    with pytest.raises(Exception) as exc:
        c.send_command({"operation": "delete_resource", "resource_id": "DS-001"})
    assert "403" in str(exc.value)


def test_03_incorrect_password_generic_error_and_lockout(env):
    tc: TestClient = env["tc"]
    for _ in range(2):
        r = tc.post(
            "/auth/session",
            json={
                "username": "alice_res",
                "password": "WrongPassword123!",
                "client_public_key_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            },
        )
        assert r.status_code == 401
        assert r.json()["detail"] == "Authentication failed."

    # 3rd failure triggers lockout (A-SR-09)
    r3 = tc.post(
        "/auth/session",
        json={
            "username": "alice_res",
            "password": "WrongPassword123!",
            "client_public_key_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        },
    )
    assert r3.status_code == 429


def test_04_modified_ciphertext_or_tag_rejected(env):
    c: CSNASClient = env["client"]
    tc: TestClient = env["tc"]
    c.login("alice_res", "ResearchPass#2026")
    envelope = c.build_encrypted_envelope({"operation": "list_resources"})

    # Flip one byte in ciphertext
    raw_ct = bytearray(base64.b64decode(envelope["ciphertext_b64"]))
    raw_ct[0] ^= 0xFF
    envelope["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")

    resp = tc.post("/secure/execute", json=envelope)
    assert resp.status_code == 400
    assert "integrity verification failed" in resp.json()["detail"].lower()


def test_05_replayed_request_rejected(env):
    c: CSNASClient = env["client"]
    tc: TestClient = env["tc"]
    c.login("alice_res", "ResearchPass#2026")
    envelope = c.build_encrypted_envelope({"operation": "list_resources"})

    first = tc.post("/secure/execute", json=envelope)
    assert first.status_code == 200

    # Exact replay of captured packet must be rejected
    replay = tc.post("/secure/execute", json=envelope)
    assert replay.status_code == 400


def test_06_expired_session_rejected(env):
    c: CSNASClient = env["client"]
    tc: TestClient = env["tc"]
    app = env["app"]
    c.login("alice_res", "ResearchPass#2026")

    # Force expiry in DB
    with app.state.db._connect() as conn:
        conn.execute(
            "UPDATE sessions SET expires_at = ? WHERE session_id = ?",
            (time.time() - 10, c.session_id),
        )

    envelope = c.build_encrypted_envelope({"operation": "list_resources"})
    resp = tc.post("/secure/execute", json=envelope)
    assert resp.status_code == 401


def test_07_transferred_file_modified_in_transit_rejected(env):
    c: CSNASClient = env["client"]
    c.login("alice_res", "ResearchPass#2026")

    original = b"GENOMIC_SEQUENCE_DATA_ABC123"
    tampered = b"GENOMIC_SEQUENCE_DATA_XYZ999"
    with pytest.raises(Exception) as exc:
        c.send_command(
            {
                "operation": "upload_resource",
                "resource_id": "DS-CORRUPT",
                "filename": "corrupt.bin",
                "content_b64": base64.b64encode(tampered).decode("ascii"),
                "sha256_hash": "0" * 64,  # Mismatched hash
            }
        )
    assert "400" in str(exc.value)


def test_08_disabled_account_invalidates_active_session(env):
    tc: TestClient = env["tc"]
    researcher = CSNASClient(http_client=tc)
    admin = CSNASClient(http_client=tc)

    researcher.login("alice_res", "ResearchPass#2026")
    admin.login("sec_admin", "AdminPass#2026!!")

    # Admin disables alice_res
    admin.send_command(
        {
            "operation": "manage_users",
            "target_username": "alice_res",
            "is_active": False,
        }
    )

    # Alice's existing session is immediately rejected
    with pytest.raises(Exception) as exc:
        researcher.send_command({"operation": "list_resources"})
    assert "401" in str(exc.value)
