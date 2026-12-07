# Project A: Architecture, Key Lifecycle & STRIDE Threat Model

## 1. System Context & Protocol Sequence
```
[Client SDK]                                    [CSNAS Server]                     [SQLite + Audit Log]
     | --- 1. POST /auth/enrol (user, pass, role) ---> | --- Argon2id Hash & Store ------> |
     | --- 2. POST /auth/session (user, pass, Pub_C) -> | --- Verify Argon2id + X25519 ---> |
     | <-- 3. session_id, Pub_S, HKDF_salt ----------- |     Derive K_sess (HKDF-SHA256)   |
     |                                                 |                                   |
     | --- 4. POST /secure/execute (AES-GCM Envelope)->| --- Check Session & Seq/Nonce --> |
     |        AAD = session_id || seq || timestamp     | --- Verify Tag & Decrypt -------->|
     |                                                 | --- Check RBAC Role Matrix ------>|
     | <-- 5. Encrypted Response Envelope ------------ | --- Log Redacted Audit Event ---->|
```

## 2. Cryptographic Key Lifecycle Table (Requirement 2.5)
| Asset / Key | Generation | Storage | Use | Rotation / Expiry | Destruction |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Password Verifier | Argon2id (`t=2, m=64MB, p=2`) + 128-bit random salt | SQLite `users.password_hash` | Verify login credentials | Re-hashed on password reset | Overwritten on user deletion |
| Ephemeral X25519 Keys | `X25519PrivateKey.generate()` per login | Volatile RAM only | Compute ECDH shared secret | Single-use per handshake | Garbage collected immediately after HKDF |
| Session Key (`K_sess`) | `HKDF-SHA256(shared_secret, salt, info)` | Server DB (lab prototype) & Client RAM | AES-256-GCM payload encryption | Expires after 900s (`CSNAS_SESSION_TTL_SECONDS`) | Zeroed on client logout / revoked in DB |
| AES-GCM Nonce | 96-bit CSPRNG `os.urandom(12)` per message | Transmitted in envelope + tracked in `seen_nonces` | Unique IV per encryption under `K_sess` | Never reused; fresh per request | Purged after session expiry |

## 3. Role-Permission Matrix (Default-Deny)
| Role | `list_resources` | `download_resource` | `upload_resource` | `delete_resource` | `view_audit_logs` | `manage_users` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `guest` | ALLOW | DENY | DENY | DENY | DENY | DENY |
| `researcher` | ALLOW | ALLOW | ALLOW | DENY | DENY | DENY |
| `admin` | ALLOW | ALLOW | ALLOW | ALLOW | ALLOW | ALLOW |

## 4. STRIDE Threat Model Summary
| Threat Category | Threat Statement | Mitigation Control | Verification Test |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Attacker brute-forces credentials or enumerates usernames. | Argon2id hashing, generic error strings, 3-strike lockout. | `test_03_incorrect_password_generic_error_and_lockout` |
| **Tampering** | MITM modifies encrypted command bytes or uploaded file bytes. | AES-256-GCM authentication tag + SHA-256 file digest check. | `test_04`, `test_07` |
| **Repudiation** | User denies performing sensitive resource deletion/upload. | Append-only JSONL structured security audit log (`AuditLogger`). | Verified in `logs/csnas_audit.jsonl` |
| **Information Disclosure** | Plaintext payloads leaked on wire or inside admin logs. | End-to-end AES-256-GCM envelope; logs redact file contents. | `view_audit_logs` inspection |
| **Denial of Service** | Flood of login guesses or replayed packets exhausts state. | Account lockout window + fast rejection of stale timestamps/seq. | `test_03`, `test_05` |
| **Elevation of Privilege** | `guest` invokes `delete_resource` or `admin` endpoints. | Server-side RBAC bound to authenticated session identity. | `test_02_valid_login_prohibited_operation_default_deny` |

## 5. Experimental Note (Requirement A-SR-02)
This application-layer X25519 + HKDF + AES-256-GCM protocol is an academic/laboratory cryptographic transport prototype designed to demonstrate explicit key establishment, AAD binding, and anti-replay controls. For production deployments, it should be layered over mutually authenticated TLS 1.3.
