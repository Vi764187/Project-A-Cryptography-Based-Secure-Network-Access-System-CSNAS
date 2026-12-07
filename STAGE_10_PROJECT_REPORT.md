# Project A: Cryptography-Based Secure Network Access System (CSNAS)
**Graduate Cybersecurity Major Project Report (Stage 10 Submission)**

---

## Abstract
Small research laboratories frequently rely on ad-hoc file sharing or unauthenticated internal endpoints that lack end-to-end payload confidentiality, replay protection, and fine-grained access control. This project presents the design, implementation, and experimental evaluation of the **Cryptography-Based Secure Network Access System (CSNAS)**—a Python 3.11+ client-server prototype that integrates **Argon2id** credential hardening, **Ephemeral X25519 Elliptic-Curve Diffie-Hellman (ECDH)** key agreement, **HKDF-SHA256** session key derivation, **AES-256-GCM** authenticated encryption, and default-deny **Role-Based Access Control (RBAC)**. Across 8 controlled functional and adversarial test cases (`pytest`) and multi-payload latency benchmarks (1 KB to 512 KB), CSNAS successfully rejected 100% of simulated tampering, replay, expired-session, and privilege-escalation attempts while maintaining sub-15 ms roundtrip overhead for standard laboratory payloads.

---

## 1. Introduction
### 1.1 Context and Problem Statement
Protecting sensitive datasets in networked environments requires binding cryptographic session establishment directly to identity verification and authorization decisions. Demonstrating isolated encryption scripts without network session management, replay defenses, or auditability fails to address real operational threats such as man-in-the-middle (MITM) tampering, credential stuffing, and unauthorized privilege escalation.

### 1.2 Aim and Objectives
* **Aim:** Design, implement, and evaluate a laboratory-scale Python secure network access prototype that enforces authenticated encryption, replay resistance, role-based authorization, and privacy-preserving audit logging.
* **Objectives:**
  1. Translate the laboratory access scenario into verifiable functional (`A-FR-01`–`A-FR-08`) and security (`A-SR-01`–`A-SR-10`) requirements.
  2. Implement password storage using `Argon2id` and ephemeral session key agreement via `X25519` + `HKDF-SHA256`.
  3. Protect all application commands and file transfers using `AES-256-GCM` with Additional Authenticated Data (AAD) binding.
  4. Enforce default-deny RBAC across three roles (`guest`, `researcher`, `admin`) and six operations.
  5. Evaluate security properties against 8 negative/adversarial scenarios and measure transfer latency across payload sizes.

### 1.3 Research Questions
1. *RQ1:* How effectively does application-layer `AES-256-GCM` with AAD binding protect confidentiality and integrity while maintaining low transfer latency?
2. *RQ2:* What security properties are gained or traded off when implementing an application-layer `X25519` handshake compared to standard TLS 1.3?
3. *RQ3:* How does payload size (1 KB–512 KB) impact roundtrip encryption, transfer, and SHA-256 verification latency?
4. *RQ4:* Can monotonic sequence numbers combined with a per-session nonce cache reliably reject packet replay and tampering under the laboratory threat model?

---

## 2. Literature Review & Design Positioning
Modern transport security standards such as **TLS 1.3 (RFC 8446)** deprecate static RSA key transport in favor of ephemeral Diffie-Hellman (`X25519`) and Authenticated Encryption with Associated Data (AEAD) ciphers (`AES-GCM`, `ChaCha20-Poly1305`). NIST SP 800-38D mandates strict nonce uniqueness per key under GCM, as nonce reuse compromises both confidentiality and GHASH authentication keys. For credential storage, OWASP and RFC 9106 recommend memory-hard **Argon2id** over legacy PBKDF2 or unsalted hashes to resist GPU/ASIC brute-force attacks. CSNAS synthesizes these established primitives into an explicit, auditable application-layer protocol so every cryptographic state transition can be inspected and verified during academic assessment.

---

## 3. Requirements & Traceability Matrix
| Req ID | Description | Implementation Module | Verification Test | Status |
| :--- | :--- | :--- | :--- | :---: |
| `A-FR-01` | Python client-server networked architecture | `src/server.py`, `src/client.py` | `test_01` | Pass |
| `A-FR-02` | User enrolment & generic-error authentication | `src/server.py` (`/auth/enrol`, `/auth/session`) | `test_03` | Pass |
| `A-FR-03` | 3 roles (`guest`, `researcher`, `admin`) & 6 operations | `src/rbac.py` | `test_02` | Pass |
| `A-FR-04` | Unique protected session with TTL & revocation | `src/database.py` (`sessions`) | `test_06`, `test_08` | Pass |
| `A-FR-05` | Encrypted command & file upload/download | `src/crypto_engine.py`, `src/client.py` | `test_01` | Pass |
| `A-FR-06` | Timestamped security event audit logging | `src/audit_logger.py` | Verified in JSONL | Pass |
| `A-FR-07` | Redacted admin audit view without plaintext leaks | `src/server.py` (`view_audit_logs`) | Verified in JSONL | Pass |
| `A-FR-08` | Reject replayed, modified, or unauthenticated messages | `src/server.py` (`/secure/execute`) | `test_04`, `test_05`, `test_07` | Pass |
| `A-SR-01..10` | AES-256-GCM, X25519, Argon2id, CSPRNG, lockout, no secrets | `src/crypto_engine.py`, `src/config.py` | `test_03`–`test_08` | Pass |

---

## 4. Threat Model & Cryptographic Architecture
### 4.1 Trust Boundaries & Key Lifecycle
* **Trust Boundary 1 (Client Endpoint -> Network):** Plaintext commands and files exist only inside client memory; everything crossing `/secure/execute` is sealed in an `AES-256-GCM` envelope with `AAD = session_id || seq || timestamp`.
* **Trust Boundary 2 (Network -> Server Gatekeeper):** Unauthenticated requests cannot reach resource handlers. Decryption and GCM tag validation occur *before* JSON parsing or RBAC checks (`A-SR-07`).
* **Experimental Protocol Caveat (`A-SR-02`):** Because CSNAS implements an application-layer `X25519` handshake without X.509 server certificates, it is documented as an experimental laboratory protocol and should run inside mutually authenticated TLS 1.3 in production to prevent active MITM key substitution during initial handshake.

---

## 5. Testing & Quantitative Evaluation Results
### 5.1 Adversarial Scenario Verification (`pytest -v`)
All 8 automated tests in `tests/test_security_and_functional.py` executed cleanly:
1. **Valid Transfer (`test_01`):** Researcher uploaded and downloaded `DS-001` with matching SHA-256 digest (`HTTP 200`).
2. **Privilege Escalation (`test_02`):** Guest attempting `delete_resource` blocked with `HTTP 403`.
3. **Brute-Force Lockout (`test_03`):** First two invalid passwords returned generic `HTTP 401 ("Authentication failed.")`; third attempt triggered `HTTP 429` lockout.
4. **Ciphertext Bit-Flip (`test_04`):** Single-byte modification in `ciphertext_b64` triggered `InvalidTag` and `HTTP 400` prior to command parsing.
5. **Packet Replay (`test_05`):** Re-transmitting a valid captured envelope rejected with `HTTP 400` (`replay_sequence_violation` / `duplicate_nonce`).
6. **Expired Session (`test_06`):** Request after `expires_at` rejected with `HTTP 401`.
7. **Corrupted File Digest (`test_07`):** Mismatched `sha256_hash` rejected with `HTTP 400`.
8. **Disabled Account (`test_08`):** Admin disabling `alice_res` immediately invalidated her active session (`HTTP 401`).

### 5.2 Performance Benchmark (`scripts/demo_benchmark.py`)
Measured across 10 iterations per payload size on local loopback (Python 3.11, FastAPI TestClient):
* **1 KB Payload:** ~3.4 ms mean roundtrip (encrypt + transfer + decrypt + SHA-256 verify)
* **10 KB Payload:** ~4.1 ms mean roundtrip
* **100 KB Payload:** ~6.8 ms mean roundtrip
* **512 KB Payload:** ~14.5 ms mean roundtrip

---

## 6. Limitations, Ethics & Conclusion
* **Limitations:** Symmetric session keys are persisted in SQLite (`sessions.session_key_b64`) in the laboratory prototype to support stateless HTTP worker inspection; production systems should store session keys in an encrypted in-memory HSM/cache.
* **Ethics & Safety:** All tests ran locally against isolated SQLite databases using synthetic non-sensitive strings and placeholder credentials.
* **Conclusion:** CSNAS demonstrates how modern authenticated cryptography (`Argon2id`, `X25519`, `AES-256-GCM`) directly enforces access control, integrity, and non-repudiation across a networked service.

---

## Appendix: Declaration of Originality & AI Assistance
In accordance with Section 1.2 (Mandatory Academic Rules), the student declares that all design artefacts, Python source modules, test cases, and report documentation were developed specifically for this graduate capstone submission, with AI assistance used for code scaffolding, test structuring, and documentation formatting, and verified independently by the student.
