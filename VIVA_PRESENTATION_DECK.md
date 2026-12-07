# Viva & Presentation Deck Outline: Project A (CSNAS)
**Duration:** 10–12 Minutes Presentation + 10 Minutes Live Demonstration

## Slide 1: Title & Problem Statement
* **Project:** Cryptography-Based Secure Network Access System (CSNAS)
* **Problem:** Unprotected internal lab endpoints expose research files to sniffing, tampering, replay, and privilege misuse.
* **Goal:** Couple `Argon2id` + `X25519` authentication with `AES-256-GCM` session encryption and default-deny RBAC.

## Slide 2: System Architecture & Protocol Flow
* **Components:** Client SDK (`src/client.py`) <-> FastAPI Server (`src/server.py`) <-> SQLite + JSONL Audit Log.
* **Handshake:** Client sends `Pub_C`; Server verifies `Argon2id` hash, generates `Pub_S` + 128-bit salt, derives 256-bit `K_sess` via `HKDF-SHA256`.

## Slide 3: Cryptographic Controls & Anti-Replay Design
* **Confidentiality & Integrity:** `AES-256-GCM` with 96-bit `os.urandom(12)` nonces and `AAD = session_id || seq || timestamp`.
* **Anti-Replay:** 3-layer defense—timestamp freshness window (`120s`), strictly increasing `seq`, and `seen_nonces` DB table.
* **Experimental Transparency:** Explicitly scoped as a laboratory transport prototype (lacks X.509 server cert pinning; pair with TLS 1.3 in production).

## Slide 4: Live Demo Script (4 Mandatory Paths)
1. **Success Path:** Enrol & login as `researcher`, upload `DS-001`, download & verify SHA-256 (`test_01`).
2. **Denial Path 1 (AuthN):** 3 wrong passwords -> generic 401 followed by 429 lockout (`test_03`).
3. **Denial Path 2 (AuthZ):** `guest` attempts `delete_resource` -> 403 RBAC denial (`test_02`).
4. **Tampering/Replay Path:** Flip 1 byte in ciphertext (`test_04`) & replay packet (`test_05`) -> immediate 400 rejection logged in `audit.jsonl`.

## Slide 5: Evaluation Results & Q&A Readiness
* **Security:** 8/8 negative & functional `pytest` cases pass.
* **Performance:** <15 ms roundtrip up to 512 KB payloads.
* **Key Viva Q&A Points:** Why `AES-GCM` over `AES-CBC` (authenticated encryption prevents padding oracle/tampering); why `AAD` binds sequence numbers; what happens if a GCM nonce repeats.
