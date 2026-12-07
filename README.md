# Project A: Cryptography-Based Secure Network Access System (CSNAS)

A Python 3.11+ laboratory prototype demonstrating authenticated network access control using **Argon2id**, **Ephemeral X25519 ECDH**, **HKDF-SHA256**, **AES-256-GCM**, **anti-replay sequence/nonce tracking**, **RBAC**, and **privacy-preserving security audit logging**.

## Quickstart & Installation
```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Running the Server
```bash
uvicorn src.server:app --reload --port 8000
```

## Running Automated Security & Functional Tests
```bash
pytest -v
```

## Running Performance Benchmarks
```bash
python -m scripts.demo_benchmark
```
