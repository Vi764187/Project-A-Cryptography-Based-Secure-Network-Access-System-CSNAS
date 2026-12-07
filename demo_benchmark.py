"""
Reproducible Performance & Demonstration Script (Stage 9 Evaluation).
Measures AES-256-GCM encryption + transfer + verification latency across payload sizes.
"""
import statistics
import time
from fastapi.testclient import TestClient
from src.client import CSNASClient
from src.server import create_app


def run_demo():
    app = create_app(db_path="demo_csnas.db", audit_log_path="logs/demo_audit.jsonl")
    tc = TestClient(app)
    client = CSNASClient(http_client=tc)

    try:
        client.enrol("researcher1", "StrongLabPass#2026", "researcher")
    except Exception:
        pass

    client.login("researcher1", "StrongLabPass#2026")
    print("[+] Authenticated via Argon2id + X25519 Ephemeral ECDH + HKDF-SHA256")

    for size_kb in [1, 10, 100, 512]:
        blob = b"A" * (size_kb * 1024)
        latencies_ms = []
        for i in range(10):
            t0 = time.perf_counter()
            client.upload_file(f"BENCH-{size_kb}KB", f"file_{size_kb}kb.bin", blob)
            recovered = client.download_file(f"BENCH-{size_kb}KB")
            assert recovered == blob
            latencies_ms.append((time.perf_counter() - t0) * 1000)
        print(
            f"Payload {size_kb:>3} KB | Mean Roundtrip: {statistics.mean(latencies_ms):.2f} ms | "
            f"StdDev: {statistics.stdev(latencies_ms):.2f} ms"
        )


if __name__ == "__main__":
    run_demo()
