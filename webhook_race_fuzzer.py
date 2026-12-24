#!/usr/bin/env python3
"""
webhook_race_fuzzer.py - Concurrent Webhook Replay & Race-Condition Security Probe
Zero external dependencies (Python 3.9+ stdlib only).
"""

import argparse
import concurrent.futures
import hashlib
import hmac
import json
import time
import urllib.error
import urllib.request
from typing import Dict, Tuple


def sign_payload(secret: str, payload: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def send_request(url: str, headers: Dict[str, str], body: bytes, timeout: float) -> Tuple[int, float, str]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            elapsed = (time.perf_counter() - t0) * 1000.0
            snippet = resp.read(160).decode("utf-8", errors="replace")
            return resp.status, elapsed, snippet
    except urllib.error.HTTPError as e:
        elapsed = (time.perf_counter() - t0) * 1000.0
        snippet = e.read(160).decode("utf-8", errors="replace")
        return e.code, elapsed, snippet
    except Exception as exc:
        elapsed = (time.perf_counter() - t0) * 1000.0
        return 0, elapsed, str(exc)


def test_race_and_replay(url: str, secret: str, concurrency: int, timeout: float) -> None:
    event_id = f"evt_probe_{int(time.time() * 1000)}"
    payload_obj = {
        "id": event_id,
        "type": "payment.settled",
        "amount": 1000,
        "currency": "USD",
        "timestamp": int(time.time()),
    }
    body = json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
    sig = sign_payload(secret, body)

    headers = {
        "Content-Type": "application/json",
        "X-Webhook-Signature": f"sha256={sig}",
        "X-Event-ID": event_id,
    }

    print(f"[*] Firing {concurrency} synchronized requests with identical Event-ID ({event_id})...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(send_request, url, headers, body, timeout) for _ in range(concurrency)]
        results = [f.result() for f in futures]

    accepted = sum(1 for status, _, _ in results if 200 <= status < 300)
    for idx, (status, ms, snippet) in enumerate(results, 1):
        print(f"  [#{idx:02d}] HTTP {status} ({ms:.1f} ms) -> {snippet!r}")

    if accepted > 1:
        print(f"[!] VULNERABLE: {accepted}/{concurrency} identical signed events accepted (Race / Replay flaw).")
    else:
        print("[+] PASS: Endpoint enforced idempotency / replay protection.")

    print("[*] Testing stale timestamp replay (15 minutes old)...")
    stale_obj = dict(payload_obj, timestamp=int(time.time()) - 900)
    stale_body = json.dumps(stale_obj, separators=(",", ":")).encode("utf-8")
    stale_headers = dict(headers, **{"X-Webhook-Signature": f"sha256={sign_payload(secret, stale_body)}"})
    status, ms, snippet = send_request(url, stale_headers, stale_body, timeout)
    print(f"  [STALE] HTTP {status} ({ms:.1f} ms) -> {snippet!r}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Webhook Race-Condition & Replay Security Probe")
    parser.add_argument("--url", required=True, help="Target authorized webhook endpoint URL")
    parser.add_argument("--secret", default="test_signing_secret", help="HMAC-SHA256 signing secret")
    parser.add_argument("--concurrency", type=int, default=10, help="Number of simultaneous race requests")
    parser.add_argument("--timeout", type=float, default=5.0, help="Request timeout in seconds")
    args = parser.parse_args()

    test_race_and_replay(args.url, args.secret, args.concurrency, args.timeout)


if __name__ == "__main__":
    main()
