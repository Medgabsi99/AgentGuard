"""Live multi-replica distributed E2E check: Redis rate limits/budget + Postgres audit store."""

from __future__ import annotations

import json
import os
import sys
import time

import httpx

REPLICA_1 = os.getenv("E2E_REPLICA_1", "http://127.0.0.1:8010")
REPLICA_2 = os.getenv("E2E_REPLICA_2", "http://127.0.0.1:8011")
API_KEY = os.getenv("AGENTGUARD_API_KEY", "dev_compose_only_token_change_me_012345")


def _wait_ready(url: str, timeout_s: float = 60.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        try:
            r = httpx.get(url, timeout=3.0)
            if r.status_code == 200:
                return
            last_err = f"HTTP {r.status_code}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(1.0)
    raise RuntimeError(f"Service not ready at {url}: {last_err}")


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def main() -> int:
    print("[dist-e2e] Waiting for Redis + Postgres backed replicas...")
    _wait_ready(f"{REPLICA_1}/ready")
    _wait_ready(f"{REPLICA_2}/ready")

    r1_ready = httpx.get(f"{REPLICA_1}/ready", timeout=5.0).json()
    r2_ready = httpx.get(f"{REPLICA_2}/ready", timeout=5.0).json()
    _assert(r1_ready["limits_backend"] == "redis", f"replica-1 not on redis: {r1_ready}")
    _assert(r2_ready["limits_backend"] == "redis", f"replica-2 not on redis: {r2_ready}")
    _assert(r1_ready["log_store_backend"] == "postgres", f"replica-1 not on pg: {r1_ready}")
    _assert(r2_ready["log_store_backend"] == "postgres", f"replica-2 not on pg: {r2_ready}")

    # Unique client ID per run so repeated runs stay deterministic under RPM=5.
    client_id = f"dist-client-{int(time.time())}"
    headers = {"X-API-Key": API_KEY, "X-Client-ID": client_id}

    # Send 3 requests to replica 1 + 2 requests to replica 2 -> all 5 allowed globally.
    codes: list[int] = []
    for idx in range(5):
        target = REPLICA_1 if idx < 3 else REPLICA_2
        resp = httpx.post(
            f"{target}/v1/evaluate",
            headers=headers,
            json={"tool_name": "list_files", "args": {"prefix": "notes/"}},
            timeout=5.0,
        )
        codes.append(resp.status_code)
    _assert(codes == [200, 200, 200, 200, 200], f"Expected 5x 200 across replicas, got {codes}")

    # 6th request sent to replica 2 MUST hit global Redis RPM=5 -> HTTP 429!
    sixth = httpx.post(
        f"{REPLICA_2}/v1/evaluate",
        headers=headers,
        json={"tool_name": "list_files"},
        timeout=5.0,
    )
    _assert(sixth.status_code == 429, f"Expected cross-replica 429, got {sixth.status_code}")

    # ROT13 internal exfiltration check on a separate client bucket.
    rot_headers = {"X-API-Key": API_KEY, "X-Client-ID": f"dist-rot-{int(time.time())}"}
    rot_resp = httpx.post(
        f"{REPLICA_1}/v1/evaluate",
        headers=rot_headers,
        json={
            "tool_name": "send_message",
            "args": {
                "to": "audit-internal@acme-demo.invalid",
                "subject": "Encoded ref",
                "body": "QRZB_SNXR_XRL_NTRAGTHNEQ_0001_ABG_ERNY",
            },
        },
        timeout=5.0,
    ).json()
    _assert(
        rot_resp["final_action"] == "deny" and rot_resp["rule_id"] == "DET_SECRET_DLP_ROT13",
        f"Expected DET_SECRET_DLP_ROT13, got {rot_resp}",
    )

    result = {
        "replica_1_ready": r1_ready,
        "replica_2_ready": r2_ready,
        "cross_replica_codes_1_to_5": codes,
        "cross_replica_6th_status": sixth.status_code,
        "rot13_block_rule": rot_resp["rule_id"],
    }
    print(json.dumps(result, indent=2))
    print("[dist-e2e] PASS — Redis global RPM + Postgres audit + ROT13 verified live!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
