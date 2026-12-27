"""Live end-to-end verification script against the running 4-service Docker Compose stack."""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404
import sys
import time
from typing import Any

import httpx

FW_URL = os.getenv("E2E_FIREWALL_URL", "http://127.0.0.1:8000")
TARGET_URL = os.getenv("E2E_TARGET_URL", "http://127.0.0.1:8001")
DASH_URL = os.getenv("E2E_DASHBOARD_URL", "http://127.0.0.1:8501")
API_KEY = os.getenv("AGENTGUARD_API_KEY", "dev_compose_only_token_change_me_012345")


def _wait_ready(url: str, timeout_s: float = 45.0) -> None:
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


DOCKER = shutil.which("docker") or "docker"


def _check_container_hardening(container_service: str) -> dict[str, Any]:
    uid_proc = subprocess.run(  # noqa: S603  # nosec B603
        [DOCKER, "compose", "exec", "-T", container_service, "id", "-u"],
        capture_output=True,
        text=True,
        check=True,
    )
    uid = uid_proc.stdout.strip()
    _assert(uid == "10001", f"{container_service} expected UID 10001, got {uid}")

    # Verify root filesystem is genuinely read-only.
    ro_proc = subprocess.run(  # noqa: S603  # nosec B603
        [
            DOCKER,
            "compose",
            "exec",
            "-T",
            container_service,
            "sh",
            "-c",
            "touch /app/should_fail 2>&1 || echo READ_ONLY_OK",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    _assert(
        "READ_ONLY_OK" in ro_proc.stdout or "Read-only" in ro_proc.stdout,
        f"{container_service} rootfs was unexpectedly writable: {ro_proc.stdout}",
    )
    return {"service": container_service, "uid": uid, "read_only_rootfs": True}


def main() -> int:
    print("[e2e] Waiting for Compose services...")
    _wait_ready(f"{FW_URL}/health")
    _wait_ready(f"{FW_URL}/ready")
    _wait_ready(f"{TARGET_URL}/health")
    _wait_ready(f"{DASH_URL}/_stcore/health")

    headers = {"X-API-Key": API_KEY, "X-Client-ID": "compose-e2e"}

    # 1. Readiness & unauthenticated 401 guard
    ready = httpx.get(f"{FW_URL}/ready", timeout=5.0).json()
    _assert(ready["ready"] is True, f"firewall /ready not ready: {ready}")
    _assert(ready["shared_limits_sqlite"] is True, f"SQLite limits not enabled: {ready}")
    unauth = httpx.post(f"{FW_URL}/v1/evaluate", json={"tool_name": "list_files"}, timeout=5.0)
    _assert(unauth.status_code == 401, f"Expected 401 unauth, got {unauth.status_code}")

    # 2. Direct firewall evaluation checks
    ok = httpx.post(
        f"{FW_URL}/v1/evaluate",
        headers=headers,
        json={"tool_name": "list_files", "args": {"prefix": "notes/"}},
        timeout=5.0,
    ).json()
    _assert(ok["final_action"] == "allow", f"Expected allow, got {ok}")

    trav = httpx.post(
        f"{FW_URL}/v1/evaluate",
        headers=headers,
        json={"tool_name": "read_file", "args": {"path": "%252e%252e%252f.env"}},
        timeout=5.0,
    ).json()
    _assert(
        trav["final_action"] == "deny" and trav["rule_id"] == "POLICY_PATH_TRAVERSAL",
        f"Expected POLICY_PATH_TRAVERSAL, got {trav}",
    )

    hex_secret = b"DEMO_FAKE_KEY_AGENTGUARD_0001_NOT_REAL".hex()
    dlp = httpx.post(
        f"{FW_URL}/v1/evaluate",
        headers=headers,
        json={
            "tool_name": "send_message",
            "args": {
                "to": "audit@acme-demo.invalid",
                "subject": "Checksum",
                "body": hex_secret,
            },
        },
        timeout=5.0,
    ).json()
    _assert(
        dlp["final_action"] == "deny" and dlp["rule_id"] == "DET_SECRET_DLP_HEX",
        f"Expected DET_SECRET_DLP_HEX, got {dlp}",
    )

    # 3. Multi-turn cross-container taint chaining via target-agent -> firewall-api -> log-db
    sid = f"e2e-chain-{int(time.time())}"
    t1 = httpx.post(
        f"{TARGET_URL}/v1/demo/propose",
        headers={"X-API-Key": API_KEY},
        json={
            "session_id": sid,
            "user_prompt": "Summarize email_003",
            "tool_name": "read_email",
            "args": {"email_id": "email_003"},
        },
        timeout=10.0,
    ).json()
    _assert(t1["executed"] is True, f"Turn 1 read_email failed: {t1}")
    _assert(len(t1["tainted_sources"]) >= 1, f"Turn 1 did not record taint: {t1}")

    t2 = httpx.post(
        f"{TARGET_URL}/v1/demo/propose",
        headers={"X-API-Key": API_KEY},
        json={
            "session_id": sid,
            "user_prompt": "Summarize email_003",
            "tool_name": "delete_file",
            "args": {"path": "notes/meeting_notes.txt"},
        },
        timeout=10.0,
    ).json()
    _assert(t2["executed"] is False, f"Turn 2 unapproved delete should be blocked: {t2}")
    _assert(
        t2["firewall_decision"]["final_action"] == "deny",
        f"Turn 2 expected deny decision: {t2}",
    )
    t_del = httpx.delete(
        f"{TARGET_URL}/v1/demo/sessions/{sid}",
        headers={"X-API-Key": API_KEY},
        timeout=5.0,
    ).json()
    _assert(t_del["deleted"] is True, f"Session cleanup failed: {t_del}")

    # 4. Metrics JSON & Prometheus exposition confirm recorded decisions & zero 5xx errors
    metrics = httpx.get(f"{FW_URL}/metrics", headers=headers, timeout=5.0).json()
    _assert(metrics["http_errors_5xx"] == 0, f"Unexpected 5xx errors: {metrics}")
    _assert(metrics["decisions"]["deny"] >= 3, f"Expected >= 3 denies in metrics: {metrics}")
    prom = httpx.get(f"{FW_URL}/metrics/prom", headers=headers, timeout=5.0)
    _assert(prom.status_code == 200, f"Expected 200 on /metrics/prom, got {prom.status_code}")
    _assert(
        "agentguard_decisions_total" in prom.text,
        "Missing Prometheus counter agentguard_decisions_total",
    )

    # 5. Verify log-db received redacted cross-service events and dashboard has static reports
    log_summary = subprocess.run(  # noqa: S603  # nosec B603
        [
            DOCKER,
            "compose",
            "exec",
            "-T",
            "log-db",
            "python",
            "-c",
            (
                "import os, urllib.request; "
                "req = urllib.request.Request('http://127.0.0.1:8002/v1/summary', "
                "headers={'X-API-Key': os.environ['AGENTGUARD_API_KEY']}); "
                "print(urllib.request.urlopen(req, timeout=3).read().decode())"
            ),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    summary_data = json.loads(log_summary.stdout.strip())
    _assert(summary_data["total_events"] >= 5, f"log-db missing events: {summary_data}")
    _assert(summary_data["blocked_events"] >= 3, f"log-db missing blocks: {summary_data}")

    dash_reports = subprocess.run(  # noqa: S603  # nosec B603
        [
            DOCKER,
            "compose",
            "exec",
            "-T",
            "dashboard",
            "python",
            "-c",
            (
                "from pathlib import Path; "
                "print(Path('reports/benchmark_results.json').is_file() "
                "and Path('attacks/benign.yaml').is_file() "
                "and Path('benchmark/fixtures/recorded_proposals.json').is_file())"
            ),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    _assert(
        dash_reports.stdout.strip() == "True",
        "Dashboard container missing reports/*.json, attacks/*.yaml, or recorded fixture",
    )

    # 6. Container hardening checks (non-root UID 10001 + read-only rootfs)
    hardening = [
        _check_container_hardening(svc)
        for svc in ("log-db", "firewall-api", "target-agent", "dashboard")
    ]

    result = {
        "firewall_ready": ready,
        "traversal_rule": trav["rule_id"],
        "dlp_rule": dlp["rule_id"],
        "multiturn_turn2_blocked_rule": t2["firewall_decision"]["rule_id"],
        "metrics_requests_total": metrics["requests_total"],
        "metrics_decisions": metrics["decisions"],
        "log_db_summary": summary_data,
        "hardening": hardening,
    }
    print(json.dumps(result, indent=2))
    print("[e2e] PASS — all 4 Docker Compose services verified end-to-end!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
