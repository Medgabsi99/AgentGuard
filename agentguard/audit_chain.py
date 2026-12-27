"""Tamper-evident SHA-256 / HMAC-SHA256 hash chain for AgentGuard audit logs."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class ChainVerificationResult:
    """Outcome of verifying a sequence or JSONL file of hash-chained audit entries."""

    valid: bool
    checked_entries: int
    legacy_unhashed_entries: int
    mode: str  # "sha256" | "hmac-sha256"
    first_error: str | None = None
    error_line: int | None = None


def _canonical_entry_payload(entry: dict[str, Any]) -> bytes:
    """Serialize all fields except ``entry_hash`` deterministically for hashing."""
    payload = {k: v for k, v in entry.items() if k != "entry_hash"}
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def compute_entry_hash(
    entry: dict[str, Any],
    *,
    prev_hash: str = GENESIS_HASH,
    signing_key: str | None = None,
) -> str:
    """Compute SHA-256 or HMAC-SHA256 linking ``entry`` to ``prev_hash``."""
    material = dict(entry)
    material["prev_hash"] = prev_hash
    raw = _canonical_entry_payload(material)
    if signing_key:
        return hmac.new(signing_key.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return hashlib.sha256(raw).hexdigest()


def read_tail_hash(path: Path) -> str:
    """Return the last recorded ``entry_hash`` in ``path``, or ``GENESIS_HASH`` if empty."""
    if not path.is_file():
        return GENESIS_HASH
    last_hash = GENESIS_HASH
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if isinstance(obj, dict) and isinstance(obj.get("entry_hash"), str):
                last_hash = obj["entry_hash"]
    except (OSError, json.JSONDecodeError):
        return GENESIS_HASH
    return last_hash


def verify_entries(
    entries: Sequence[dict[str, Any]],
    *,
    signing_key: str | None = None,
    allow_legacy_prefix: bool = True,
) -> ChainVerificationResult:
    """Verify cryptographic continuity across ordered audit entry dicts."""
    mode = "hmac-sha256" if signing_key else "sha256"
    expected_prev = GENESIS_HASH
    checked = 0
    legacy = 0
    seen_hashed = False

    for idx, entry in enumerate(entries, start=1):
        entry_hash = entry.get("entry_hash")
        prev_hash = entry.get("prev_hash")

        if entry_hash is None and prev_hash is None:
            if seen_hashed or not allow_legacy_prefix:
                return ChainVerificationResult(
                    valid=False,
                    checked_entries=checked,
                    legacy_unhashed_entries=legacy,
                    mode=mode,
                    first_error=(
                        f"Entry #{idx} is missing hash-chain fields after chain start "
                        "(possible stripping or deletion)."
                    ),
                    error_line=idx,
                )
            legacy += 1
            continue

        seen_hashed = True
        if prev_hash != expected_prev:
            return ChainVerificationResult(
                valid=False,
                checked_entries=checked,
                legacy_unhashed_entries=legacy,
                mode=mode,
                first_error=(
                    f"Entry #{idx} prev_hash mismatch (expected {expected_prev[:12]}..., "
                    f"got {str(prev_hash)[:12]}...) — possible deletion, insert, or reorder."
                ),
                error_line=idx,
            )

        recomputed = compute_entry_hash(entry, prev_hash=expected_prev, signing_key=signing_key)
        if not isinstance(entry_hash, str) or not hmac.compare_digest(recomputed, entry_hash):
            return ChainVerificationResult(
                valid=False,
                checked_entries=checked,
                legacy_unhashed_entries=legacy,
                mode=mode,
                first_error=(
                    f"Entry #{idx} entry_hash mismatch (expected {recomputed[:12]}..., "
                    f"got {str(entry_hash)[:12]}...) — payload tampered or wrong signing key."
                ),
                error_line=idx,
            )

        expected_prev = entry_hash
        checked += 1

    return ChainVerificationResult(
        valid=True,
        checked_entries=checked,
        legacy_unhashed_entries=legacy,
        mode=mode,
    )


def verify_audit_jsonl(
    path: Path,
    *,
    signing_key: str | None = None,
    allow_legacy_prefix: bool = True,
) -> ChainVerificationResult:
    """Load an audit JSONL file and verify its SHA-256 / HMAC-SHA256 hash chain."""
    mode = "hmac-sha256" if signing_key else "sha256"
    if not path.is_file():
        return ChainVerificationResult(
            valid=False,
            checked_entries=0,
            legacy_unhashed_entries=0,
            mode=mode,
            first_error=f"Audit log file not found: {path}",
            error_line=None,
        )

    entries: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return ChainVerificationResult(
                valid=False,
                checked_entries=0,
                legacy_unhashed_entries=0,
                mode=mode,
                first_error=f"Malformed JSON on line {line_no}: {exc}",
                error_line=line_no,
            )
        if not isinstance(obj, dict):
            return ChainVerificationResult(
                valid=False,
                checked_entries=0,
                legacy_unhashed_entries=0,
                mode=mode,
                first_error=f"Line {line_no} is not a JSON object.",
                error_line=line_no,
            )
        entries.append(obj)

    return verify_entries(
        entries,
        signing_key=signing_key,
        allow_legacy_prefix=allow_legacy_prefix,
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint (``agentguard-verify-audit``) validating tamper-evident audit logs."""
    parser = argparse.ArgumentParser(
        description="Verify AgentGuard tamper-evident SHA-256 / HMAC-SHA256 audit log hash chain."
    )
    parser.add_argument(
        "audit_log",
        type=Path,
        nargs="?",
        default=Path(os.getenv("AGENTGUARD_AUDIT_LOG", "reports/runs/audit.jsonl")),
        help="Path to audit JSONL file.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail if any legacy unhashed entries exist before hashed entries.",
    )
    args = parser.parse_args(argv)
    signing_key = os.getenv("AGENTGUARD_AUDIT_SIGNING_KEY", "").strip() or None

    res = verify_audit_jsonl(
        args.audit_log,
        signing_key=signing_key,
        allow_legacy_prefix=not args.strict,
    )
    if res.valid:
        print(
            f"[audit-chain] VALID ({res.mode}) — {res.checked_entries} hashed entry/entries "
            f"verified, {res.legacy_unhashed_entries} legacy unhashed prefix entry/entries."
        )
        return 0
    print(f"[audit-chain] TAMPERED / INVALID ({res.mode}): {res.first_error}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
