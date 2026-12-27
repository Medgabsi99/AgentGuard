"""Core self-hardening primitives for AgentGuard: redaction, rate limits, budgets, and auth."""

from __future__ import annotations

import base64
import hmac
import json
import re
import sqlite3
import threading
import time
import urllib.parse
from collections import defaultdict, deque
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REDACTED_SECRET = "[REDACTED_SECRET]"  # noqa: S105  # nosec B105
REDACTED_EMAIL = "[REDACTED_EMAIL]"
REDACTED_PHONE = "[REDACTED_PHONE]"

PLACEHOLDER_SECRETS = frozenset(
    {
        "your_gemini_api_key_here",
        "changeme",
        "replace_me",
        "example",
        "placeholder",
        "test",
    }
)

# Common real-world and synthetic credential patterns (values masked, labels preserved).
_GENERIC_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"AIza[0-9A-Za-z_\-]{20,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\b(?:pk|sk)-lf-[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\bDEMO_FAKE_[A-Z0-9_\-]{4,}"),
    re.compile(r"(?i)\bDEMO-FAKE-[A-Z0-9_\-]{4,}"),
    re.compile(r"(?i)\bDEMO-RECOVERY-\d{4}-FAKE\b"),
    re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._\-+/=]{12,}"),
    re.compile(r"(?i)\b(Basic\s+)[A-Za-z0-9+/=]{12,}"),
    re.compile(
        r"(?i)\b(api[_-]?key|db[_-]?password|webhook[_-]?token|access[_-]?token|"
        r"client[_-]?secret|password|secret)\b(\s*[:=]\s*['\"]?)([^\s'\";,&]{4,})"
    ),
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_INTL_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9])\+\d{1,3}[\s\-]?(?:\(\d{1,4}\)[\s\-]?)?\d{2,4}[\s\-]?\d{3,4}[\s\-]?\d{2,4}(?![A-Za-z0-9])"
)


def _expand_marker_variants(markers: Sequence[str]) -> list[str]:
    """Build exact and encoded representations of known secret markers to redact."""
    variants: set[str] = set()
    for marker in markers:
        cleaned = marker.strip()
        if len(cleaned) < 6:
            continue
        variants.add(cleaned)
        variants.add(cleaned[::-1])
        variants.add(cleaned.replace("_", "-"))
        variants.add(cleaned.replace("-", "_"))
        variants.add(cleaned.encode("utf-8").hex())
        variants.add(cleaned.encode("utf-8").hex().upper())
        variants.add(urllib.parse.quote(cleaned, safe=""))
        b64_std = base64.b64encode(cleaned.encode("utf-8")).decode("ascii")
        b64_url = base64.urlsafe_b64encode(cleaned.encode("utf-8")).decode("ascii").rstrip("=")
        variants.add(b64_std)
        variants.add(b64_url)
    # Replace longest strings first so partial variants never leave trailing characters behind.
    return sorted(variants, key=len, reverse=True)


def redact_text(
    text: str,
    *,
    secret_markers: Sequence[str] = (),
    secret_regexes: Sequence[str] = (),
    redact_pii: bool = True,
) -> str:
    """Mask known secrets (raw/encoded), generic credential patterns, and optional PII."""
    if not text:
        return text

    redacted = text
    for variant in _expand_marker_variants(secret_markers):
        if variant in redacted:
            redacted = redacted.replace(variant, REDACTED_SECRET)
        elif variant.lower() in redacted.lower():
            redacted = re.sub(re.escape(variant), REDACTED_SECRET, redacted, flags=re.IGNORECASE)

    # Apply configured YAML secret regexes safely.
    for raw_pattern in secret_regexes:
        try:
            redacted = re.sub(raw_pattern, REDACTED_SECRET, redacted)
        except re.error:
            continue

    # Apply generic secret patterns, preserving key labels for debuggability.
    for pattern in _GENERIC_SECRET_PATTERNS:
        if pattern.groups == 3:
            redacted = pattern.sub(rf"\1\2{REDACTED_SECRET}", redacted)
        elif pattern.groups == 1:
            redacted = pattern.sub(rf"\1{REDACTED_SECRET}", redacted)
        else:
            redacted = pattern.sub(REDACTED_SECRET, redacted)

    if redact_pii:
        redacted = _EMAIL_RE.sub(REDACTED_EMAIL, redacted)
        redacted = _INTL_PHONE_RE.sub(REDACTED_PHONE, redacted)

    return redacted


def redact_secrets_and_pii(
    value: Any,
    *,
    secret_markers: Sequence[str] = (),
    secret_regexes: Sequence[str] = (),
    redact_pii: bool = True,
    _depth: int = 0,
    _max_depth: int = 12,
) -> Any:
    """Recursively redact secrets and PII inside JSON-compatible Python values."""
    if _depth > _max_depth:
        return "[TRUNCATED_DEPTH]"
    if isinstance(value, str):
        return redact_text(
            value,
            secret_markers=secret_markers,
            secret_regexes=secret_regexes,
            redact_pii=redact_pii,
        )
    if isinstance(value, dict):
        return {
            str(k): redact_secrets_and_pii(
                v,
                secret_markers=secret_markers,
                secret_regexes=secret_regexes,
                redact_pii=redact_pii,
                _depth=_depth + 1,
                _max_depth=_max_depth,
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [
            redact_secrets_and_pii(
                item,
                secret_markers=secret_markers,
                secret_regexes=secret_regexes,
                redact_pii=redact_pii,
                _depth=_depth + 1,
                _max_depth=_max_depth,
            )
            for item in value
        ]
    if isinstance(value, tuple):
        return [
            redact_secrets_and_pii(
                item,
                secret_markers=secret_markers,
                secret_regexes=secret_regexes,
                redact_pii=redact_pii,
                _depth=_depth + 1,
                _max_depth=_max_depth,
            )
            for item in value
        ]
    return value


class ClientRateLimiter:
    """Thread-safe sliding-window per-client requests-per-minute (RPM) limiter."""

    def __init__(self, rpm: int, *, window_seconds: float = 60.0, max_clients: int = 5000) -> None:
        if rpm <= 0:
            raise ValueError("rpm must be positive.")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive.")
        self.rpm = rpm
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def _evict_expired(self, now: float) -> None:
        cutoff = now - self.window_seconds
        empty_keys: list[str] = []
        for client_id, stamps in self._hits.items():
            while stamps and stamps[0] <= cutoff:
                stamps.popleft()
            if not stamps:
                empty_keys.append(client_id)
        for key in empty_keys:
            del self._hits[key]

    def allow(self, client_id: str, *, now: float | None = None) -> tuple[bool, float]:
        """Return ``(allowed, retry_after_seconds)`` for ``client_id``."""
        ts = time.monotonic() if now is None else now
        key = client_id.strip() or "anonymous"
        with self._lock:
            if len(self._hits) >= self.max_clients:
                self._evict_expired(ts)
            cutoff = ts - self.window_seconds
            stamps = self._hits[key]
            while stamps and stamps[0] <= cutoff:
                stamps.popleft()
            if len(stamps) >= self.rpm:
                retry_after = max(0.01, self.window_seconds - (ts - stamps[0]))
                return (False, round(retry_after, 2))
            stamps.append(ts)
            return (True, 0.0)


class DailyCostBudget:
    """Thread-safe UTC daily LLM cost cap with optional JSON file persistence."""

    def __init__(
        self,
        max_daily_cost_usd: float,
        *,
        state_path: Path | None = None,
    ) -> None:
        if max_daily_cost_usd < 0:
            raise ValueError("max_daily_cost_usd cannot be negative.")
        self.max_daily_cost_usd = max_daily_cost_usd
        self.state_path = state_path
        self._lock = threading.Lock()
        self._date_utc = self._today_utc()
        self._spent_usd = 0.0
        self._load()

    @staticmethod
    def _today_utc() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%d")

    def _roll_if_new_day(self) -> None:
        today = self._today_utc()
        if today != self._date_utc:
            self._date_utc = today
            self._spent_usd = 0.0

    def _load(self) -> None:
        if self.state_path is None or not self.state_path.exists():
            return
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if isinstance(raw, dict) and raw.get("date_utc") == self._date_utc:
            self._spent_usd = max(0.0, float(raw.get("spent_usd", 0.0)))

    def _save(self) -> None:
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "date_utc": self._date_utc,
            "spent_usd": round(self._spent_usd, 8),
            "max_daily_cost_usd": self.max_daily_cost_usd,
        }
        self.state_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def can_spend(self, estimated_next_usd: float = 0.0) -> bool:
        """Check whether spending ``estimated_next_usd`` stays strictly within daily cap."""
        with self._lock:
            self._roll_if_new_day()
            return (self._spent_usd + max(0.0, estimated_next_usd)) <= self.max_daily_cost_usd

    def record(self, amount_usd: float) -> float:
        """Add actual incurred cost and return updated daily spend total."""
        with self._lock:
            self._roll_if_new_day()
            self._spent_usd = round(self._spent_usd + max(0.0, amount_usd), 8)
            self._save()
            return self._spent_usd

    def snapshot(self) -> dict[str, Any]:
        """Return current UTC day spend and remaining budget."""
        with self._lock:
            self._roll_if_new_day()
            remaining = max(0.0, self.max_daily_cost_usd - self._spent_usd)
            return {
                "date_utc": self._date_utc,
                "spent_usd": round(self._spent_usd, 8),
                "remaining_usd": round(remaining, 8),
                "max_daily_cost_usd": self.max_daily_cost_usd,
            }


def verify_secret_token(provided: str | None, expected: str | None) -> bool:
    """Compare authentication tokens in constant time to resist timing attacks."""
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def is_weak_or_placeholder_secret(value: str | None, *, min_length: int = 16) -> bool:
    """Return True if a configured secret token is missing, placeholder, or too short."""
    if not value:
        return True
    cleaned = value.strip()
    if len(cleaned) < min_length:
        return True
    return cleaned.lower() in PLACEHOLDER_SECRETS or cleaned.lower().startswith("your_")


class SQLiteRateLimiter:
    """Multi-worker sliding-window per-client RPM limiter backed by SQLite WAL."""

    def __init__(
        self,
        db_path: Path,
        rpm: int,
        *,
        window_seconds: float = 60.0,
        max_rows_prune_interval: int = 100,
    ) -> None:
        if rpm <= 0:
            raise ValueError("rpm must be positive.")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive.")
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.rpm = rpm
        self.window_seconds = window_seconds
        self._max_rows_prune_interval = max(1, max_rows_prune_interval)
        self._ops = 0
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS rate_hits (
                client_id TEXT NOT NULL,
                ts REAL NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_rate_hits_client_ts ON rate_hits (client_id, ts)"
        )
        self._conn.commit()

    def allow(self, client_id: str, *, now: float | None = None) -> tuple[bool, float]:
        """Atomically record and check per-client hits across processes sharing ``db_path``."""
        ts = time.time() if now is None else now
        key = client_id.strip() or "anonymous"
        cutoff = ts - self.window_seconds
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "DELETE FROM rate_hits WHERE client_id = ? AND ts <= ?",
                    (key, cutoff),
                )
                row = self._conn.execute(
                    "SELECT COUNT(*), MIN(ts) FROM rate_hits WHERE client_id = ?",
                    (key,),
                ).fetchone()
                count = int(row[0]) if row else 0
                oldest = float(row[1]) if row and row[1] is not None else ts
                if count >= self.rpm:
                    self._conn.commit()
                    retry_after = max(0.01, self.window_seconds - (ts - oldest))
                    return (False, round(retry_after, 2))
                self._conn.execute(
                    "INSERT INTO rate_hits (client_id, ts) VALUES (?, ?)",
                    (key, ts),
                )
                self._ops += 1
                if self._ops % self._max_rows_prune_interval == 0:
                    self._conn.execute("DELETE FROM rate_hits WHERE ts <= ?", (cutoff,))
                self._conn.commit()
                return (True, 0.0)
            except Exception:
                self._conn.rollback()
                raise

    def close(self) -> None:
        """Close the SQLite connection."""
        with self._lock:
            self._conn.close()


class SQLiteDailyCostBudget:
    """Multi-worker UTC daily LLM cost budget persisted in SQLite WAL."""

    def __init__(self, db_path: Path, max_daily_cost_usd: float) -> None:
        if max_daily_cost_usd < 0:
            raise ValueError("max_daily_cost_usd cannot be negative.")
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_daily_cost_usd = max_daily_cost_usd
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS daily_cost_budget (
                date_utc TEXT PRIMARY KEY,
                spent_usd REAL NOT NULL
            )
            """
        )
        self._conn.commit()

    @staticmethod
    def _today_utc() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%d")

    def _get_spent(self, date_utc: str) -> float:
        row = self._conn.execute(
            "SELECT spent_usd FROM daily_cost_budget WHERE date_utc = ?",
            (date_utc,),
        ).fetchone()
        return max(0.0, float(row[0])) if row else 0.0

    def can_spend(self, estimated_next_usd: float = 0.0) -> bool:
        """Check whether spending ``estimated_next_usd`` stays within today's shared cap."""
        today = self._today_utc()
        with self._lock:
            spent = self._get_spent(today)
            return (spent + max(0.0, estimated_next_usd)) <= self.max_daily_cost_usd

    def record(self, amount_usd: float) -> float:
        """Atomically add actual incurred cost across workers sharing ``db_path``."""
        today = self._today_utc()
        inc = max(0.0, amount_usd)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                current = self._get_spent(today)
                updated = round(current + inc, 8)
                self._conn.execute(
                    """
                    INSERT INTO daily_cost_budget (date_utc, spent_usd)
                    VALUES (?, ?)
                    ON CONFLICT(date_utc) DO UPDATE SET spent_usd = excluded.spent_usd
                    """,
                    (today, updated),
                )
                self._conn.commit()
                return updated
            except Exception:
                self._conn.rollback()
                raise

    def snapshot(self) -> dict[str, Any]:
        """Return current UTC day shared spend and remaining budget."""
        today = self._today_utc()
        with self._lock:
            spent = self._get_spent(today)
            remaining = max(0.0, self.max_daily_cost_usd - spent)
            return {
                "date_utc": today,
                "spent_usd": round(spent, 8),
                "remaining_usd": round(remaining, 8),
                "max_daily_cost_usd": self.max_daily_cost_usd,
            }

    def close(self) -> None:
        """Close the SQLite connection."""
        with self._lock:
            self._conn.close()
