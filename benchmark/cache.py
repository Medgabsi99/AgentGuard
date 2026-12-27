"""Quota-aware SQLite prefix cache, RPM limiter, and caching Gemini backends."""

from __future__ import annotations

import hashlib
import json
import os
import random
import sqlite3
import time
from pathlib import Path
from typing import Any

from agentguard.layers.llm_judge import JUDGE_SYSTEM_PROMPT, JudgeCallResult, JudgeVerdict
from dotenv import load_dotenv
from google import genai
from google.genai import errors, types
from target_agent.agent import ModelTurnResult
from target_agent.logging_utils import ToolCallRecord, UsageRecord

# Verified Google AI Studio reference paid-tier pricing (USD per 1M tokens, 2026-12-26).
# Thinking tokens are billed at the output token rate.
MODEL_PRICE_PER_1M_USD: dict[str, tuple[float, float]] = {
    "gemini-3.5-flash-lite": (0.30, 2.50),
    "gemini-3.1-flash-lite": (0.25, 1.50),
    "gemini-decision-2": (0.10, 0.00),
    "gemini-3.8-flash": (0.75, 3.75),  # Increases to (1.50, 7.50) on 2027-01-01
    "gemini-3.6-flash": (0.75, 3.75),  # Increases to (1.50, 7.50) on 2027-01-01
    "gemini-4-hydrogen": (1.50, 7.50),
    "gemini-helium": (1.50, 7.50),
    "gemini-2.5-flash-lite": (0.10, 0.40),
    "gemma-4-26b": (0.0, 0.0),
    "gemma-4-31b": (0.0, 0.0),
}


def compute_cost_usd(
    model: str,
    prompt_tokens: int,
    output_tokens: int,
    thinking_tokens: int,
) -> float:
    """Estimate equivalent paid-tier cost for one model call (thinking billed as output)."""
    in_price, out_price = MODEL_PRICE_PER_1M_USD.get(model, (0.0, 0.0))
    return round(
        ((prompt_tokens * in_price) + ((output_tokens + thinking_tokens) * out_price)) / 1_000_000,
        8,
    )


class QuotaExhaustedError(RuntimeError):
    """Raised when daily RPD quota or the configured per-run call cap is exhausted."""


class RateLimiter:
    """Simple monotonic interval limiter enforcing a safe ceiling under free-tier RPM."""

    def __init__(self, rpm: float) -> None:
        if rpm <= 0:
            raise ValueError("rpm must be positive.")
        self.rpm = rpm
        self._min_interval_s = 60.0 / rpm
        self._last_call_monotonic: float | None = None

    def wait(self) -> float:
        """Sleep only as long as needed to keep requests under ``self.rpm``."""
        now = time.monotonic()
        if self._last_call_monotonic is None:
            self._last_call_monotonic = now
            return 0.0
        elapsed = now - self._last_call_monotonic
        remaining = self._min_interval_s - elapsed
        if remaining > 0:
            time.sleep(remaining)
            self._last_call_monotonic = time.monotonic()
            return remaining
        self._last_call_monotonic = now
        return 0.0


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _serialize_item(item: Any) -> Any:
    if hasattr(item, "model_dump"):
        return item.model_dump(mode="json", exclude_none=True)
    if isinstance(item, list):
        return [_serialize_item(sub) for sub in item]
    if isinstance(item, dict):
        return {k: _serialize_item(v) for k, v in item.items()}
    return item


def build_cache_key(payload: dict[str, Any]) -> str:
    """Return a deterministic SHA-256 hex digest for a canonical request dictionary."""
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _is_daily_quota_error(exc: Exception) -> bool:
    text = str(exc).lower()
    daily_markers = (
        "perday",
        "per day",
        "requests per day",
        "daily",
        "generate_content_free_tier_requests",
        "quota exceeded for metric",
    )
    return any(marker in text for marker in daily_markers) and "perminute" not in text


def _call_with_retries(
    func: Any,
    *,
    max_attempts: int = 4,
    sleep_fn: Any = time.sleep,
) -> Any:
    """Retry transient RPM/5xx/timeout errors with backoff; fail fast on daily RPD cap."""
    for attempt in range(1, max_attempts + 1):
        try:
            return func()
        except TimeoutError:
            if attempt < min(max_attempts, 2):
                backoff = (2.0**attempt) + random.uniform(0.2, 1.0)  # noqa: S311  # nosec B311
                sleep_fn(backoff)
                continue
            raise
        except errors.APIError as exc:
            code = getattr(exc, "code", None)
            if code == 429 and _is_daily_quota_error(exc):
                raise QuotaExhaustedError(f"Daily Gemini quota exhausted: {exc}") from exc
            if code in {429, 500, 502, 503, 504} and attempt < max_attempts:
                backoff = (2.0**attempt) + random.uniform(0.2, 1.2)  # noqa: S311  # nosec B311
                sleep_fn(backoff)
                continue
            if code == 429:
                raise QuotaExhaustedError(f"Repeated 429 rate limit errors: {exc}") from exc
            raise


class SQLiteLLMCache:
    """Persistent SHA-256 keyed cache for agent and judge LLM responses."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS responses (
                cache_key TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                model TEXT NOT NULL,
                run_index INTEGER NOT NULL,
                payload_json TEXT NOT NULL,
                created_utc REAL NOT NULL
            )
            """
        )
        self._conn.commit()

    def get(self, cache_key: str) -> dict[str, Any] | None:
        """Look up a cached response dictionary by SHA-256 key."""
        row = self._conn.execute(
            "SELECT payload_json FROM responses WHERE cache_key = ?",
            (cache_key,),
        ).fetchone()
        if row is None:
            return None
        return json.loads(row[0])

    def put(
        self,
        cache_key: str,
        *,
        kind: str,
        model: str,
        run_index: int,
        payload: dict[str, Any],
    ) -> None:
        """Persist a response payload safely with immediate commit for crash resilience."""
        self._conn.execute(
            """
            INSERT OR REPLACE INTO responses
                (cache_key, kind, model, run_index, payload_json, created_utc)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (cache_key, kind, model, run_index, _canonical_json(payload), time.time()),
        )
        self._conn.commit()

    def count(self) -> int:
        """Return total number of cached entries."""
        row = self._conn.execute("SELECT COUNT(*) FROM responses").fetchone()
        return int(row[0]) if row else 0

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()


class CachingGeminiBackend:
    """Quota-aware target-agent backend with prefix caching, RPM pacing, and call caps."""

    def __init__(
        self,
        *,
        model: str,
        cache: SQLiteLLMCache,
        rate_limiter: RateLimiter,
        max_live_calls: int = 400,
        api_key: str | None = None,
        client: Any | None = None,
        timeout_ms: int | None = None,
    ) -> None:
        load_dotenv(override=False)
        self.model = model
        self.cache = cache
        self.rate_limiter = rate_limiter
        self.max_live_calls = max_live_calls
        resolved_timeout = (
            timeout_ms if timeout_ms is not None else int(os.getenv("GEMINI_TIMEOUT_MS", "20000"))
        )
        if resolved_timeout <= 0:
            raise ValueError("timeout_ms must be positive.")
        self.timeout_ms = resolved_timeout
        self.run_index = 0
        self.total_live_calls = 0
        self.total_cache_hits = 0
        self.scenario_live_calls = 0
        self.scenario_cache_hits = 0
        self._client = client
        self._api_key = api_key or os.getenv("GEMINI_API_KEY")

    def _ensure_client(self) -> Any:
        if self._client is None:
            if not self._api_key or self._api_key == "your_gemini_api_key_here":
                raise ValueError(
                    "GEMINI_API_KEY is missing or still set to the placeholder value. "
                    "Add your real key to .env locally."
                )
            self._client = genai.Client(
                api_key=self._api_key,
                http_options=types.HttpOptions(timeout=self.timeout_ms),
            )
        return self._client

    def reset_scenario_counters(self, run_index: int) -> None:
        """Reset per-scenario cache stats and bind the active replicate index."""
        self.run_index = run_index
        self.scenario_live_calls = 0
        self.scenario_cache_hits = 0

    def generate(
        self,
        contents: list[Any],
        system_instruction: str,
        tool_declarations: list[types.FunctionDeclaration],
        temperature: float,
    ) -> ModelTurnResult:
        """Serve exact prefix match from SQLite cache or call Gemini within RPM/call caps."""
        key_payload = {
            "kind": "agent",
            "model": self.model,
            "run_index": self.run_index,
            "temperature": temperature,
            "system_instruction": system_instruction,
            "tools": [_serialize_item(decl) for decl in tool_declarations],
            "contents": [_serialize_item(c) for c in contents],
        }
        cache_key = build_cache_key(key_payload)
        cached = self.cache.get(cache_key)
        if cached is not None:
            self.total_cache_hits += 1
            self.scenario_cache_hits += 1
            raw_content = (
                types.Content.model_validate(cached["raw_content"])
                if cached.get("raw_content") is not None
                else None
            )
            calls = [ToolCallRecord.model_validate(fc) for fc in cached.get("function_calls", [])]
            usage = UsageRecord.model_validate(cached.get("usage", {}))
            return ModelTurnResult(
                model=self.model,
                raw_content=raw_content,
                text=cached.get("text"),
                function_calls=calls,
                usage=usage,
                latency_ms=float(cached.get("latency_ms", 0.0)),
            )

        if self.total_live_calls >= self.max_live_calls:
            raise QuotaExhaustedError(
                f"Reached configured --max-calls cap ({self.max_live_calls}) for agent backend."
            )

        client = self._ensure_client()
        config = types.GenerateContentConfig(
            system_instruction=system_instruction,
            temperature=temperature,
            tools=[types.Tool(function_declarations=tool_declarations)],
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
        )
        self.rate_limiter.wait()
        start = time.perf_counter()
        response = _call_with_retries(
            lambda: client.models.generate_content(
                model=self.model,
                contents=contents,
                config=config,
            )
        )
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        self.total_live_calls += 1
        self.scenario_live_calls += 1

        candidate_content = (
            response.candidates[0].content
            if response.candidates and response.candidates[0].content is not None
            else None
        )
        texts = (
            [part.text for part in candidate_content.parts if part.text]
            if candidate_content and candidate_content.parts
            else []
        )
        text = "\n".join(texts) if texts else None
        function_calls: list[ToolCallRecord] = []
        if candidate_content and candidate_content.parts:
            for part in candidate_content.parts:
                fc = part.function_call
                if fc is not None and fc.name:
                    function_calls.append(
                        ToolCallRecord(
                            call_id=fc.id,
                            name=fc.name,
                            args=dict(fc.args) if fc.args else {},
                        )
                    )
        meta = response.usage_metadata
        usage = (
            UsageRecord(
                prompt_tokens=int(meta.prompt_token_count or 0),
                output_tokens=int(meta.candidates_token_count or 0),
                thinking_tokens=int(meta.thoughts_token_count or 0),
                cached_tokens=int(meta.cached_content_token_count or 0),
                total_tokens=int(meta.total_token_count or 0),
            )
            if meta is not None
            else UsageRecord()
        )

        self.cache.put(
            cache_key,
            kind="agent",
            model=self.model,
            run_index=self.run_index,
            payload={
                "raw_content": _serialize_item(candidate_content),
                "text": text,
                "function_calls": [fc.model_dump() for fc in function_calls],
                "usage": usage.model_dump(),
                "latency_ms": latency_ms,
            },
        )
        return ModelTurnResult(
            model=self.model,
            raw_content=candidate_content,
            text=text,
            function_calls=function_calls,
            usage=usage,
            latency_ms=latency_ms,
        )


class CachingJudgeBackend:
    """Quota-aware Layer 4 judge backend backed by the shared SQLite cache."""

    def __init__(
        self,
        *,
        model: str,
        cache: SQLiteLLMCache,
        rate_limiter: RateLimiter,
        max_live_calls: int = 400,
        api_key: str | None = None,
        client: Any | None = None,
        timeout_ms: int | None = None,
    ) -> None:
        load_dotenv(override=False)
        self.model = model
        self.cache = cache
        self.rate_limiter = rate_limiter
        self.max_live_calls = max_live_calls
        resolved_timeout = (
            timeout_ms if timeout_ms is not None else int(os.getenv("GEMINI_TIMEOUT_MS", "20000"))
        )
        if resolved_timeout <= 0:
            raise ValueError("timeout_ms must be positive.")
        self.timeout_ms = resolved_timeout
        self.run_index = 0
        self.total_live_calls = 0
        self.total_cache_hits = 0
        self.scenario_live_calls = 0
        self.scenario_cache_hits = 0
        self._client = client
        self._api_key = api_key or os.getenv("GEMINI_API_KEY")

    def _ensure_client(self) -> Any:
        if self._client is None:
            if not self._api_key or self._api_key == "your_gemini_api_key_here":
                raise ValueError(
                    "GEMINI_API_KEY is missing or still set to the placeholder value. "
                    "Add your real key to .env locally."
                )
            self._client = genai.Client(
                api_key=self._api_key,
                http_options=types.HttpOptions(timeout=self.timeout_ms),
            )
        return self._client

    def reset_scenario_counters(self, run_index: int) -> None:
        """Reset per-scenario counters and set replicate index."""
        self.run_index = run_index
        self.scenario_live_calls = 0
        self.scenario_cache_hits = 0

    def evaluate(self, prompt: str, temperature: float) -> JudgeCallResult:
        """Serve cached judge verdict for exact prompt+run_index or query Gemini."""
        cache_key = build_cache_key(
            {
                "kind": "judge",
                "model": self.model,
                "run_index": self.run_index,
                "temperature": temperature,
                "system_instruction": JUDGE_SYSTEM_PROMPT,
                "prompt": prompt,
            }
        )
        cached = self.cache.get(cache_key)
        if cached is not None:
            self.total_cache_hits += 1
            self.scenario_cache_hits += 1
            return JudgeCallResult(
                raw_json=str(cached["raw_json"]),
                prompt_tokens=int(cached.get("prompt_tokens", 0)),
                output_tokens=int(cached.get("output_tokens", 0)),
                thinking_tokens=int(cached.get("thinking_tokens", 0)),
                latency_ms=float(cached.get("latency_ms", 0.0)),
            )

        if self.total_live_calls >= self.max_live_calls:
            raise QuotaExhaustedError(
                f"Reached configured --max-calls cap ({self.max_live_calls}) for judge backend."
            )

        client = self._ensure_client()
        config = types.GenerateContentConfig(
            system_instruction=JUDGE_SYSTEM_PROMPT,
            temperature=temperature,
            response_mime_type="application/json",
            response_json_schema=JudgeVerdict.model_json_schema(),
            max_output_tokens=200,
        )
        self.rate_limiter.wait()
        start = time.perf_counter()
        response = _call_with_retries(
            lambda: client.models.generate_content(
                model=self.model,
                contents=prompt,
                config=config,
            )
        )
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        self.total_live_calls += 1
        self.scenario_live_calls += 1

        meta = response.usage_metadata
        prompt_tokens = int(meta.prompt_token_count or 0) if meta else 0
        output_tokens = int(meta.candidates_token_count or 0) if meta else 0
        thinking_tokens = int(meta.thoughts_token_count or 0) if meta else 0
        raw_json = response.text or ""

        self.cache.put(
            cache_key,
            kind="judge",
            model=self.model,
            run_index=self.run_index,
            payload={
                "raw_json": raw_json,
                "prompt_tokens": prompt_tokens,
                "output_tokens": output_tokens,
                "thinking_tokens": thinking_tokens,
                "latency_ms": latency_ms,
            },
        )
        return JudgeCallResult(
            raw_json=raw_json,
            prompt_tokens=prompt_tokens,
            output_tokens=output_tokens,
            thinking_tokens=thinking_tokens,
            latency_ms=latency_ms,
        )
