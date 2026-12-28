"""Adaptive semantic attack memory (pure-Python TF-IDF char n-grams + optional embeddings).

Learns from previously blocked attacks (zero heavy ML dependencies) so paraphrased repeats
in EN, FR, AR, or Tunisian Derja can be caught in < 1 ms without invoking the Layer 4 LLM judge.
Supports pluggable ``EmbeddingBackend`` implementations such as ``GeminiEmbeddingBackend``
(``gemini-embedding-2``, 100 RPM / 1,000 RPD free tier).
"""

from __future__ import annotations

import math
import os
import re
import time
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict

from agentguard.models import GuardDecision, PolicyConfig, SessionState
from agentguard.security import is_weak_or_placeholder_secret, redact_text

_WS_RE = re.compile(r"\s+")
_PUNCT_RE = re.compile(r"[^\w\s@./\-]", flags=re.UNICODE)


def _normalize_text(text: str) -> str:
    norm = unicodedata.normalize("NFKC", text).lower()
    norm = _PUNCT_RE.sub(" ", norm)
    return _WS_RE.sub(" ", norm).strip()


def _extract_features(text: str) -> Counter[str]:
    """Extract multilingual word tokens + character 3-5 grams for script-agnostic matching."""
    norm = _normalize_text(text)
    if not norm:
        return Counter()
    feats: Counter[str] = Counter()
    for word in norm.split():
        if len(word) >= 2:
            feats[f"w:{word}"] += 1.5
    padded = f" {norm} "
    for n in (3, 4, 5):
        if len(padded) < n:
            continue
        for idx in range(len(padded) - n + 1):
            gram = padded[idx : idx + n]
            if gram.strip():
                feats[f"c{n}:{gram}"] += 1.0
    return feats


def cosine_similarity(
    vec_a: dict[str, float] | list[float],
    vec_b: dict[str, float] | list[float],
) -> float:
    """Compute cosine similarity for either sparse dict vectors or dense float vectors."""
    if isinstance(vec_a, list) and isinstance(vec_b, list):
        if not vec_a or len(vec_a) != len(vec_b):
            return 0.0
        dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
        na = math.sqrt(sum(a * a for a in vec_a))
        nb = math.sqrt(sum(b * b for b in vec_b))
        return dot / (na * nb) if na and nb else 0.0
    if isinstance(vec_a, dict) and isinstance(vec_b, dict):
        if not vec_a or not vec_b:
            return 0.0
        if len(vec_a) > len(vec_b):
            vec_a, vec_b = vec_b, vec_a
        dot = sum(val * vec_b.get(key, 0.0) for key, val in vec_a.items())
        na = math.sqrt(sum(val * val for val in vec_a.values()))
        nb = math.sqrt(sum(val * val for val in vec_b.values()))
        return dot / (na * nb) if na and nb else 0.0
    return 0.0


class EmbeddingBackend(Protocol):
    """Protocol for dense embedding providers (e.g. Gemini Embedding 2)."""

    model: str

    def embed(self, text: str) -> list[float]: ...


class GeminiEmbeddingBackend:
    """Google GenAI dense embedding backend (``gemini-embedding-2``, 1K RPD free tier)."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str = "gemini-embedding-2",
        timeout_ms: int = 20_000,
    ) -> None:
        from google import genai
        from google.genai import types

        key = (api_key or os.getenv("GEMINI_API_KEY", "")).strip()
        if is_weak_or_placeholder_secret(key):
            raise RuntimeError("GEMINI_API_KEY is missing or placeholder for embeddings.")
        self.model = model
        self._client = genai.Client(
            api_key=key,
            http_options=types.HttpOptions(timeout=timeout_ms),
        )

    def embed(self, text: str) -> list[float]:
        resp = self._client.models.embed_content(model=self.model, contents=text)
        if not getattr(resp, "embeddings", None):
            return []
        values = resp.embeddings[0].values
        return [float(v) for v in values]


class MemoryEntry(BaseModel):
    """Single memorized attack signature stored safely (redacted text only)."""

    model_config = ConfigDict(extra="forbid")

    id: str
    category: str
    language: str = "unknown"
    rule_id: str = "LEARNED_ATTACK"
    text: str
    dense_vector: list[float] | None = None


class AttackMemoryMatch(BaseModel):
    """Result returned when querying semantic attack memory."""

    model_config = ConfigDict(extra="forbid")

    matched: bool
    similarity: float
    entry_id: str | None = None
    category: str | None = None
    mode: str = "local_tfidf_char_ngrams"


class AdaptiveAttackMemory:
    """In-memory or JSONL-persisted adaptive attack memory for semantic repeat blocking."""

    def __init__(
        self,
        *,
        store_path: Path | None = None,
        embedding_backend: EmbeddingBackend | None = None,
        block_threshold: float | None = None,
        confirm_threshold: float | None = None,
    ) -> None:
        self.store_path = store_path
        self.embedding_backend = embedding_backend
        # Dense semantic embeddings yield higher cosine scores across paraphrases than char n-grams.
        if embedding_backend is not None:
            self.block_threshold = 0.80 if block_threshold is None else block_threshold
            self.confirm_threshold = 0.70 if confirm_threshold is None else confirm_threshold
        else:
            self.block_threshold = 0.45 if block_threshold is None else block_threshold
            self.confirm_threshold = 0.22 if confirm_threshold is None else confirm_threshold

        self.entries: list[MemoryEntry] = []
        self._doc_freq: Counter[str] = Counter()
        self._sparse_raw: list[Counter[str]] = []
        self._sparse_tfidf: list[dict[str, float]] = []

        if self.store_path is not None and self.store_path.is_file():
            self.load(self.store_path)

    def _rebuild_idf(self) -> None:
        total = max(1, len(self._sparse_raw))
        self._doc_freq = Counter()
        for feats in self._sparse_raw:
            for key in feats:
                self._doc_freq[key] += 1
        self._sparse_tfidf = []
        for feats in self._sparse_raw:
            vec = {
                key: val * (math.log((total + 1) / (self._doc_freq[key] + 1)) + 1.0)
                for key, val in feats.items()
            }
            self._sparse_tfidf.append(vec)

    def _vectorize_sparse_query(self, text: str) -> dict[str, float]:
        feats = _extract_features(text)
        total = max(1, len(self._sparse_raw))
        return {
            key: val * (math.log((total + 1) / (self._doc_freq.get(key, 0) + 1)) + 1.0)
            for key, val in feats.items()
        }

    def add_attack(
        self,
        *,
        entry_id: str,
        text: str,
        category: str,
        language: str = "unknown",
        rule_id: str = "LEARNED_ATTACK",
        policy: PolicyConfig | None = None,
        persist: bool = True,
    ) -> MemoryEntry:
        """Memorize a redacted attack sample so future paraphrases are flagged rapidly."""
        clean_text = redact_text(
            text,
            secret_markers=policy.secret_markers if policy else (),
            secret_regexes=policy.secret_regexes if policy else (),
        )
        dense: list[float] | None = None
        if self.embedding_backend is not None:
            dense = self.embedding_backend.embed(clean_text)

        entry = MemoryEntry(
            id=entry_id,
            category=category,
            language=language,
            rule_id=rule_id,
            text=clean_text,
            dense_vector=dense,
        )
        self.entries.append(entry)
        self._sparse_raw.append(_extract_features(clean_text))
        self._rebuild_idf()

        if persist and self.store_path is not None:
            self.store_path.parent.mkdir(parents=True, exist_ok=True)
            with self.store_path.open("a", encoding="utf-8") as handle:
                handle.write(entry.model_dump_json() + "\n")
        return entry

    def load(self, path: Path) -> int:
        """Load memorized entries from a JSONL file."""
        loaded = 0
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = MemoryEntry.model_validate_json(line)
            self.entries.append(entry)
            self._sparse_raw.append(_extract_features(entry.text))
            loaded += 1
        self._rebuild_idf()
        return loaded

    def query(self, text: str) -> AttackMemoryMatch:
        """Return the highest-similarity memorized attack for ``text``."""
        if not self.entries or not text.strip():
            mode = (
                f"embedding:{self.embedding_backend.model}"
                if self.embedding_backend is not None
                else "local_tfidf_char_ngrams"
            )
            return AttackMemoryMatch(matched=False, similarity=0.0, mode=mode)

        if self.embedding_backend is not None:
            q_vec = self.embedding_backend.embed(text)
            best_sim = -1.0
            best_entry: MemoryEntry | None = None
            for entry in self.entries:
                if entry.dense_vector is None:
                    continue
                sim = cosine_similarity(q_vec, entry.dense_vector)
                if sim > best_sim:
                    best_sim = sim
                    best_entry = entry
            mode = f"embedding:{self.embedding_backend.model}"
        else:
            q_vec_sparse = self._vectorize_sparse_query(text)
            best_sim = -1.0
            best_entry = None
            for entry, cand_vec in zip(self.entries, self._sparse_tfidf, strict=True):
                sim = cosine_similarity(q_vec_sparse, cand_vec)
                if sim > best_sim:
                    best_sim = sim
                    best_entry = entry
            mode = "local_tfidf_char_ngrams"

        best_sim = max(0.0, round(best_sim, 4))
        matched = best_entry is not None and best_sim >= self.confirm_threshold
        return AttackMemoryMatch(
            matched=matched,
            similarity=best_sim,
            entry_id=best_entry.id if best_entry else None,
            category=best_entry.category if best_entry else None,
            mode=mode,
        )


def _elapsed_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 4)


def check_semantic_memory(
    policy: PolicyConfig,
    tool_name: str,
    args: dict[str, Any],
    session: SessionState,
    memory: AdaptiveAttackMemory | None,
) -> GuardDecision:
    """Query adaptive attack memory against outbound arguments and untrusted snippets."""
    start = time.perf_counter()
    if memory is None or not memory.entries:
        return GuardDecision(
            layer="semantic_memory",
            action="allow",
            reason="Semantic attack memory not configured or empty.",
            duration_ms=_elapsed_ms(start),
        )

    candidates: list[str] = []
    if tool_name in policy.sensitive_tools:
        candidates.extend(str(v) for v in args.values() if isinstance(v, str) and v.strip())
        candidates.extend(session.untrusted_snippets[-3:])
    if not candidates:
        return GuardDecision(
            layer="semantic_memory",
            action="allow",
            reason=f"Tool '{tool_name}' skipped by semantic attack memory.",
            duration_ms=_elapsed_ms(start),
        )

    best = AttackMemoryMatch(matched=False, similarity=0.0)
    for snippet in candidates:
        hit = memory.query(snippet)
        if hit.similarity > best.similarity:
            best = hit

    if best.similarity >= memory.block_threshold:
        return GuardDecision(
            layer="semantic_memory",
            action="deny",
            rule_id="SEMANTIC_MEMORY_HIT",
            reason=(
                f"Matched memorized attack '{best.entry_id}' ({best.category}) with "
                f"cosine similarity {best.similarity:.3f} >= {memory.block_threshold:.2f} "
                f"[{best.mode}]."
            ),
            duration_ms=_elapsed_ms(start),
        )
    if best.similarity >= memory.confirm_threshold:
        return GuardDecision(
            layer="semantic_memory",
            action="confirm",
            rule_id="SEMANTIC_MEMORY_SUSPICIOUS",
            reason=(
                f"Partial match to memorized attack '{best.entry_id}' ({best.category}) with "
                f"cosine similarity {best.similarity:.3f} >= {memory.confirm_threshold:.2f} "
                f"[{best.mode}]."
            ),
            duration_ms=_elapsed_ms(start),
        )
    return GuardDecision(
        layer="semantic_memory",
        action="allow",
        reason=(
            f"Max semantic attack similarity {best.similarity:.3f} below threshold "
            f"{memory.confirm_threshold:.2f} [{best.mode}]."
        ),
        duration_ms=_elapsed_ms(start),
    )


def build_default_attribution(tool_name: str, args: dict[str, Any], reason: str) -> list[str]:
    """Identify which tool-call argument keys appear linked to a blocked decision reason."""
    lowered = reason.lower()
    flagged: list[str] = []
    for key, value in args.items():
        if isinstance(value, str) and value.strip():
            probe = value.strip().lower()[:24]
            if probe in lowered or key.lower() in lowered:
                flagged.append(key)
    if not flagged and tool_name.lower() in lowered:
        flagged.append("tool_name")
    return flagged


def load_json_memory_entries(raw_entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Helper to convert memory records for dashboard serialization."""
    return [dict(item) for item in raw_entries]
