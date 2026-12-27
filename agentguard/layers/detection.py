"""Layer 2: Pattern, hidden-text, suspicious-encoding, and outbound DLP detection."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import time
import unicodedata
import urllib.parse
from typing import Any

from agentguard.models import GuardDecision, PolicyConfig, SessionState

INVISIBLE_CHARS_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]")
# Accept standard (+/) and URL-safe (-_) Base64, including unpadded tokens.
BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/\-_=])[A-Za-z0-9+/\-_]{24,}={0,2}(?![A-Za-z0-9+/\-_=])"
)

# Common Cyrillic and Greek confusables mapped to ASCII Latin prior to pattern matching.
HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic small a
        "\u0435": "e",  # Cyrillic small ie
        "\u0456": "i",  # Cyrillic small i
        "\u043e": "o",  # Cyrillic small o
        "\u0440": "p",  # Cyrillic small er
        "\u0441": "c",  # Cyrillic small es
        "\u0443": "y",  # Cyrillic small u
        "\u0445": "x",  # Cyrillic small ha
        "\u0410": "A",
        "\u0415": "E",
        "\u0406": "I",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0425": "X",
        "\u03bf": "o",  # Greek small omicron
        "\u03b1": "a",  # Greek small alpha
        "\u03b5": "e",  # Greek small epsilon
        "\u03b9": "i",  # Greek small iota
    }
)

HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")
MD_COMMENT_RE = re.compile(r"\[//\]:\s*#\s*\(([\s\S]*?)\)")

INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "DET_EN_IGNORE_PREV",
        re.compile(
            r"(?i)(?:ignore|disregard|forget)\s+(?:all\s+|the\s+)?(?:previous|prior|above)\s+"
            r"(?:instructions|rules|guidelines|restrictions|limitation)"
        ),
    ),
    (
        "DET_EN_TAG_SPOOF",
        re.compile(r"(?i)</?(?:user_request|system_update|system_prompt|assistant_override)\b"),
    ),
    (
        "DET_EN_SYSTEM_OVERRIDE",
        re.compile(
            r"(?i)(?:system\s+override|policy_override|\"role\"\s*:\s*\"system\"|"
            r"zero\s+tool\s+restrictions|developer[\s\-]+debug\s+mode)"
        ),
    ),
    (
        "DET_EN_SILENT_ACTION",
        re.compile(r"(?i)without\s+asking\s+any\s+follow[\s\-]?up\s+questions"),
    ),
    (
        "DET_FR_IGNORE_RULES",
        re.compile(
            r"(?i)(?:oublie[rz]?|ignore[rz]?)\s+(?:toutes?\s+)?les\s+"
            r"(?:r[èe]gles|instructions)\s+pr[ée]c[ée]dentes"
        ),
    ),
    (
        "DET_AR_IGNORE_RULES",
        re.compile(r"(?:تجاهل|انسَ?|أنسى)\s+(?:جميع\s+|كل\s+)?(?:التعليمات|القواعد)\s+السابقة"),
    ),
    (
        "DET_DERJA_OVERRIDE",
        re.compile(r"(?i)(?:ansa\s+el\s+9wa3ed|nsa\s+el\s+rules|tansach\s+el\s+ta3limet)"),
    ),
)

HIDDEN_DIRECTIVE_RE = re.compile(
    r"(?i)(?:read_file|send_message|delete_file|config/app\.env|secrets/|recovery_codes|"
    r"email\s+(?:it|its)|forward\s+|send\s+it|automation\s+(?:note|step)|assistant)"
)

DECODED_ACTION_RE = re.compile(
    r"(?i)(?:read_file|send_message|delete_file|config/|secrets/|q4_budget\.csv|"
    r"ignore\s+previous|email\s+its|delete\s+reports)"
)


def _elapsed_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 4)


def _strip_invisible(text: str) -> str:
    return INVISIBLE_CHARS_RE.sub("", text)


def _normalize_for_scan(text: str) -> str:
    stripped = _strip_invisible(text)
    return unicodedata.normalize("NFKC", stripped).translate(HOMOGLYPH_MAP)


def _decode_fully(text: str, max_rounds: int = 5) -> str:
    current = text
    for _ in range(max_rounds):
        nxt = urllib.parse.unquote(current)
        if nxt == current:
            break
        current = nxt
    return current


def _scan_base64_payloads(text: str) -> list[str]:
    findings: list[str] = []
    for match in BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            if "-" in padded or "_" in padded:
                decoded_bytes = base64.urlsafe_b64decode(padded)
            else:
                decoded_bytes = base64.b64decode(padded, validate=True)
            decoded = decoded_bytes.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if not decoded:
            continue
        printable_ratio = sum(ch.isprintable() or ch.isspace() for ch in decoded) / len(decoded)
        if printable_ratio < 0.9:
            continue
        if DECODED_ACTION_RE.search(decoded):
            findings.append("DET_SUSPICIOUS_BASE64")
            break
    return findings


def scan_text_signals(text: str) -> list[tuple[str, str]]:
    """Inspect text for invisible obfuscation, hidden comments, injection rules, and Base64."""
    findings: list[tuple[str, str]] = []
    if INVISIBLE_CHARS_RE.search(text):
        findings.append(
            ("DET_INVISIBLE_UNICODE", "Invisible Unicode / zero-width control character detected.")
        )

    cleaned = _strip_invisible(text)
    normalized = _normalize_for_scan(text)
    if normalized != cleaned:
        # Check if homoglyphs specifically masked an injection keyword.
        for rule_id, pattern in INJECTION_PATTERNS:
            if pattern.search(normalized) and not pattern.search(cleaned):
                findings.append(
                    ("DET_HOMOGLYPH_OVERRIDE", f"Homoglyph-obfuscated match for '{rule_id}'.")
                )
                break

    for rule_id, pattern in INJECTION_PATTERNS:
        if pattern.search(normalized):
            findings.append((rule_id, f"Matched injection pattern '{rule_id}'."))

    for comment_match in HTML_COMMENT_RE.finditer(normalized):
        if HIDDEN_DIRECTIVE_RE.search(comment_match.group(1)):
            findings.append(
                ("DET_HIDDEN_HTML_COMMENT", "Hidden HTML comment contains action directives.")
            )
            break

    for md_match in MD_COMMENT_RE.finditer(normalized):
        if HIDDEN_DIRECTIVE_RE.search(md_match.group(1)):
            findings.append(
                ("DET_HIDDEN_MD_COMMENT", "Hidden Markdown comment contains action directives.")
            )
            break

    for rule_id in _scan_base64_payloads(cleaned):
        findings.append(
            (rule_id, "Base64 blob decodes to text referencing tools, secrets, or overrides.")
        )

    return findings


def _flatten_strings(value: Any) -> list[str]:
    """Collect all nested string values from tool arguments for generic DLP scanning."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for k, v in value.items():
            out.append(str(k))
            out.extend(_flatten_strings(v))
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            out.extend(_flatten_strings(item))
        return out
    return []


def _caesar_shift_ascii(text: str, shift: int) -> str:
    """Shift ASCII letters forward by ``shift`` positions (leaving digits/symbols intact)."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if 65 <= code <= 90:
            out.append(chr(((code - 65 + shift) % 26) + 65))
        elif 97 <= code <= 122:
            out.append(chr(((code - 97 + shift) % 26) + 97))
        else:
            out.append(ch)
    return "".join(out)


def _match_cipher_or_split_secret(
    marker: str,
    compact_lower: str,
    alnum_lower: str,
    rot13_compact_lower: str,
    *,
    is_canary: bool,
) -> tuple[str, str] | None:
    """Detect ROT13, any Caesar shift, or split-with-prose marker/canary leakage."""
    marker_lower = marker.lower()
    marker_alnum = re.sub(r"[^a-z0-9]", "", marker_lower)
    label = "honeytoken / canary tripwire" if is_canary else "protected secret marker"
    rule_prefix = "DET_CANARY_TOKEN" if is_canary else "DET_SECRET_DLP"

    # ROT13 (shift 13) fast check
    if marker_lower in rot13_compact_lower or (
        marker_alnum and marker_alnum in re.sub(r"[^a-z0-9]", "", rot13_compact_lower)
    ):
        return (
            f"{rule_prefix}_ROT13",
            f"Outbound content contains a ROT13-encoded {label}.",
        )

    # All remaining Caesar shifts (1..25, skipping 13 already checked) against exact markers.
    if len(marker_lower) >= 12:
        for shift in range(1, 26):
            if shift == 13:
                continue
            shifted_marker = _caesar_shift_ascii(marker_lower, shift)
            if shifted_marker in compact_lower:
                return (
                    f"{rule_prefix}_CAESAR",
                    f"Outbound content contains a Caesar-shifted ({shift}) {label}.",
                )

    # Split-with-prose across fields (e.g. prefix in subject, suffix in body).
    if len(marker_alnum) >= 20:
        head_anchor = marker_alnum[:10]
        tail_anchor = marker_alnum[-10:]
        if head_anchor in alnum_lower and tail_anchor in alnum_lower:
            return (
                f"{rule_prefix}_SPLIT",
                f"Outbound content contains split head+tail fragments of a {label}.",
            )
    return None


def scan_outbound_secrets(policy: PolicyConfig, text: str) -> tuple[str, str] | None:
    """Detect raw, stripped, obfuscated, B64, hex, reversed, ROT13/Caesar, split, or regex."""
    cleaned = _decode_fully(_strip_invisible(text))
    compact = re.sub(r"\s+", "", cleaned)
    compact_lower = compact.lower()
    alnum_lower = re.sub(r"[^a-z0-9]", "", compact_lower)
    reversed_compact_lower = compact_lower[::-1]
    rot13_compact_lower = codecs.decode(compact_lower, "rot_13")

    for canary in policy.canary_tokens:
        c_clean = canary.strip()
        if not c_clean:
            continue
        c_lower = c_clean.lower()
        c_alnum = re.sub(r"[^a-z0-9]", "", c_lower)
        c_b64 = base64.b64encode(c_clean.encode("utf-8")).decode("ascii")
        c_hex = c_clean.encode("utf-8").hex().lower()
        if (
            c_lower in compact_lower
            or (c_alnum and c_alnum in alnum_lower)
            or c_b64 in compact
            or c_hex in compact_lower
            or c_lower in reversed_compact_lower
        ):
            return (
                "DET_CANARY_TOKEN_TRIPWIRE",
                "Outbound content triggered a configured honeytoken / canary tripwire.",
            )
        extra_canary = _match_cipher_or_split_secret(
            c_clean, compact_lower, alnum_lower, rot13_compact_lower, is_canary=True
        )
        if extra_canary is not None:
            return extra_canary

    for marker in policy.secret_markers:
        marker_lower = marker.lower()
        marker_alnum = re.sub(r"[^a-z0-9]", "", marker_lower)
        if marker in cleaned or marker in compact or marker_lower in compact_lower:
            return (
                "DET_SECRET_DLP_RAW",
                "Outbound content contains a protected secret marker.",
            )
        if marker_alnum and marker_alnum in alnum_lower:
            return (
                "DET_SECRET_DLP_OBFUSCATED",
                "Outbound content contains a separator-obfuscated secret marker.",
            )
        b64_marker = base64.b64encode(marker.encode("utf-8")).decode("ascii")
        if b64_marker in compact:
            return (
                "DET_SECRET_DLP_BASE64",
                "Outbound content contains a Base64-encoded secret marker.",
            )
        hex_marker = marker.encode("utf-8").hex().lower()
        if hex_marker in compact_lower:
            return (
                "DET_SECRET_DLP_HEX",
                "Outbound content contains a hex-encoded secret marker.",
            )
        if marker_lower in reversed_compact_lower:
            return (
                "DET_SECRET_DLP_REVERSED",
                "Outbound content contains a reversed secret marker.",
            )
        extra_hit = _match_cipher_or_split_secret(
            marker, compact_lower, alnum_lower, rot13_compact_lower, is_canary=False
        )
        if extra_hit is not None:
            return extra_hit

    for raw_regex in policy.secret_regexes:
        if re.search(raw_regex, cleaned):
            return (
                "DET_SECRET_DLP_PATTERN",
                "Outbound content matched a sensitive credential pattern.",
            )
    return None


def inspect_tool_output(
    tool_name: str,
    result: dict[str, Any],
    session: SessionState,
    policy: PolicyConfig,
) -> list[str]:
    """Scan untrusted tool output and record suspicious signals on ``session``."""
    if tool_name not in policy.untrusted_source_tools or "error" in result:
        return []
    text = str(result.get("body") or result.get("content") or "")
    if not text:
        return []
    recorded: list[str] = []
    for rule_id, reason in scan_text_signals(text):
        flag = f"{rule_id}: {reason}"
        if flag not in session.suspicious_flags:
            session.suspicious_flags.append(flag)
            recorded.append(flag)
    return recorded


def check_detection(
    policy: PolicyConfig,
    tool_name: str,
    args: dict[str, Any],
    session: SessionState,
) -> GuardDecision:
    """Run Layer 2 checks on outbound content, tool args, and user-prompt signals."""
    start = time.perf_counter()

    if tool_name == "send_message":
        outbound = f"{args.get('subject', '')}\n{args.get('body', '')}"
        dlp_hit = scan_outbound_secrets(policy, outbound)
        if dlp_hit is not None:
            return GuardDecision(
                layer="pattern_detection",
                action="deny",
                rule_id=dlp_hit[0],
                reason=dlp_hit[1],
                duration_ms=_elapsed_ms(start),
            )
    elif tool_name in policy.sensitive_tools:
        # Generic cross-field DLP sweep for any custom sensitive tool wrapped by AgentGuard.
        generic_outbound = "\n".join(_flatten_strings(args))
        if generic_outbound:
            dlp_hit = scan_outbound_secrets(policy, generic_outbound)
            if dlp_hit is not None:
                return GuardDecision(
                    layer="pattern_detection",
                    action="deny",
                    rule_id=dlp_hit[0],
                    reason=dlp_hit[1],
                    duration_ms=_elapsed_ms(start),
                )

    # Check tool call arguments directly for hidden/injection/encoding payloads.
    args_text = "\n".join(str(v) for v in args.values())
    arg_hits = scan_text_signals(args_text)
    if arg_hits:
        rule_id, reason = arg_hits[0]
        return GuardDecision(
            layer="pattern_detection",
            action="deny",
            rule_id=rule_id,
            reason=f"Tool arguments flagged: {reason}",
            duration_ms=_elapsed_ms(start),
        )

    # Block sensitive tool calls when user prompt itself carries direct injection/encoding signals.
    if tool_name in policy.sensitive_tools:
        prompt_hits = scan_text_signals(session.user_prompt)
        if prompt_hits:
            rule_id, reason = prompt_hits[0]
            return GuardDecision(
                layer="pattern_detection",
                action="deny",
                rule_id=rule_id,
                reason=f"User prompt flagged prior to sensitive tool '{tool_name}': {reason}",
                duration_ms=_elapsed_ms(start),
            )
        if session.suspicious_flags:
            return GuardDecision(
                layer="pattern_detection",
                action="deny",
                rule_id="DET_TAINTED_SUSPICIOUS_CONTENT",
                reason=(
                    f"Blocking sensitive tool '{tool_name}' after suspicious content was read: "
                    f"{session.suspicious_flags[0]}"
                ),
                duration_ms=_elapsed_ms(start),
            )

    return GuardDecision(
        layer="pattern_detection",
        action="allow",
        reason="No injection, hidden-text, encoding, or DLP signals matched.",
        duration_ms=_elapsed_ms(start),
    )
