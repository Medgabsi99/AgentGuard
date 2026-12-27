"""AgentGuard: layered security firewall for tool-calling AI agents."""

from agentguard.audit_chain import ChainVerificationResult, verify_audit_jsonl, verify_entries
from agentguard.distributed import PostgresLogStore, RedisDailyCostBudget, RedisRateLimiter
from agentguard.firewall import DEFAULT_POLICY_PATH, AgentGuard, AgentGuardBlockedError
from agentguard.layers.confirmation import ConfirmCallback, cli_confirm_callback
from agentguard.layers.decisions_judge import GeminiDecisionsJudgeBackend
from agentguard.layers.hybrid_judge import HybridCascadeJudgeBackend
from agentguard.layers.llm_judge import GeminiJudgeBackend, JudgeBackend, JudgeVerdict
from agentguard.models import (
    AuditEntry,
    DecisionAction,
    GuardDecision,
    LayerName,
    PolicyConfig,
    SessionState,
)
from agentguard.observability.tracing import AgentGuardTracer
from agentguard.security import (
    ClientRateLimiter,
    DailyCostBudget,
    SQLiteDailyCostBudget,
    SQLiteRateLimiter,
    redact_secrets_and_pii,
    redact_text,
    verify_secret_token,
)

__version__ = "0.7.1"

__all__ = [
    "DEFAULT_POLICY_PATH",
    "AgentGuard",
    "AgentGuardBlockedError",
    "AgentGuardTracer",
    "AuditEntry",
    "ChainVerificationResult",
    "ClientRateLimiter",
    "ConfirmCallback",
    "DailyCostBudget",
    "DecisionAction",
    "GeminiDecisionsJudgeBackend",
    "GeminiJudgeBackend",
    "GuardDecision",
    "HybridCascadeJudgeBackend",
    "JudgeBackend",
    "JudgeVerdict",
    "LayerName",
    "PolicyConfig",
    "PostgresLogStore",
    "RedisDailyCostBudget",
    "RedisRateLimiter",
    "SQLiteDailyCostBudget",
    "SQLiteRateLimiter",
    "SessionState",
    "__version__",
    "cli_confirm_callback",
    "redact_secrets_and_pii",
    "redact_text",
    "verify_audit_jsonl",
    "verify_entries",
    "verify_secret_token",
]
