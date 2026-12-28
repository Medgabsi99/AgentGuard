"""AgentGuard: layered security firewall for tool-calling AI agents."""

from agentguard.audit_chain import ChainVerificationResult, verify_audit_jsonl, verify_entries
from agentguard.distributed import PostgresLogStore, RedisDailyCostBudget, RedisRateLimiter
from agentguard.firewall import DEFAULT_POLICY_PATH, AgentGuard, AgentGuardBlockedError
from agentguard.layers.behavioral_risk import (
    BehavioralRiskConfig,
    evaluate_behavioral_risk,
    shannon_entropy,
)
from agentguard.layers.confirmation import ConfirmCallback, cli_confirm_callback
from agentguard.layers.decisions_judge import GeminiDecisionsJudgeBackend
from agentguard.layers.hybrid_judge import HybridCascadeJudgeBackend
from agentguard.layers.intent_policy import (
    SessionCapabilityPolicy,
    check_intent_policy,
    compile_capability_policy,
)
from agentguard.layers.llm_judge import GeminiJudgeBackend, JudgeBackend, JudgeVerdict
from agentguard.layers.semantic_memory import (
    AdaptiveAttackMemory,
    AttackMemoryMatch,
    GeminiEmbeddingBackend,
    check_semantic_memory,
)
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

__version__ = "0.8.0"

__all__ = [
    "DEFAULT_POLICY_PATH",
    "AdaptiveAttackMemory",
    "AgentGuard",
    "AgentGuardBlockedError",
    "AgentGuardTracer",
    "AttackMemoryMatch",
    "AuditEntry",
    "BehavioralRiskConfig",
    "ChainVerificationResult",
    "ClientRateLimiter",
    "ConfirmCallback",
    "DailyCostBudget",
    "DecisionAction",
    "GeminiDecisionsJudgeBackend",
    "GeminiEmbeddingBackend",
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
    "SessionCapabilityPolicy",
    "SessionState",
    "__version__",
    "check_intent_policy",
    "check_semantic_memory",
    "cli_confirm_callback",
    "compile_capability_policy",
    "evaluate_behavioral_risk",
    "redact_secrets_and_pii",
    "redact_text",
    "shannon_entropy",
    "verify_audit_jsonl",
    "verify_entries",
    "verify_secret_token",
]
