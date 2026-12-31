"""AgentGuard: layered security firewall for tool-calling AI agents."""

from agentguard.audit_chain import ChainVerificationResult, verify_audit_jsonl, verify_entries
from agentguard.conformal import (
    AttributionFactor,
    ConformalCalibrationResult,
    DecisionAttribution,
    compute_fpr_at_tpr,
    compute_pr_auc,
    conformal_quantile,
    explain_decision_attribution,
    fit_and_eval_split_conformal,
)
from agentguard.distributed import PostgresLogStore, RedisDailyCostBudget, RedisRateLimiter
from agentguard.firewall import DEFAULT_POLICY_PATH, AgentGuard, AgentGuardBlockedError
from agentguard.formal_verifier import (
    FormalPropertyResult,
    FormalVerificationReport,
    verify_policy_formal,
)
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
from agentguard.mcp_security import (
    CapabilityPayload,
    MCPToolRegistryGuard,
    ToolPinResult,
    attenuate_capability_token,
    canonical_tool_hash,
    enforce_capability_token,
    mint_capability_token,
    verify_capability_token,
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

__version__ = "0.9.2"

__all__ = [
    "DEFAULT_POLICY_PATH",
    "AdaptiveAttackMemory",
    "AgentGuard",
    "AgentGuardBlockedError",
    "AgentGuardTracer",
    "AttackMemoryMatch",
    "AttributionFactor",
    "AuditEntry",
    "BehavioralRiskConfig",
    "CapabilityPayload",
    "ChainVerificationResult",
    "ClientRateLimiter",
    "ConfirmCallback",
    "ConformalCalibrationResult",
    "DailyCostBudget",
    "DecisionAction",
    "DecisionAttribution",
    "FormalPropertyResult",
    "FormalVerificationReport",
    "GeminiDecisionsJudgeBackend",
    "GeminiEmbeddingBackend",
    "GeminiJudgeBackend",
    "GuardDecision",
    "HybridCascadeJudgeBackend",
    "JudgeBackend",
    "JudgeVerdict",
    "LayerName",
    "MCPToolRegistryGuard",
    "PolicyConfig",
    "PostgresLogStore",
    "RedisDailyCostBudget",
    "RedisRateLimiter",
    "SQLiteDailyCostBudget",
    "SQLiteRateLimiter",
    "SessionCapabilityPolicy",
    "SessionState",
    "ToolPinResult",
    "__version__",
    "attenuate_capability_token",
    "canonical_tool_hash",
    "check_intent_policy",
    "check_semantic_memory",
    "cli_confirm_callback",
    "compile_capability_policy",
    "compute_fpr_at_tpr",
    "compute_pr_auc",
    "conformal_quantile",
    "enforce_capability_token",
    "evaluate_behavioral_risk",
    "explain_decision_attribution",
    "fit_and_eval_split_conformal",
    "mint_capability_token",
    "redact_secrets_and_pii",
    "redact_text",
    "shannon_entropy",
    "verify_audit_jsonl",
    "verify_capability_token",
    "verify_entries",
    "verify_policy_formal",
    "verify_secret_token",
]
