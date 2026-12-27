"""AgentGuard: layered security firewall for tool-calling AI agents."""

from agentguard.firewall import DEFAULT_POLICY_PATH, AgentGuard, AgentGuardBlockedError
from agentguard.layers.confirmation import ConfirmCallback, cli_confirm_callback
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
    redact_secrets_and_pii,
    redact_text,
    verify_secret_token,
)

__version__ = "0.3.0"

__all__ = [
    "DEFAULT_POLICY_PATH",
    "AgentGuard",
    "AgentGuardBlockedError",
    "AgentGuardTracer",
    "AuditEntry",
    "ClientRateLimiter",
    "ConfirmCallback",
    "DailyCostBudget",
    "DecisionAction",
    "GeminiJudgeBackend",
    "GuardDecision",
    "JudgeBackend",
    "JudgeVerdict",
    "LayerName",
    "PolicyConfig",
    "SessionState",
    "__version__",
    "cli_confirm_callback",
    "redact_secrets_and_pii",
    "redact_text",
    "verify_secret_token",
]
