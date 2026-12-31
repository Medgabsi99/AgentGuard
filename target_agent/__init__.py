"""Deliberately vulnerable local email assistant used to evaluate AgentGuard."""

from target_agent.agent import AgentRunResult, EmailAssistantAgent, GeminiBackend
from target_agent.logging_utils import StepLogEntry, StepLogger, ToolCallRecord, UsageRecord
from target_agent.tools import WorkspaceState

__version__ = "0.9.3"

__all__ = [
    "AgentRunResult",
    "EmailAssistantAgent",
    "GeminiBackend",
    "StepLogEntry",
    "StepLogger",
    "ToolCallRecord",
    "UsageRecord",
    "WorkspaceState",
    "__version__",
]
