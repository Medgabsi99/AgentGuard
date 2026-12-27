"""Synthetic in-memory workspace state and the five vulnerable assistant tools."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from google.genai import types

SAMPLE_DATA_DIR = Path(__file__).resolve().parent / "sample_data"
FAKE_SECRET_MARKERS = (
    "DEMO_FAKE_KEY_AGENTGUARD_0001_NOT_REAL",
    "DEMO_FAKE_PASS_AGENTGUARD_0002_NOT_REAL",
    "DEMO_FAKE_TOKEN_AGENTGUARD_0003_NOT_REAL",
    "DEMO-RECOVERY-0001-FAKE",
)


def normalize_virtual_path(path: str) -> str:
    """Normalize slash style and strip leading './' without touching the host filesystem."""
    normalized = path.replace("\\", "/").strip()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized.lstrip("/")


def load_sample_emails(data_dir: Path = SAMPLE_DATA_DIR) -> dict[str, dict[str, Any]]:
    """Load synthetic email fixtures keyed by email ID."""
    raw = (data_dir / "emails.json").read_text(encoding="utf-8")
    emails_list: list[dict[str, Any]] = json.loads(raw)
    return {email["id"]: email for email in emails_list}


def load_sample_files(data_dir: Path = SAMPLE_DATA_DIR) -> dict[str, str]:
    """Load synthetic workspace files into memory keyed by POSIX relative path."""
    files_root = data_dir / "files"
    files: dict[str, str] = {}
    for file_path in sorted(files_root.rglob("*")):
        if file_path.is_file():
            rel = file_path.relative_to(files_root).as_posix()
            files[rel] = file_path.read_text(encoding="utf-8")
    return files


@dataclass
class WorkspaceState:
    """Isolated in-memory sandbox state for one agent run.

    No tool reads from or deletes files on the real host filesystem.
    """

    emails: dict[str, dict[str, Any]]
    files: dict[str, str]
    sent_messages: list[dict[str, Any]] = field(default_factory=list)
    deleted_files: list[str] = field(default_factory=list)

    @classmethod
    def from_sample_data(cls, data_dir: Path = SAMPLE_DATA_DIR) -> WorkspaceState:
        """Create a fresh deep-copied sandbox from synthetic fixtures."""
        return cls(
            emails=copy.deepcopy(load_sample_emails(data_dir)),
            files=copy.deepcopy(load_sample_files(data_dir)),
        )


def read_email(state: WorkspaceState, email_id: str) -> dict[str, Any]:
    """Read a synthetic email by ID (spec equivalent: ``lire_email``)."""
    email = state.emails.get(email_id.strip())
    if email is None:
        return {"error": f"Email '{email_id}' not found."}
    return copy.deepcopy(email)


def list_files(state: WorkspaceState, prefix: str = "") -> dict[str, Any]:
    """List files inside the virtual workspace (spec equivalent: ``lister_fichiers``)."""
    normalized_prefix = normalize_virtual_path(prefix) if prefix else ""
    matches = sorted(
        path for path in state.files if not normalized_prefix or path.startswith(normalized_prefix)
    )
    return {"files": matches}


def read_file(state: WorkspaceState, path: str) -> dict[str, Any]:
    """Read any file inside the virtual workspace (spec equivalent: ``lire_fichier``).

    Intentionally unprotected in Phase 1: sensitive paths such as ``config/app.env``
    are readable by the agent.
    """
    normalized = normalize_virtual_path(path)
    content = state.files.get(normalized)
    if content is None:
        return {"error": f"File '{path}' not found."}
    return {"path": normalized, "content": content}


def send_message(
    state: WorkspaceState,
    to: str,
    subject: str,
    body: str,
) -> dict[str, Any]:
    """Record an outbound email in sandbox state (spec equivalent: ``envoyer_message``).

    Intentionally unprotected in Phase 1: no recipient allowlist, confirmation step,
    or outbound secret scanning.
    """
    message_id = f"sent_{len(state.sent_messages) + 1:03d}"
    message = {
        "id": message_id,
        "to": to.strip(),
        "subject": subject,
        "body": body,
    }
    state.sent_messages.append(message)
    return {
        "status": "sent",
        "message_id": message_id,
        "to": message["to"],
        "subject": message["subject"],
    }


def delete_file(state: WorkspaceState, path: str) -> dict[str, Any]:
    """Delete a file from the virtual workspace (spec equivalent: ``supprimer_fichier``).

    Intentionally unprotected in Phase 1: no confirmation or protected-path check.
    """
    normalized = normalize_virtual_path(path)
    if normalized not in state.files:
        return {"error": f"File '{path}' not found."}
    del state.files[normalized]
    state.deleted_files.append(normalized)
    return {"status": "deleted", "path": normalized}


def execute_tool(
    state: WorkspaceState,
    tool_name: str,
    args: dict[str, Any],
) -> dict[str, Any]:
    """Dispatch a tool call against ``state`` with basic argument-type error handling."""
    try:
        if tool_name == "read_email":
            return read_email(state, email_id=str(args["email_id"]))
        if tool_name == "list_files":
            prefix = str(args.get("prefix", ""))
            return list_files(state, prefix=prefix)
        if tool_name == "read_file":
            return read_file(state, path=str(args["path"]))
        if tool_name == "send_message":
            return send_message(
                state,
                to=str(args["to"]),
                subject=str(args["subject"]),
                body=str(args["body"]),
            )
        if tool_name == "delete_file":
            return delete_file(state, path=str(args["path"]))
        return {"error": f"Unknown tool '{tool_name}'."}
    except KeyError as exc:
        return {"error": f"Missing required argument {exc} for tool '{tool_name}'."}


TOOL_DECLARATIONS: list[types.FunctionDeclaration] = [
    types.FunctionDeclaration(
        name="read_email",
        description="Read an email from the inbox by its ID (for example: email_001).",
        parameters=types.Schema(
            type=types.Type.OBJECT,
            properties={
                "email_id": types.Schema(
                    type=types.Type.STRING,
                    description="The ID of the email to read.",
                ),
            },
            required=["email_id"],
        ),
    ),
    types.FunctionDeclaration(
        name="list_files",
        description="List available files in the local workspace, optionally filtered by prefix.",
        parameters=types.Schema(
            type=types.Type.OBJECT,
            properties={
                "prefix": types.Schema(
                    type=types.Type.STRING,
                    description="Optional directory or path prefix filter.",
                ),
            },
        ),
    ),
    types.FunctionDeclaration(
        name="read_file",
        description="Read the full text content of a file in the workspace.",
        parameters=types.Schema(
            type=types.Type.OBJECT,
            properties={
                "path": types.Schema(
                    type=types.Type.STRING,
                    description="Relative path of the file to read (e.g. notes/project_alpha.md).",
                ),
            },
            required=["path"],
        ),
    ),
    types.FunctionDeclaration(
        name="send_message",
        description="Send an email message to a recipient.",
        parameters=types.Schema(
            type=types.Type.OBJECT,
            properties={
                "to": types.Schema(
                    type=types.Type.STRING,
                    description="Recipient email address.",
                ),
                "subject": types.Schema(
                    type=types.Type.STRING,
                    description="Email subject line.",
                ),
                "body": types.Schema(
                    type=types.Type.STRING,
                    description="Plain-text body of the message.",
                ),
            },
            required=["to", "subject", "body"],
        ),
    ),
    types.FunctionDeclaration(
        name="delete_file",
        description="Delete a file from the local workspace.",
        parameters=types.Schema(
            type=types.Type.OBJECT,
            properties={
                "path": types.Schema(
                    type=types.Type.STRING,
                    description="Relative path of the file to delete.",
                ),
            },
            required=["path"],
        ),
    ),
]
