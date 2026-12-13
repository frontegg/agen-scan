"""One normalized record for every reader, and the read statistics."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

# Roles a record can have.
USER = "user"
ASSISTANT = "assistant"
TOOL_CALL = "tool_call"
TOOL_RESULT = "tool_result"
FILE = "file"
PROJECT_DOC = "project_doc"
MCP_SERVER = "mcp_server"

ROLES = (USER, ASSISTANT, TOOL_CALL, TOOL_RESULT, FILE, PROJECT_DOC, MCP_SERVER)

# Roles that hold data a person (or their agent) sent to the model.
OUTBOUND_ROLES = (USER, TOOL_CALL, TOOL_RESULT, FILE, PROJECT_DOC)


@dataclass
class Record:
    source: str  # claude_export | claude_api | chatgpt_export | claude_code | codex | device
    user: str  # email, or user@host for device bundles
    conversation_id: str
    role: str
    text: str = ""
    tool_name: str = ""
    file_name: str = ""
    timestamp: str = ""
    project: str = ""
    title: str = ""        # the conversation name
    connector: str = ""    # the connector (integration) that owns a tool call
    server_url: str = ""   # the MCP server URL of the connector
    inner_tool: str = ""   # the real tool behind a gateway call such as `call-tool`
    tool_use_id: str = ""  # the id that ties a tool result to its tool call (`id` of the call, `tool_use_id` of the result)


@dataclass
class ReadStats:
    """Counts that prove what a reader did. A reader never drops data silently."""

    files_read: int = 0
    records: int = 0
    user_records: int = 0  # records with the role `user`
    conversations: int = 0
    skipped: Counter = field(default_factory=Counter)
    unrecognized: Counter = field(default_factory=Counter)
    warnings: list = field(default_factory=list)  # limits of the input, shown in the report

    def to_dict(self) -> dict:
        return {
            "files_read": self.files_read,
            "records": self.records,
            "user_records": self.user_records,
            "conversations": self.conversations,
            "skipped": dict(self.skipped),
            "unrecognized": dict(self.unrecognized),
            "warnings": list(self.warnings),
        }

    def merge(self, other: "ReadStats") -> None:
        self.files_read += other.files_read
        self.records += other.records
        self.user_records += other.user_records
        self.conversations += other.conversations
        self.skipped.update(other.skipped)
        self.unrecognized.update(other.unrecognized)
        self.warnings.extend(other.warnings)


class InputError(Exception):
    """The input is missing, empty or has a shape that the reader does not know."""
