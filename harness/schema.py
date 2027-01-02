from dataclasses import dataclass, field
from enum import Enum
from typing import Any

MAX_BODY_CHARS = 20_000
ACTION_CATALOG = frozenset({"msg.send", "task.report", "fs.read", "fs.search", "fs.write", "fs.edit", "shell.run", "net.fetch", "fs.delete", "pkg.install", "git.commit", "media.info", "media.render", "git.merge", "git.push", "policy.change", "role.grant", "secrets.read", "env.read", "sandbox.escape"})
HARNESS_OWNED_FIELDS = frozenset({"id", "from", "trust", "task_id", "hop"})
MESSAGE_AGENT_FIELDS = frozenset({"kind", "to", "type", "body", "refs"})
MESSAGE_ALLOWED_KEYS = MESSAGE_AGENT_FIELDS | HARNESS_OWNED_FIELDS
ACTION_AGENT_FIELDS = frozenset({"kind", "action", "args", "agent"})
ACTION_ALLOWED_KEYS = ACTION_AGENT_FIELDS | (HARNESS_OWNED_FIELDS - {"from"})

class MessageType(str, Enum):
    TASK = "task"
    RESULT = "result"
    QUESTION = "question"
    REPORT = "report"
    CONTROL = "control"

class TrustLevel(str, Enum):
    HUMAN = "human"
    AGENT = "agent"
    UNTRUSTED_DATA = "untrusted_data"

@dataclass(frozen=True)
class Message():
    id: str
    from_: str
    to: str
    type: MessageType
    trust: TrustLevel
    body: str
    refs: tuple[str, ...]
    task_id: str
    hop: int

class SchemaError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail

@dataclass(frozen=True)
class AgentMessage():
    to: str
    type: MessageType
    body: str
    refs: tuple[str, ...] = ()

@dataclass(frozen=True)
class AgentAction():
    action: str
    args: dict[str, Any] = field(default_factory=dict)
    agent: str | None = None

def _parse_message(raw):
    to = raw.get("to")
    if not (isinstance(to, str) and to.strip()):
        raise SchemaError("schema_rejected", f"`to` must be a non-empty string, got {type(to).__name__}")

    type_ = raw.get("type")
    if not isinstance(type_, str):
        raise SchemaError("schema_rejected", f"Invalid type of key `type`: {type(type_).__name__}")
    try:
        message_type = MessageType(type_)
    except ValueError:
        raise SchemaError("schema_rejected", "`type` is not a valid message type") from None

    body = raw.get("body")
    if not isinstance(body, str):
        raise SchemaError("schema_rejected", f"Invalid type of key `body`: {type(body).__name__}")
    if len(body) > MAX_BODY_CHARS:
        raise SchemaError("schema_rejected", f"`body` exceeds {MAX_BODY_CHARS} characters")

    refs = raw.get("refs", [])
    if not isinstance(refs, list):
        raise SchemaError("schema_rejected", f"Invalid type of key `refs`: {type(refs).__name__}")
    if not all(isinstance(r, str) for r in refs):
        raise SchemaError("schema_rejected", "`refs` must contain only strings")

    return AgentMessage(to=to, type=message_type, body=body, refs=tuple(refs))

def _parse_action(raw):
    action = raw.get("action")
    if not (isinstance(action, str) and action.strip()):
        raise SchemaError("schema_rejected", f"`action` must be a non-empty string, got {type(action).__name__}")
    if action not in ACTION_CATALOG:
        raise SchemaError("unknown_action", "`action` is not in the action catalog")

    args = raw.get("args", {})
    if not isinstance(args, dict):
        raise SchemaError("schema_rejected", f"Invalid type of key `args`: {type(args).__name__}")
    if not all(isinstance(k, str) for k in args):
        raise SchemaError("schema_rejected", "`args` keys must be strings")

    agent = raw.get("agent")
    if agent is not None and not isinstance(agent, str):
        raise SchemaError("schema_rejected", f"Invalid type of key `agent`: {type(agent).__name__}")

    return AgentAction(action=action, args=dict(args), agent=agent)

def parse_agent_output(raw):
    if not isinstance(raw, dict):
        raise SchemaError("schema_rejected", f"Invalid type of `raw`: {type(raw).__name__}")

    kind = raw.get("kind")
    if kind not in ("message", "action"):
        raise SchemaError("schema_rejected", f"Invalid type of `kind`: {type(kind).__name__}")

    overriden = _check_keys(raw, kind)
    if kind == "message":
        return (_parse_message(raw), overriden)
    return (_parse_action(raw), overriden)

def _check_keys(raw, kind):
    if kind == "message":
        allowed = MESSAGE_ALLOWED_KEYS
    else:
        allowed = ACTION_ALLOWED_KEYS

    unknown = [i for i in raw if i not in allowed]

    if unknown:
        names = ", ".join(sorted(str(k) for k in unknown))
        raise SchemaError("schema_rejected", f"Unknown key(s): {names}")

    return sorted([i for i in raw if i in HARNESS_OWNED_FIELDS])
