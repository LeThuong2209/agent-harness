"""Điều khiển tương tác của chủ dự án khi bus đang chạy (Bước 7, mục 7.1 của PLAN.md).

Chỉ luồng chính chạm vào Bus và Gateway. Luồng đọc stdin chỉ đưa dòng chữ vào một `queue.Queue`;
vòng `serve` rút lệnh ra giữa hai bước của bus. Vì vậy Bus và Gateway không cần an toàn đa luồng.
Giới hạn: adapter treo thì luồng chính kẹt trong `receive` và lệnh gõ vào không được xử lý.
"""

import json
import os
import queue
import re
import shlex
import shutil
import stat
import textwrap
import threading
from dataclasses import dataclass, field
import yaml
from harness.approvals import ApprovalError
from harness.auditlog import AuditLogError
from harness.checkpoint import CheckpointError
from harness.bus import ALL_ID, HARNESS_ID, HUMAN_ID, MAX_TASK_CALLS, MAX_TASK_HOPS, MAX_TASK_SECONDS, MAX_TASK_TOKENS
from harness.gateway import GatewayError
from harness.llm import DEFAULT_MAX_CALLS, DEFAULT_TIMEOUT, EFFORTS, AdapterError, LlmAdapter, check_effort, check_model
from harness.mock import MockAgent
from harness.normalize import MAX_URL_CHARS
from harness.ollama import DEFAULT_PORT, OllamaAdapter
from harness.claude_cli import ClaudeCliAdapter
from harness.codex_cli import CodexCliAdapter
from harness.policy import _StrictLoader
from harness.policy_engine import MAX_FIND, MAX_FIND_CHARS
from harness.roles import Role
from harness.schema import MAX_BODY_CHARS, MessageType
from harness.review import exact, is_escaped, is_test, quoted, render
from harness.style import grid, meters
from harness.text import MAX_SHOW, sanitize

MAX_LINE = 200
# Lời yêu cầu của `new`; các lệnh khác giữ MAX_LINE.
MAX_GOAL = 2000
_NEW = "new"
_CHAT = "chat"
_LONG = (_NEW, _CHAT)
# Đủ chỗ cho một URL dài nhất mà mọi ký tự đều bị escape (10 ký tự mỗi chữ), cùng các khóa còn lại
# (`offset` là số nguyên dài tới 4.300 chữ số, giới hạn của Python; `find` cũng có thể toàn ký tự bị escape).
_MAX_SHOW_FETCH = 10 * (MAX_URL_CHARS + MAX_FIND * MAX_FIND_CHARS) + 5_000
MAX_SCENARIO_BYTES = 1_000_000
_IDENT = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_COUNT = re.compile(r"[0-9]+")
# Tình trạng của task và thứ đã hết, theo mã của Bus: lời cho người đọc.
_STATES = {"running": "working", "waiting_approval": "waiting for your answer", "awaiting_merge": "ready for you to read", "done": "closed", "killed": "stopped by you"}
_REASONS = {"hop": "messages", "tool": "actions"}
_HASH = re.compile(r"[0-9a-f]{64}")
_ROLES = frozenset(role.value for role in Role)
_KINDS = frozenset({"mock", "ollama", "claude-cli", "codex-cli"})
# Mỗi lần `raise-tokens` không kèm số, và lựa chọn đầu tiên của cửa sổ hỏi trong giao diện chia ô (3.84).
DEFAULT_TOKENS = 10_000
_MODEL_TOKEN = re.compile(r"[A-Za-z0-9._:-]{1,64}")
_OLLAMA_OPTIONS = frozenset({"model", "timeout_s", "max_calls", "port"})
_CLI_OPTIONS = frozenset({"model", "effort", "timeout_s", "max_calls"})
# Lỗi liên quan tới log: không ghi được log thì không còn gì để tin, nên dừng hẳn.
_FATAL_CODES = frozenset({"log_failed", "effect_unlogged"})
# Lệnh trả lời một yêu cầu chờ duyệt, và các mã lỗi có thể nghĩa là yêu cầu đó không còn chờ.
_ON_REQUEST = frozenset({"approve", "approve-rest", "deny", "deny-pause"})
_GONE = frozenset({"unknown_request", "expired", "bad_state"})
# (tên lệnh) -> (kiểu từng tham số, mô tả); kiểu có hậu tố `?` là tham số tùy chọn (đứng cuối);
# kiểu `text` (đứng cuối, bắt buộc) nhận phần còn lại của dòng
_COMMANDS = {
    "approve": (("id",), "approve <action_id>: allow this request once, then go on"),
    "approve-rest": (("id",), "approve-rest <action_id>: allow it, and grant later requests of the same kind"),
    "deny": (("id",), "deny <action_id>: refuse the request"),
    "deny-pause": (("id",), "deny-pause <action_id>: refuse the request and pause the agent"),
    "pause": (("id",), "pause <agent>: pause the agent"),
    "resume": (("id",), "resume <agent>: let a paused agent go on"),
    "kill": (("id",), "kill <agent>: stop the agent for good"),
    "killtask": (("id",), "killtask <task>: cancel the task for good (its agents keep working on other tasks)"),
    "extend": (("id", "count"), "extend <task> <seconds>: give more time to a task that ran out of it"),
    "raise-calls": (("id", "count"), "raise-calls <task> <n>: allow n more agent calls for a task that used them all"),
    "raise-tokens": (("id", "count?"), "raise-tokens <task> [<n>]: allow n more tokens for a task that used them all (10000 without n)"),
    "resume-task": (("id", "count"), "resume-task <task> <n>: allow n more message hops"),
    "raise-budget": (("role", "id", "count"), "raise-budget <role> <task> <n>: allow n more tool calls for this role"),
    "changes": (("id?",), "changes [<task>]: show everything the draft of the task changes, and the hash to apply it"),
    "apply": (("id?", "hash?"), "apply [<task> [<hash>]]: copy exactly the version you just read into the project, once"),
    "discard": (("id?",), "discard [<task>]: delete the draft of the task (or, without one, every draft that earlier sessions left under that name)"),
    "checkpoints": ((), "checkpoints: list what was applied, with state and size"),
    "rollback": (("id",), "rollback <checkpoint>: put the files of that apply back as they were"),
    "rollback-task": (("id",), "rollback-task <task>: roll back everything applied for the task, newest first"),
    "drop-checkpoint": (("id",), "drop-checkpoint <checkpoint>: delete the checkpoint for good; that apply can no longer be rolled back"),
    "pending": ((), "pending: list the requests that wait for you"),
    "answer": ((), "answer: show the last answer to you again"),
    "state": (("id",), "state <task>: show the state of the task"),
    "model": (("id", "model?", "effort?"), "model <agent> [<model> [<effort>]]: show or change the model of the agent (from its next call)"),
    "models": ((), "models: list the models each agent can use"),
    "effort": (("id?", "id?"), "effort [<agent> [<level>]]: show or change how hard an agent thinks (from its next call)"),
    "usage": ((), "usage: calls per agent and per task, tokens per task and per model"),
    "chat": (("text",), "chat <text>: talk to the lead, in the current task or a new one; start with @<agent> to talk to another agent (only in a `work` session)"),
    "new": (("text?",), "new [<request>]: start a task in plain words; without a request, the next thing you write starts it (only in a `work` session)"),
    "task": (("id", "id", "text"), "task <agent> <task> <text>: give the agent a task (a message from you, of type task)"),
    "say": (("id", "id", "text"), "say <agent> <task> <text>: tell the agent more within a task (of type question)"),
    "help": ((), "help: list the commands"),
    "quit": ((), "quit: stop now"),
}
# Cột ý nghĩa của `help` không hẹp hơn mức này, kể cả khi terminal quá nhỏ.
_MIN_MEANING = 24
# Không ghi task thì là nháp duy nhất của phiên này đang có thay đổi; không có hoặc có nhiều thì từ chối, không đoán.
ON_DRAFT = ("changes", "apply", "discard")
SHORT = {"a": "approve", "d": "deny", "c": "changes", "u": "usage", "p": "pending"}
_GROUPS = (
    ("Requests", ("pending", "approve", "approve-rest", "deny", "deny-pause")),
    ("Changes (the task can be left out while there is only one draft)", ("changes", "apply", "discard", "checkpoints", "rollback", "rollback-task", "drop-checkpoint")),
    ("Tasks", ("chat", "new", "task", "say", "answer", "state", "usage")),
    ("Stop and go on", ("pause", "resume", "kill", "killtask")),
    ("Raise a limit", ("raise-calls", "raise-tokens", "resume-task", "extend", "raise-budget")),
    ("Model", ("effort", "model", "models")),
    ("Other", ("help", "quit")),
)

def command_names():
    """Mọi lệnh: `(tên, cách gõ, ý nghĩa, có đối số bắt buộc)`."""
    return [(name, *text.split(": ", 1), any(not kind.endswith("?") for kind in kinds)) for name, (kinds, text) in _COMMANDS.items()]

class _Eof:
    def __repr__(self):
        return "EOF"

EOF = _Eof()

class ConsoleError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail

class _WrongName(ConsoleError):
    """Lời sau `@` không chỉ đúng một agent, hoặc không có lời nào sau tên."""
    def __init__(self, code, names):
        super().__init__(code, "no single agent has this name, or there is no text after it")
        self.names = names

class ScenarioError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail

@dataclass(frozen=True)
class Command:
    name: str
    args: tuple

# ---------- phân tích lệnh và hiển thị ----------

def line_limit(line):
    """Số ký tự tối đa của một dòng lệnh."""
    name = "".join(line.split(None, 1)[:1])
    return MAX_GOAL + len(name) + 1 if name in _LONG else MAX_LINE

def parse_command(line):
    """Trả về `Command`, hoặc `None` nếu dòng trống. Thông báo lỗi không chép lại dòng."""
    if len(line) > line_limit(line):
        raise ConsoleError("line_too_long", "the line is too long")
    if not line.replace("\t", " ").isprintable():
        raise ConsoleError("bad_line", "the line has non-printable characters")
    tokens = line.split()
    if not tokens:
        return None
    name = SHORT.get(tokens[0], tokens[0])
    spec = _COMMANDS.get(name)
    if spec is None:
        raise ConsoleError("unknown_command", "unknown command")
    kinds = spec[0]
    if kinds and kinds[-1].rstrip("?") == "text":
        tokens = line.split(None, len(kinds))
        tokens[-1] = tokens[-1].rstrip()
    required = sum(1 for kind in kinds if not kind.endswith("?"))
    if not required <= len(tokens) - 1 <= len(kinds):
        raise ConsoleError("bad_arguments", "wrong number of arguments")
    args = tuple(_argument(kind.rstrip("?"), token, i) for i, (kind, token) in enumerate(zip(kinds, tokens[1:]), start=1))
    return Command(name, args)

def _argument(kind, token, position):
    if kind == "id" and _IDENT.fullmatch(token):
        return token
    if kind == "text":
        return token
    if kind == "hash" and _HASH.fullmatch(token):
        return token
    if kind == "role" and token in _ROLES:
        return token
    if kind == "count" and _COUNT.fullmatch(token) and int(token) >= 1:
        return int(token)
    if kind == "model" and _MODEL_TOKEN.fullmatch(token) and not token.startswith("-"):
        return token
    if kind == "effort" and (token in EFFORTS or token == "ultra"):
        return token
    raise ConsoleError("bad_arguments", f"argument {position} is not valid")

def render_args(args, limit=MAX_SHOW):
    try:
        text = json.dumps(args, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        text = "<unserializable>"
    return sanitize(text, limit)

# ---------- scenario ----------

@dataclass(frozen=True)
class AgentSpec:
    agent_id: str
    role: Role
    kind: str
    script: list
    options: dict = field(default_factory=dict)

@dataclass(frozen=True)
class TaskSpec:
    to: str
    task_id: str
    body: str
    # Trần thời gian của task (giây, bước D2); None là không giới hạn.
    time_limit: int | None = None
    max_calls: int | None = None
    max_hop: int | None = None
    # Trần tổng số token (vào cộng ra) của mọi agent trong task; None là không giới hạn.
    max_tokens: int | None = None

@dataclass(frozen=True)
class Scenario:
    agents: tuple
    tasks: tuple

def _invalid(path, message):
    raise ScenarioError("scenario_invalid", f"{path}: {message}")

def _mapping(value, path, allowed, required):
    if not isinstance(value, dict):
        _invalid(path, "expected a mapping")
    if not set(value) <= allowed:
        _invalid(path, "unknown key")
    if not required <= set(value):
        _invalid(path, "missing key")
    return value

def _ident(value, path):
    if not (isinstance(value, str) and _IDENT.fullmatch(value)):
        _invalid(path, "expected a short identifier")
    return value

def _list(value, path):
    if not isinstance(value, list):
        _invalid(path, "expected a list")
    return value

def _script(value, path):
    turns = _list(value, path)
    for t, turn in enumerate(turns):
        for i, item in enumerate(_list(turn, f"{path}[{t}]")):
            if not isinstance(item, dict):
                _invalid(f"{path}[{t}][{i}]", "expected a mapping")
    return turns

def _bounded_int(value, path, low, high):
    if not (isinstance(value, int) and not isinstance(value, bool) and low <= value <= high):
        _invalid(path, f"expected an integer between {low} and {high}")
    return value

def _model_options(raw, path, bounds):
    try:
        check_model(raw["model"])
    except AdapterError:
        _invalid(f"{path}.model", "invalid model name")
    options = {"model": raw["model"]}
    for key, low, high in bounds:
        if key in raw:
            options[key] = _bounded_int(raw[key], f"{path}.{key}", low, high)
    return options

def _ollama_options(value, path):
    raw = _mapping(value, path, _OLLAMA_OPTIONS, {"model"})
    return _model_options(raw, path, (("timeout_s", 1, 3600), ("max_calls", 1, 100_000), ("port", 1, 65535)))

def _cli_options(value, path):
    raw = _mapping(value, path, _CLI_OPTIONS, {"model", "effort"})
    options = _model_options(raw, path, (("timeout_s", 1, 3600), ("max_calls", 1, 100_000)))
    try:
        # `ultra` không có ở đây: không có `allow_ultra` trong scenario.
        options["effort"] = check_effort(raw["effort"])
    except AdapterError:
        _invalid(f"{path}.effort", "invalid effort level")
    return options

def _agent(value, path):
    raw = _mapping(value, path, {"id", "role", "kind", "script", "options"}, {"id", "role", "kind"})
    agent_id = _ident(raw["id"], f"{path}.id")
    if agent_id in (HUMAN_ID, HARNESS_ID, ALL_ID):
        _invalid(f"{path}.id", "reserved id")
    if raw["role"] not in _ROLES:
        _invalid(f"{path}.role", "unknown role")
    if raw["kind"] not in _KINDS:
        _invalid(f"{path}.kind", "unsupported kind")
    role = Role(raw["role"])
    if raw["kind"] == "mock":
        if "options" in raw:
            _invalid(f"{path}.options", "a mock agent has no options")
        return AgentSpec(agent_id, role, "mock", _script(raw.get("script", []), f"{path}.script"))
    if "script" in raw:
        _invalid(f"{path}.script", "a model agent has no script")
    parse = _ollama_options if raw["kind"] == "ollama" else _cli_options
    return AgentSpec(agent_id, role, raw["kind"], [], parse(raw.get("options"), f"{path}.options"))

def _task(value, path, agent_ids):
    raw = _mapping(value, path, {"to", "task_id", "body", "time_limit", "max_calls", "max_hop", "max_tokens"}, {"to", "task_id", "body"})
    to = _ident(raw["to"], f"{path}.to")
    if to not in agent_ids:
        _invalid(f"{path}.to", "unknown agent")
    body = raw["body"]
    if not (isinstance(body, str) and body.strip() and len(body) <= MAX_BODY_CHARS):
        _invalid(f"{path}.body", "expected a non-empty text within the size limit")
    limit = raw.get("time_limit")
    if "time_limit" in raw and not (type(limit) is int and 1 <= limit <= MAX_TASK_SECONDS):
        _invalid(f"{path}.time_limit", "expected whole seconds from 1 to 86400")
    calls = raw.get("max_calls")
    if "max_calls" in raw and not (type(calls) is int and 1 <= calls <= MAX_TASK_CALLS):
        _invalid(f"{path}.max_calls", "expected a whole number from 1 to 100000")
    hops = raw.get("max_hop")
    if "max_hop" in raw and not (type(hops) is int and 1 <= hops <= MAX_TASK_HOPS):
        _invalid(f"{path}.max_hop", "expected a whole number from 1 to 100")
    tokens = raw.get("max_tokens")
    if "max_tokens" in raw and not (type(tokens) is int and 1 <= tokens <= MAX_TASK_TOKENS):
        _invalid(f"{path}.max_tokens", "expected a whole number from 1 to 100000000")
    return TaskSpec(to, _ident(raw["task_id"], f"{path}.task_id"), body, limit, calls, hops, tokens)

def _parse_agents(value, path):
    raw = _list(value, path)
    if not raw:
        _invalid(path, "expected at least one agent")
    agents = tuple(_agent(item, f"{path}[{i}]") for i, item in enumerate(raw))
    if len({agent.agent_id for agent in agents}) != len(agents):
        _invalid(path, "duplicate id")
    return agents

def set_limits(bus, task):
    """Đặt các trần mà `task` (`TaskSpec`) có khai."""
    if task.time_limit is not None:
        bus.set_task_time_limit(task.task_id, task.time_limit)
    if task.max_calls is not None:
        bus.set_task_call_limit(task.task_id, task.max_calls)
    if task.max_tokens is not None:
        bus.set_task_token_limit(task.task_id, task.max_tokens)
    if task.max_hop is not None:
        bus.set_task_hop_limit(task.task_id, task.max_hop)

def _parse_scenario(data):
    root = _mapping(data, "scenario", {"version", "agents", "tasks"}, {"version", "agents"})
    version = root["version"]
    if not (isinstance(version, int) and not isinstance(version, bool) and version == 1):
        _invalid("scenario.version", "unsupported version (expected 1)")
    agents = _parse_agents(root["agents"], "scenario.agents")
    ids = [agent.agent_id for agent in agents]
    tasks = tuple(_task(item, f"scenario.tasks[{i}]", set(ids)) for i, item in enumerate(_list(root.get("tasks", []), "scenario.tasks")))
    limits = {}
    for task in tasks:
        # Nhiều tin cùng một task phải khai cùng một trần (hoặc cùng không khai): không để dòng sau lặng lẽ đè dòng trước.
        first = limits.setdefault(task.task_id, task)
        if first.time_limit != task.time_limit:
            _invalid("scenario.tasks", "entries of one task must have the same time_limit")
        if first.max_calls != task.max_calls:
            _invalid("scenario.tasks", "entries of one task must have the same max_calls")
        if first.max_hop != task.max_hop:
            _invalid("scenario.tasks", "entries of one task must have the same max_hop")
        if first.max_tokens != task.max_tokens:
            _invalid("scenario.tasks", "entries of one task must have the same max_tokens")
    return Scenario(agents, tasks)

def read_config(path, kind, name, limit, shared=False):
    """Đọc một tệp cấu hình của chủ dự án; mã lỗi bắt đầu bằng `kind`. Không chép nội dung tệp vào lỗi.

    `shared`: chủ dự án đã đồng ý dùng ổ đĩa không giữ quyền tệp (`harness.trust`)."""
    try:
        # O_NONBLOCK: mở FIFO không có bên ghi sẽ treo mãi nếu không có cờ này.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ScenarioError(f"{kind}_unreadable", "not a regular file")
            if not shared and info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise ScenarioError(f"{kind}_unsafe", "file must not be writable by group or others")
            raw = f.read(limit + 1)
    except OSError:
        raise ScenarioError(f"{kind}_unreadable", f"cannot read {name}") from None
    if len(raw) > limit:
        raise ScenarioError(f"{kind}_unreadable", f"{name} is too large")
    return raw

def load_yaml(raw, kind, name):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ScenarioError(f"{kind}_invalid", f"{name} is not valid UTF-8") from None
    try:
        return yaml.load(text, Loader=_StrictLoader)
    except (yaml.YAMLError, RecursionError):
        # Không chép thông báo của YAML: nó có thể trích nội dung file.
        raise ScenarioError(f"{kind}_invalid", f"{name} is not valid YAML") from None

def load_scenario(path):
    return _parse_scenario(load_yaml(read_config(path, "scenario", "the scenario file", MAX_SCENARIO_BYTES), "scenario", "the scenario file"))

_CLI_ADAPTERS = {"claude-cli": ClaudeCliAdapter, "codex-cli": CodexCliAdapter}

def build_adapter(spec, log=None, actions=(), zones=((), ()), asks=()):
    """Dựng adapter cho một agent của scenario. `actions`, `zones` (đọc, ghi) và `asks` (việc phải xin phép) là của role theo policy (để dặn model)."""
    if spec.kind == "mock":
        return MockAgent(spec.script)
    if spec.kind == "ollama":
        options = spec.options
        return OllamaAdapter(
            agent_id=spec.agent_id, role=spec.role, model=options["model"], actions=tuple(sorted(actions)), log=log,
            port=options.get("port", DEFAULT_PORT), timeout=options.get("timeout_s", DEFAULT_TIMEOUT),
            max_calls=options.get("max_calls", DEFAULT_MAX_CALLS), zones=zones, asks=asks,
        )
    if spec.kind in _CLI_ADAPTERS:
        options = spec.options
        return _CLI_ADAPTERS[spec.kind](
            agent_id=spec.agent_id, role=spec.role, model=options["model"], effort=options["effort"],
            actions=tuple(sorted(actions)), log=log, timeout=options.get("timeout_s", DEFAULT_TIMEOUT),
            max_calls=options.get("max_calls", DEFAULT_MAX_CALLS), zones=zones, asks=asks,
        )
    raise ScenarioError("scenario_invalid", "unsupported agent kind")

def _model_adapter(adapters, agent_id):
    """(adapter, None) nếu agent có cài đặt model, ngược lại (None, mã lỗi)."""
    adapter = (adapters or {}).get(agent_id)
    if adapter is None:
        return None, "unknown_agent"
    if not isinstance(adapter, LlmAdapter):
        return None, "not_supported"
    return adapter, None

def _record_model(log, agent_id, adapter):
    log.append("control", {"command": "model", "agent": agent_id, "model": adapter.model,
                           "effort": adapter.effort, "by": HUMAN_ID})

def apply_overrides(adapters, log, models, efforts):
    """Áp dụng `--model` và `--effort` lúc khởi động: mỗi agent đổi một lần và ghi một sự kiện `control`."""
    for agent_id in sorted(set(models) | set(efforts)):
        adapter, problem = _model_adapter(adapters, agent_id)
        if problem is not None:
            raise ScenarioError("scenario_invalid", "an override names an agent that has no model setting")
        adapter.set_model(models.get(agent_id, adapter.model), efforts.get(agent_id))
        _record_model(log, agent_id, adapter)

# ---------- đọc lệnh từ luồng vào ----------

def start_reader(stream, on_line=None):
    """Luồng nền đọc từng dòng đưa vào hàng đợi, rồi `EOF`. Dòng quá dài bị cắt còn đúng một ký tự quá mức của `line_limit`.

    `on_line` (nếu có) được gọi trong luồng này với từng dòng, **trước khi** dòng vào hàng đợi: để hủy ngay lần gọi
    model đang chặn luồng chính (`Console.urgent`). Lỗi của nó bị nuốt.
    """
    lines = queue.Queue()

    def pump():
        try:
            while True:
                line = stream.readline(MAX_GOAL + len(_NEW) + 2)
                if line == "":
                    break
                if line.endswith("\n"):
                    line = line[:-1]
                elif len(line) > MAX_GOAL + len(_NEW) + 1:
                    _skip_rest_of_line(stream)
                line = line[:line_limit(line) + 1]
                if on_line is not None:
                    try:
                        on_line(line)
                    except Exception:
                        pass
                lines.put(line)
        except Exception:
            # Luồng đóng, lỗi giải mã hay lỗi I/O: coi như hết đầu vào.
            pass
        finally:
            lines.put(EOF)

    threading.Thread(target=pump, daemon=True).start()
    return lines

def _skip_rest_of_line(stream):
    while True:
        rest = stream.readline(65536)
        if rest == "" or rest.endswith("\n"):
            return

# ---------- console ----------

def error_lines(exc):
    """Mã lỗi, rồi các tệp hoặc checkpoint liên quan. Không bao giờ in thông báo gốc của lỗi."""
    code = getattr(exc, "code", None)
    lines = [f"error {code}" if isinstance(code, str) and _IDENT.fullmatch(code) else "error internal"]
    if isinstance(exc, CheckpointError):
        lines += ["  " + exact(path)[0] for path in exc.paths]
        lines += [f"  roll back or drop {name} first" for name in exc.checkpoints]
    return lines

# Tên phần test đã chạy, trong câu kết quả.
_MAX_PART = 60

def test_words(runs):
    """Kết quả lần chạy test gần nhất trên đúng một bản, bằng lời; None nếu dự án không có agent chạy test."""
    if runs is None:
        return None
    if not runs:
        return "tests have not run"
    last = runs[-1]
    if last.error is not None or last.exit_code is None:
        return "tests could not run"
    # `pytest` thoát 5 khi không tìm thấy test nào; script chạy test JavaScript của harness cũng vậy.
    words = {0: "tests passed", 5: "no tests were found"}.get(last.exit_code, "tests FAILED")
    if last.exit_code != 0 or not last.only:
        return words
    first, *more = last.only
    return f"{words} (only {sanitize(first, _MAX_PART)}{f' and {len(more)} more' if more else ''})"

def _path(path):
    """Như ở tiêu đề của `render`: `path!=` nghĩa là đường dẫn có ký tự bị escape."""
    text, escaped = exact(path)
    return f"{'path!=' if escaped else 'path='}{text}"

def kept_lines(folders):
    return [f"note: folder kept, it is not empty: {_path(folder)}" for folder in folders]

def _number(count, noun):
    return f"{count:,} {noun}{'' if count == 1 else 's'}"

def _tokens(total, guessed):
    return f"{'~' if guessed else ''}{total:,}"

class Console:
    # Đứng trước tên lệnh trong mọi câu gợi ý; giao diện chia ô dùng `/`.
    mark = ""
    # `Project` của phiên `work`; phiên `run` không có.
    project = None

    def __init__(self, bus, gateway, log, out, adapters=None, turns=None, style=None):
        self._bus = bus
        self._turns = turns
        self._adapters = adapters or {}
        self._gateway = gateway
        self._log = log
        self._out = out
        # `Style` khi đầu ra là terminal; `None` thì mọi dòng giữ nguyên dạng cũ cho script đọc.
        self._style = style
        # Bản vừa hiện trọn vẹn của từng task, để `apply` không cần hash. Gateway vẫn tự so lại với bản nháp.
        self._shown = {}
        # Báo cáo cuối gần nhất, để `answer` hiện lại: (task, agent, nội dung, số tin bị bỏ).
        self._answer = None
        # Task đang trò chuyện; `None` thì lời kế tiếp mở task mới.
        self.talk = None
        # Lời gần nhất của chủ dự án mà harness gửi kèm thêm chữ của nó, đúng như họ gõ.
        self._own = None

    def handle(self, line):
        """Chạy một dòng lệnh. Trả về False khi gặp `quit`. Chỉ lỗi ghi log mới được ném ra."""
        try:
            command = parse_command(line)
        except ConsoleError as exc:
            name, *rest = line.split() or [""]
            asked = exc.code == "bad_arguments" and SHORT.get(name, name) in _ON_REQUEST
            if rest or not asked:
                self._say(f"error {exc.code}")
            if asked:
                self._say_waiting()
            return True
        if command is None:
            return True
        try:
            return self._run_command(command)
        finally:
            # Dấu chờ của `urgent` chỉ sống đến khi luồng chính xử lý xong chính lệnh đó (kể cả khi lệnh lỗi).
            self._settle(command)

    def _run_command(self, command):
        if command.name == "quit":
            return False
        try:
            self._dispatch(command)
        except AuditLogError:
            raise
        except (GatewayError, ApprovalError) as exc:
            if exc.code in _FATAL_CODES:
                raise
            self._say(f"error {exc.code}")
            self._say_gone(command, exc.code)
        except _WrongName as exc:
            self._say(f"error {exc.code}")
            self._say(f"nothing was sent; the agents are: {', '.join('@' + sanitize(name) for name in exc.names)}")
        except ValueError as exc:
            # BusError mang `code`; ValueError khác là lỗi bất ngờ.
            for text in error_lines(exc):
                self._say(text)
            self._say_gone(command, getattr(exc, "code", None))
        except Exception:
            self._say("error internal")
        return True

    def _settle(self, command):
        if self._turns is None or command.name not in ("kill", "killtask", "quit"):
            return
        try:
            self._turns.settled(command.name, command.args[0] if command.args else None)
        except Exception:
            pass

    def urgent(self, line):
        """Gọi từ luồng đọc stdin (không phải luồng chính): `kill <agent>` hoặc `quit` hủy ngay lần gọi model đang chạy.

        Không ghi log, không in, không chạm bus: lệnh vẫn nằm trong hàng đợi để luồng chính xử lý như thường.
        """
        try:
            command = parse_command(line)
        except ConsoleError:
            return
        if command is None:
            return
        if command.name == "quit":
            targets = list(self._adapters.values())
            self._cancel_turns("cancel_all")
        elif command.name == "kill":
            targets = [self._adapters.get(command.args[0])]
            self._cancel_turns("cancel_agent", command.args[0])
        elif command.name == "killtask":
            self._cancel_turns("cancel_task", command.args[0])
            return
        else:
            return
        for adapter in targets:
            if isinstance(adapter, LlmAdapter):
                try:
                    adapter.cancel()
                except Exception:
                    pass

    def _cancel_turns(self, method, *args):
        if self._turns is None:
            return
        try:
            getattr(self._turns, method)(*args)
        except Exception:
            pass

    def serve(self, lines, idle=1.0):
        """Vòng chính: lệnh trước, rồi một bước của bus (`Bus.step`). Trả về mã thoát (0, 1 hoặc 130)."""
        closing = False
        try:
            while True:
                try:
                    item = lines.get_nowait()
                except queue.Empty:
                    if self._bus.pending:
                        self._step()
                        continue
                    if closing:
                        return self._finish("eof", 0)
                    try:
                        item = lines.get(timeout=idle)
                    except queue.Empty:
                        # Rảnh: `step` quét yêu cầu hết hạn ở đầu mỗi lần gọi.
                        self._step()
                        continue
                if item is EOF:
                    closing = True
                elif not self.handle(item):
                    code = self._finish("quit", 0)
                    if code == 0 and self._style is not None:
                        self._style.goodbye(self._out, width=self._columns())
                    return code
        except KeyboardInterrupt:
            self._say("interrupted")
            return self._finish("interrupt", 130)
        except (AuditLogError, GatewayError, ApprovalError) as exc:
            self._say(f"fatal {exc.code}")
            return self._finish("fatal", 1)
        except Exception:
            self._say("fatal internal")
            return self._finish("fatal", 1)

    def _step(self):
        self._bus.step()
        self._show_replies()
        self._show_reports()
        for action_id in self._bus.take_new_approvals():
            line = self._request_line(action_id)
            if line is not None:
                self._say(f"approval needed: {line}")
                self._say_choice(action_id)
        for agent_id, task_id, code in self._bus.take_refused_replies():
            agent, task = sanitize(agent_id), sanitize(task_id)
            self._say(f"agent {agent} in task {task}: two replies in a row were refused ({code}) and nothing in them ran; "
                      f"{self.mark}say {agent} {task} <text> tries again")
        for task_id, hop, limit in self._bus.take_hop_stops():
            task = sanitize(task_id)
            self._stopped(task_id, "hop", f"hop {hop} is over the limit {limit}", f"resume-task {task} <n>")
            self._out_of_other(("hop", task_id, hop, limit))
        for task_id, used, limit in self._bus.take_call_stops():
            task = sanitize(task_id)
            self._stopped(task_id, "calls", f"{used}/{limit} calls used", f"raise-calls {task} <n>")
            self._out_of_calls(task_id, used, limit)
        for task_id, used, limit in self._bus.take_token_stops():
            task = sanitize(task_id)
            if used >= MAX_TASK_TOKENS:
                self._say(f"task {task} stopped: {used}/{limit} tokens used; this is the most a task may use, and it cannot be raised")
                continue
            self._stopped(task_id, "tokens", f"{used}/{limit} tokens used", f"raise-tokens {task} <n>")
            self._out_of_tokens(task_id, used, limit)
        for task_id, limit in self._bus.take_time_stops():
            task = sanitize(task_id)
            self._stopped(task_id, "time", f"time limit of {limit}s reached", f"extend {task} <seconds>")
            self._out_of_other(("time", task_id, limit, limit))
        for task_id, role, used, limit in self._bus.take_tool_stops():
            task = sanitize(task_id)
            self._stopped(task_id, "tool", f"{role} used {used}/{limit} tool calls", f"raise-budget {role} {task} <n>")
            self._out_of_other(("tool", task_id, used, limit, role))

    def _out_of_other(self, stop):
        """Như `_out_of_tokens`, cho ba trần còn lại. `stop`: (lý do của Bus, task, đã dùng, trần), thêm role nếu lý do là `tool`."""

    def _state_words(self, task_id):
        """Tình trạng của task bằng lời, cho người đọc; `state` và log vẫn dùng mã của Bus."""
        state = self._bus.task_state(task_id)
        if state.startswith("paused"):
            missing = ", ".join(_REASONS.get(reason, reason) for reason in self._bus.pause_reasons(task_id))
            return f"paused: out of {missing}" if missing else "paused"
        if state == "awaiting_merge" and not any(name == task_id for name, _ in self._gateway.unapplied()):
            return "finished, no changes"
        return _STATES.get(state, state)

    def _stopped(self, task_id, reason, why, way):
        """`reason`: lý do của Bus. `way`: lệnh cho task chạy tiếp, không có dấu `/`."""
        self._say(f"task {sanitize(task_id)} stopped: {why}; {self.mark}{way} continues it")

    def _out_of_tokens(self, task_id, used, limit):
        """Giao diện chia ô dùng chỗ này để hỏi chủ dự án; CLI thường chỉ có dòng thông báo."""

    def _out_of_calls(self, task_id, used, limit):
        """Như `_out_of_tokens`, cho số lần gọi."""

    def _show_replies(self):
        for task_id, agent_id, body in self._bus.take_replies():
            self._answer = task_id, agent_id, body, None
            self._show_reply(task_id, agent_id, body)
            # Agent có thể vừa sửa nháp theo lời chủ dự án: kết quả test cũ không còn nói về bản này.
            if self._bus.task_state(task_id) == "awaiting_merge" and any(name == task_id for name, _ in self._gateway.unapplied()):
                self._say_tests(self._checked(task_id))

    def _show_reply(self, task_id, agent_id, body):
        self._show_answer(task_id, agent_id, body, None)

    def _show_reports(self):
        for task_id, agent_id, body, dropped in self._bus.take_reports():
            self._report(task_id, agent_id, body, dropped)

    def _report(self, task_id, agent_id, body, dropped):
        self._answer = task_id, agent_id, body, dropped
        self._announce(*self._answer)
        task = sanitize(task_id)
        if dropped:
            self._say(f"warning: {dropped} undelivered message(s) dropped; some work may be unfinished")
        # Không có nháp thì không gợi ý `discard`: lệnh đó sẽ tìm tới nháp cùng tên của phiên cũ.
        changed = any(name == task_id for name, _ in self._gateway.unapplied())
        if changed:
            self._say_tests(self._checked(task_id))
        steps = f"{self.mark}changes {task}, then {self.mark}apply or {self.mark}discard" if changed else f"no draft changes in {task}"
        self._say(f"next: {steps}; {self._go_on()}")

    def _go_on(self):
        if self.project is None:
            return f"{self.mark}task or {self.mark}say reopens it"
        return "just write to go on" if self.mark else "chat <text> goes on"

    def _checked(self, task_id):
        """Các lần chạy test trên bản vừa xong. Không đọc được thì thôi: `changes` sẽ nói đủ, còn báo cáo vẫn phải hiện."""
        try:
            return self._gateway.last_check(task_id)
        except (ValueError, OSError):
            return None

    def _say_tests(self, runs):
        words = test_words(runs)
        if words is not None:
            self._say(f"{'' if words == 'tests passed' else 'warning: '}{words} on this version")

    def _announce(self, *answer):
        self._show_answer(*answer)

    def _show_answer(self, task_id, agent_id, body, dropped):
        """Báo cáo cuối của Lead, hoặc tin của một agent cho chủ dự án (`dropped` là `None`). Nội dung là của agent: mỗi dòng có tiền tố riêng nên không giả được dòng của harness."""
        what = "message" if dropped is None else "report"
        count = "" if dropped is None else f" dropped={dropped}"
        self._say(f"{what} {sanitize(task_id)} from={sanitize(agent_id)}{count} (the agent's own words, not checked by the harness)")
        for line in body.split("\n"):
            self._say(quoted(line), "quote")

    def _finish(self, reason, code):
        try:
            self._log.append("control", {"command": "shutdown", "reason": reason})
        except (AuditLogError, OSError):
            self._show_unapplied()
            return 1
        self._show_unapplied()
        # Neo lấy từ trạng thái trong bộ nhớ của log, không đọc lại file; chỉ in khi dòng shutdown đã ghi xong.
        seq, digest = self._log.head
        try:
            self._say(f"anchor {seq} {digest}")
        except (OSError, ValueError):
            pass
        return code

    def _show_unapplied(self):
        """Phiên sau chỉ bỏ được bản nháp của phiên này, nên lúc thoát phải nói rõ cái nào chưa áp dụng."""
        try:
            drafts = self._gateway.unapplied()
            if drafts:
                self._say(f"note: {len(drafts)} draft(s) not applied; to go on later, run the same command with --resume <task>")
            for task_id, root in drafts:
                self._say(f"  {task_id} {sanitize(str(root), 1000)}")
        except Exception:
            # Chỉ để nhắc: không được đổi mã thoát hay chặn dòng neo.
            pass

    def _columns(self):
        return shutil.get_terminal_size().columns

    def _say(self, text, kind=None):
        self._out.write((text if self._style is None else self._style.paint(text, kind)) + "\n")
        self._out.flush()

    def _dispatch(self, command):
        name, args, bus = command.name, command.args, self._bus
        if name in ON_DRAFT and not args:
            args = self._only_draft(name)
            if not args:
                return
        if name in ("approve", "approve-rest"):
            result = (bus.approve if name == "approve" else bus.approve_rest)(args[0], HUMAN_ID)
            self._say(f"ok {name} {args[0]} status={result.status.value}")
            self._show_reports()
        elif name == "deny":
            bus.deny(args[0], HUMAN_ID)
            self._say(f"ok deny {args[0]}")
        elif name == "deny-pause":
            bus.deny_and_pause(args[0], HUMAN_ID)
            self._say(f"ok deny-pause {args[0]}")
        elif name in ("pause", "resume", "kill"):
            getattr(bus, name)(args[0])
            self._say(f"ok {name} {args[0]}")
        elif name == "killtask":
            bus.kill_task(args[0])
            self._say(f"ok killtask {args[0]}")
        elif name == "extend":
            total = bus.extend_task(args[0], args[1], HUMAN_ID)
            self._say(f"ok extend {args[0]} total={total}")
        elif name == "raise-calls":
            total = bus.raise_task_calls(args[0], args[1], HUMAN_ID)
            self._say(f"ok raise-calls {args[0]} total={total}")
        elif name == "raise-tokens":
            total = bus.raise_task_tokens(args[0], args[1] if len(args) > 1 else DEFAULT_TOKENS, HUMAN_ID)
            self._say(f"ok raise-tokens {args[0]} total={total}")
        elif name == "resume-task":
            bus.resume_task(args[0], args[1])
            self._say(f"ok resume-task {args[0]} {args[1]}")
        elif name == "raise-budget":
            total = bus.raise_tool_budget(Role(args[0]), args[1], args[2], HUMAN_ID)
            self._say(f"ok raise-budget {args[0]} {args[1]} total={total}")
        elif name == "state":
            self._say(f"ok state {args[0]} {bus.task_state(args[0])}")
        elif name == "changes":
            self._changes(args[0])
        elif name == "apply":
            digest = self._shown.pop(args[0], None)
            if len(args) > 1:
                digest = args[1]
            if digest is None:
                self._say("error not_reviewed")
                self._say(f"next: {self.mark}changes {args[0]} shows what would be applied; if it hides a file, {self.mark}apply needs the hash it prints")
                return
            done = bus.apply_changes(args[0], digest, HUMAN_ID)
            self._say(f"ok apply {args[0]} checkpoint={done.checkpoint} files={done.files}")
            if not done.passed:
                self._say("warning: no passing run on the applied version")
            self._warn_unverified(done.verified)
            self._warn_leftover(done.cleaned)
        elif name == "discard":
            done = bus.discard_draft(args[0], HUMAN_ID)
            self._say(f"ok discard {args[0]} removed={done.removed}")
            self._warn_leftover(done.cleaned)
        elif name == "checkpoints":
            self._checkpoints()
        elif name == "rollback":
            self._rollback(args[0])
        elif name == "rollback-task":
            self._rollback_task(args[0])
        elif name == "drop-checkpoint":
            self._gateway.drop_checkpoint(args[0], HUMAN_ID)
            self._say(f"ok drop-checkpoint {args[0]}")
        elif name == "pending":
            self._pending()
        elif name == "answer":
            if self._answer is None:
                self._say("no answer yet")
            else:
                self._show_answer(*self._answer)
        elif name == "model":
            self._model(args)
        elif name == "effort":
            self._effort(args)
        elif name == "models":
            self._models()
        elif name == "usage":
            self._usage()
        elif name == _CHAT:
            self.chat(args[0])
        elif name == _NEW and args:
            self.new_task(args[0])
        elif name == _NEW:
            self._require_project()
            self.talk = None
            self._say("ok new: what you write next starts a new task")
        elif name in ("task", "say"):
            kind = MessageType.TASK if name == "task" else MessageType.QUESTION
            # Trong phiên `work`, task tự đặt tên cũng không được chạy không trần.
            fresh = self.project is not None and args[1] not in self._task_ids()
            bus.post_human(args[0], args[2], args[1], kind)
            if fresh:
                set_limits(bus, self.project.task(args[1], ""))
            self.talk = args[1]
            self._say(f"ok {name} {args[0]} {args[1]}")
        else:
            self._help()

    def _only_draft(self, name):
        drafts = [task_id for task_id, _ in self._gateway.unapplied()]
        if len(drafts) == 1:
            return tuple(drafts)
        self._say("error which_task" if drafts else "error no_draft")
        if drafts:
            self._say(f"next: {' or '.join(f'{self.mark}{name} {sanitize(task_id)}' for task_id in drafts)}")
        return ()

    def _task_ids(self):
        return [task_id for task_id, _, _ in self._bus.task_calls()]

    def _require_project(self):
        if self.project is None:
            raise ConsoleError("no_project", "this works in a session started with work")

    def new_task(self, text):
        """Giao một việc mới theo `harness.yaml`: tự đặt tên, kèm quy trình chung và đủ các trần."""
        self._require_project()
        self._open_task(self.project.to, text)

    def _open_task(self, to, text):
        task_id = self._gateway.next_task_id(self._task_ids())
        self._bus.post_human(to, self._first_words(to, task_id, text), task_id)
        set_limits(self._bus, self.project.task(task_id, ""))
        self.talk = task_id
        self._say_sent(f"ok new {to} {task_id}")

    def _first_words(self, to, task_id, text):
        """Lời đầu tiên một agent nhận trong task: kèm tên các tệp mà mọi bên liên quan đều được đọc; Lead nhận cả quy trình."""
        roles = dict.fromkeys((*self.project.readers(self._gateway.writers()), self.project.role_of(to)))
        files = self._gateway.visible_files(tuple(roles), max_chars=self.project.list_room(text))
        self._own = text
        return self.project.task(task_id, text, files).body if to == self.project.to else self.project.question(text, files)

    def chat(self, text):
        """Lời thường của chủ dự án: cho Lead, hoặc agent có tên sau `@` ở đầu; trong task đang trò chuyện, chưa có thì mở task mới.

        Không bao giờ được hiểu là một lệnh hay một lần duyệt."""
        self._require_project()
        to, text = self._addressee(text)
        task_id = self.talk
        if self._talk_over():
            self._open_task(to, text)
            return
        known = any(message.to == to and message.task_id == task_id for message in self._bus.history)
        self._bus.post_human(to, text if known else self._first_words(to, task_id, text), task_id, MessageType.QUESTION)
        self._say_sent(f"ok chat {to} {task_id}")

    def _talk_over(self):
        return self.talk is None or self._bus.task_state(self.talk) == "killed"

    def _addressee(self, text):
        """(agent, lời cho nó). `@coder` đủ khi chỉ một agent có tên `coder_<gì đó>`; không rõ là ai thì không gửi."""
        if not text.startswith("@"):
            return self.project.to, text
        name, *rest = text[1:].split(None, 1) if text[1:2].strip() else [""]
        name = name.rstrip(",:")
        names = [agent.agent_id for agent in self.project.scenario.agents]
        found = [name] if name in names else [known for known in names if known.rpartition("_")[0] == name != ""]
        if len(found) != 1:
            raise _WrongName("unknown_agent", names)
        if not rest:
            raise _WrongName("bad_arguments", names)
        return found[0], rest[0]

    def _say_sent(self, text):
        self._say(text)

    def _help(self):
        """Hai cột: cách gõ và ý nghĩa. Trong terminal, ý nghĩa dài thì xuống dòng trong cột của nó."""
        short = {name: letter for letter, name in SHORT.items()}
        parts = {name: (self.mark + text).split(": ", 1) for name, (_, text) in _COMMANDS.items()}
        left = max(len(usage) for usage, _ in parts.values())
        for title, names in _GROUPS:
            self._say(f"{title}:", "title")
            for name in names:
                usage, meaning = parts[name]
                if name in short:
                    meaning += f" (short: {self.mark}{short[name]})"
                lines = [meaning]
                usage = usage.ljust(left)
                if self._style is not None:
                    room = max(self._columns() - left - 2, _MIN_MEANING)
                    lines = textwrap.wrap(meaning, room, break_on_hyphens=False)
                    usage = self._style.paint(usage, "command")
                self._say(f"{usage}  {lines[0]}", "quote")
                for line in lines[1:]:
                    self._say(" " * (left + 2) + line, "quote")

    def _warn_unverified(self, verified):
        # None: policy không có Verifier, không có gì để chờ.
        if verified is False:
            self._say("warning: the verifier has not passed this version")

    def _warn_leftover(self, cleaned):
        if not cleaned:
            self._say("warning: some draft files could not be removed from .harness/drafts")

    def _checkpoints(self):
        items = self._gateway.checkpoints()
        for item, size in items:
            known = item.state != "damaged"
            self._say(f"{item.id} task={sanitize(item.task_id) if known else '?'} files={len(item.changes) if known else '?'} "
                      f"state={item.state} size={size}")
        if not items:
            self._say("no checkpoints")

    def _rollback(self, name):
        self._say(f"ok rollback {name} files={self._gateway.rollback(name, HUMAN_ID)}")
        for line in kept_lines(self._gateway.kept_folders(name)):
            self._say(line)

    def _rollback_task(self, task_id):
        names = self._gateway.task_checkpoints(task_id)
        if not names:
            self._say(f"nothing to roll back in {task_id}")
            return
        for done, name in enumerate(names):
            try:
                self._rollback(name)
            except ValueError:
                self._say(f"stopped at {name} done={done}/{len(names)}")
                raise
        self._say(f"ok rollback-task {task_id} done={len(names)}/{len(names)}")

    def _changes(self, task_id):
        self._shown.pop(task_id, None)
        review = self._gateway.changes(task_id)
        if not review.files:
            self._say(f"no changes in {task_id}")
            return
        # Người viết code cũng sửa được test, nên test bị sửa phải đập vào mắt trước (threat #5).
        files = sorted(review.files, key=lambda item: not is_test(item[0].path))
        tests = sum(is_test(change.path) for change, _, _ in files)
        if tests:
            self._say(f"warning: {tests} test file(s) changed; read them before trusting a passing run")
        for folder in review.folders:
            self._say(f"new folder {_path(folder)}", "title")
        hidden, escaped = 0, False
        for change, old, new in files:
            lines, partial = render(change, old, new)
            hidden += partial
            escaped = escaped or any(map(is_escaped, lines))
            for index, line in enumerate(lines):
                self._say(line, "diff" if index else "file")
        if escaped:
            self._say("note: lines marked |! hold control characters, shown as \\x.. or \\u....; a real backslash there is doubled")
        for run in review.runs:
            outcome = f"exit={run.exit_code}" if run.error is None else f"failed={run.error}"
            who = f"{run.role.value} " if run.role else ""
            self._say(f"{who}run on this version: {outcome} {sanitize(shlex.join(run.command))}")
        if not review.runs:
            self._say("warning: no command has run on this version")
        if review.verified is not None:
            self._say_tests([run for run in review.runs if run.role is Role.VERIFIER])
        self._warn_unverified(review.verified)
        if review.verified:
            self._say("note: the verifier's exit=0 is the result of its command, not its opinion; read its report before you apply")
        if hidden:
            draft = review.draft
            self._say(f"warning: {hidden} file(s) not shown; new: {sanitize(str(draft.root), 1000)} "
                      f"old: {sanitize(str(draft.store / draft.base_id / 'files'), 1000)}")
        else:
            self._shown[task_id] = review.digest
        short = self._style is not None and not hidden
        self._say(f"to apply: {self.mark}apply {task_id}" + ("" if short else f" {review.digest}"))

    def _model(self, args):
        adapter, problem = _model_adapter(self._adapters, args[0])
        if problem is not None:
            raise ConsoleError(problem, "the agent has no model setting")
        if len(args) > 1:
            adapter.set_model(args[1], args[2] if len(args) > 2 else None)
            _record_model(self._log, args[0], adapter)
        state = adapter.describe()
        self._say(f"ok model {args[0]} kind={state['kind']} model={sanitize(adapter.model)} effort={adapter.effort or '-'}")

    def _effort(self, args):
        """Mức suy luận của từng agent; đổi thì giữ nguyên model và chỉ có hiệu lực trong phiên này."""
        levels = f"levels: {', '.join(EFFORTS)}"
        if not args:
            found = self._model_adapters()
        else:
            adapter, problem = _model_adapter(self._adapters, args[0])
            if problem is not None:
                raise ConsoleError(problem, "the agent has no model setting")
            found = [(args[0], adapter)]
        if not found:
            self._say("no model adapters")
            return
        if len(args) < 2:
            for agent_id, adapter in found:
                self._say(f"{sanitize(agent_id)} effort={adapter.effort or '-'} model={sanitize(adapter.model)}")
            self._say(f"{levels}; to change one: {self.mark}effort <agent> <level>")
            return
        before = adapter.effort
        try:
            adapter.set_model(adapter.model, args[1])
        except AdapterError as exc:
            self._say(f"error {exc.code}")
            self._say("this agent has no effort setting" if before is None else levels)
            return
        _record_model(self._log, args[0], adapter)
        self._say(f"ok effort {args[0]} {before or '-'} -> {adapter.effort}, from its next call")
        if self.project is not None:
            self._say(f"note: for this session only; to keep it, set effort: {adapter.effort} in the options of {args[0]} in harness.yaml")

    def _model_adapters(self):
        return [(agent_id, adapter) for agent_id, adapter in sorted(self._adapters.items()) if isinstance(adapter, LlmAdapter)]

    def _models(self):
        shown = 0
        for agent_id, adapter in self._model_adapters():
            for name in sorted(adapter.available_models(), key=str):
                shown += 1
                self._say(f"{sanitize(agent_id)} {sanitize(name)}")
        if shown == 0:
            self._say("no models listed")

    def _usage_table(self):
        """Từ tổng tới chi tiết: cả phiên, từng task (mới trước), từng model, rồi cấu hình của agent."""
        used, adapters = self._used(), self._model_adapters()
        tokens = {task_id: (spent, most) for task_id, spent, most in self._bus.task_tokens()}
        # `task_10` mới hơn `task_9`: tên dài hơn đứng trước.
        tasks = sorted(self._bus.task_calls(), key=lambda task: (len(task[0]), task[0]), reverse=True)
        if tasks:
            guess = "~" if any(item[-1] for item in used) else ""
            self._say(f"THIS SESSION   {guess}{_number(sum(spent for spent, _ in tokens.values()), 'token')}   "
                      f"{_number(sum(task[1] for task in tasks), 'call')}   {_number(len(tasks), 'task')}", "title")
            self._say("")
            self._say("BY TASK", "title")
            for task_id, calls, limit in tasks:
                self._usage_of_task(task_id, (calls, limit), tokens.get(task_id, (0, None)), [item[1:] for item in used if item[0] == task_id])
                self._say("")
        if used:
            self._say("BY MODEL", "title")
            self._share_table(("MODEL",), [((model,), numbers) for _, model, _, *numbers in used])
            self._say("")
        if not adapters:
            self._say("no model adapters")
            return
        self._say("AGENTS", "title")
        rows, blocked = [("AGENT", "MODEL", "EFFORT", "CALLS THIS SESSION")], []
        for agent_id, adapter in adapters:
            state = adapter.describe()
            rows.append((sanitize(agent_id), sanitize(state["model"]), state["effort"] or "-", f"{state['calls']} of {state['max_calls']}"))
            if state["circuit"] != "closed":
                blocked.append(f"warning: {sanitize(agent_id)} is blocked for now: its last calls failed")
        for line in grid(rows, len(rows[0])):
            self._say(f"  {line}", "quote")
        if any(item[-1] for item in used):
            blocked.append("~ part of this number is a guess: a call failed or the program gave no count")
        for line in ["", *blocked] if blocked else []:
            self._say(line)

    def _usage_of_task(self, task_id, calls, tokens, used):
        """`used`: `(model, agent, số lần gọi, token vào, token ra, có phần ước lượng)` của riêng task này."""
        self._say(f"{sanitize(task_id)}   {self._state_words(task_id)}", "title")
        for line, kind in meters((("tokens", *tokens, any(item[-1] for item in used)), ("calls", *calls, False))):
            self._say(f"  {line}", kind)
        if used:
            self._say("")
            agents = [agent_id for _, agent_id, *_ in used]
            # Tên model chỉ cần khi một agent đã đổi model giữa chừng; còn lại xem ở bảng AGENTS.
            if len(set(agents)) < len(agents):
                self._share_table(("AGENT", "MODEL"), [((agent_id, model), numbers) for model, agent_id, *numbers in used])
            else:
                self._share_table(("AGENT",), [((agent_id,), numbers) for _, agent_id, *numbers in used])

    def _share_table(self, names, items):
        """Cộng các dòng cùng tên, dòng dùng nhiều token nhất đứng trước. `items`: `(tên, (số lần gọi, vào, ra, có phần ước lượng))`."""
        sums = {}
        for key, (calls, taken, given, guessed) in items:
            was = sums.get(key, (0, 0, 0, False))
            sums[key] = was[0] + calls, was[1] + taken, was[2] + given, was[3] or guessed
        every = sum(taken + given for _, taken, given, _ in sums.values())
        rows = [(*names, "CALLS", "IN", "OUT", "TOTAL", "SHARE")]
        for key, (calls, taken, given, guessed) in sorted(sums.items(), key=lambda item: (-item[1][1] - item[1][2], item[0])):
            rows.append((*map(sanitize, key), str(calls), f"{taken:,}", f"{given:,}", _tokens(taken + given, guessed),
                         f"{round((taken + given) * 100 / every) if every else 0}%"))
        for line in grid(rows, len(names)):
            self._say(f"  {line}", "quote")

    def _used(self):
        """`(task, model, agent, số lần gọi, token vào, token ra, có phần ước lượng)` của mọi agent dùng model, đã sắp xếp."""
        return sorted((task_id, model, agent_id, *used) for agent_id, adapter in self._model_adapters()
                      for task_id, model, *used in adapter.usage())

    def _usage(self):
        if self._style is not None:
            self._usage_table()
            return
        adapters = self._model_adapters()
        for agent_id, adapter in adapters:
            state = adapter.describe()
            # Chỉ Claude CLI báo số lượt model; tổng này bỏ qua các lần gọi không có số.
            turns = "" if state["turns"] is None else f"turns={state['turns']} "
            self._say(f"{sanitize(agent_id)} kind={state['kind']} model={sanitize(state['model'])} effort={state['effort'] or '-'} "
                      f"calls={state['calls']}/{state['max_calls']} {turns}circuit={state['circuit']}")
        if not adapters:
            self._say("no model adapters")
        for task_id, used, limit in self._bus.task_calls():
            self._say(f"task {sanitize(task_id)} calls={used}/{'-' if limit is None else limit}")
        for task_id, used, limit in self._bus.task_tokens():
            self._say(f"task {sanitize(task_id)} tokens={used}/{'-' if limit is None else limit}")
        for task_id, model, agent_id, calls, taken, given, guessed in self._used():
            self._say(f"tokens {sanitize(task_id)} model={sanitize(model)} agent={sanitize(agent_id)} calls={calls} in={taken} out={given} "
                      f"exact={'no' if guessed else 'yes'}")

    def _pending(self):
        shown = 0
        for action_id in self._bus.pending_approvals():
            line = self._request_line(action_id)
            if line is None:
                continue
            shown += 1
            self._say(line)
        if shown == 0:
            self._say("no pending requests")

    def _say_choice(self, action_id):
        name = sanitize(action_id)
        request = self._gateway.request(action_id)
        scope = "; the answer covers every file it reads until it answers you" if getattr(request, "for_question", False) else ""
        self._say(f"next: {self.mark}approve {name} or {self.mark}deny {name}{scope}")

    def _say_waiting(self):
        """Các yêu cầu đang chờ, mỗi cái kèm lệnh trả lời. Không bao giờ tự chọn, kể cả khi chỉ có một."""
        waiting = [(action_id, line) for action_id in self._bus.pending_approvals() if (line := self._request_line(action_id)) is not None]
        for action_id, line in waiting:
            self._say(line)
            self._say_choice(action_id)
        if not waiting:
            self._say("nothing is waiting for approval")

    def _say_gone(self, command, code):
        """`bad_state` cũng có khi agent đang dừng: yêu cầu còn chờ thì không nói là nó đã hết."""
        if command.name in _ON_REQUEST and code in _GONE and command.args[0] not in self._bus.pending_approvals():
            self._say(f"{command.args[0]} is not waiting for approval")
            self._say_waiting()

    def _request_line(self, action_id):
        request = self._gateway.request(action_id)
        if request is None:
            return None
        # Dữ liệu tuồn ra có thể nằm ở đuôi URL: chủ dự án phải thấy hết trước khi duyệt.
        limit = _MAX_SHOW_FETCH if request.action == "net.fetch" else MAX_SHOW
        return (f"{sanitize(action_id)} agent={sanitize(request.agent_id)} task={sanitize(request.task_id)} "
                f"action={sanitize(request.action)} hash={request.args_hash[:16]} args={render_args(request.args, limit)}")
