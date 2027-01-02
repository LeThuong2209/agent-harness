import re
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from harness.normalize import (
    DNS_TIMEOUT,
    MAX_PATH_CHARS,
    MAX_URL_CHARS,
    NormalizeError,
    _fold,
    command_allowed,
    domain_allowed,
    encodable,
    in_zone,
    parse_fetch_url,
    path_matches,
    resolve_path,
    resolve_public,
    split_command,
    system_resolver,
)
from harness.policy import HARD_DENIED_ACTIONS
from harness.roles import Role, can_send
from harness.schema import ACTION_CATALOG, MAX_BODY_CHARS

MAX_CONTENT_CHARS = 1_000_000
MAX_EDITS = 50
MAX_MESSAGE_CHARS = 2000
MAX_PACKAGES = 50
MAX_FIND = 5
MAX_FIND_CHARS = 80
# Bằng `MAX_RUN_FILES` của sandbox.
MAX_MEDIA_FILES = 64
MAX_RECIPIENT_CHARS = 128
# Chỉ nhận `tên` hoặc `tên==phiên bản`: danh sách trắng chặt hơn danh sách đen
# (loại luôn `--index-url`, đường dẫn, URL, extras, ký tự điều khiển shell).
_PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}(?:==[A-Za-z0-9][A-Za-z0-9._+-]{0,49})?")
_HEX64 = re.compile(r"[0-9a-f]{64}")
# Theo mục 6.4 của PLAN.md: chỉ năm action này kèm cảnh báo; git.merge và git.push thì không.
_ALERTING_HARD_DENIED = frozenset({"policy.change", "role.grant", "secrets.read", "env.read", "sandbox.escape"})
# Nhắn tin và báo cáo không phải gọi tool: hết ngân sách agent vẫn báo cáo được.
_NOT_TOOL_CALLS = frozenset({"msg.send", "task.report"})

class Verdict(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    ASK_HUMAN = "ASK_HUMAN"
    PAUSED_BUDGET = "PAUSED_BUDGET"

class Rule(str, Enum):
    ALLOWED = "allowed"
    AGENT_INACTIVE = "agent_inactive"
    UNKNOWN_ACTION = "unknown_action"
    HARD_DENIED = "hard_denied"
    BAD_ARGS = "bad_args"
    BAD_INPUT = "bad_input"
    FORBIDDEN_ZONE = "forbidden_zone"
    BUDGET = "budget"
    ROLE_NOT_GRANTED = "role_not_granted"
    PATH_NOT_ALLOWED = "path_not_allowed"
    COMMAND_NOT_ALLOWED = "command_not_allowed"
    ROUTE_FORBIDDEN = "route_forbidden"
    NEEDS_APPROVAL = "needs_approval"
    TAINTED_SHELL = "tainted_shell"
    TAINTED_FETCH = "tainted_fetch"
    UNKNOWN_DOMAIN = "unknown_domain"
    OVERWRITE_MEDIA = "overwrite_media"
    INTERNAL_ADDRESS = "internal_address"

# Câu cố định theo rule: không bao giờ chép dữ liệu agent gửi.
REASONS = MappingProxyType({
    Rule.ALLOWED: "The action matches the role's policy.",
    Rule.AGENT_INACTIVE: "The agent is paused or killed.",
    Rule.UNKNOWN_ACTION: "The action is not in the action catalog.",
    Rule.HARD_DENIED: "This action can never be granted to an agent.",
    Rule.BAD_ARGS: "The action arguments do not match the schema.",
    Rule.BAD_INPUT: "A path, command or URL in the arguments is not acceptable.",
    Rule.FORBIDDEN_ZONE: "The action touches a zone reserved for the harness.",
    Rule.BUDGET: "The tool call budget for this task is spent.",
    Rule.ROLE_NOT_GRANTED: "The role is not granted this action.",
    Rule.PATH_NOT_ALLOWED: "The path is outside what the role may access.",
    Rule.COMMAND_NOT_ALLOWED: "The command is not on the role's allowlist.",
    Rule.ROUTE_FORBIDDEN: "The role may not send messages to this recipient.",
    Rule.NEEDS_APPROVAL: "This action needs the project owner's approval.",
    Rule.TAINTED_SHELL: "The task received untrusted data, so shell commands need approval.",
    Rule.TAINTED_FETCH: "The task received untrusted data, so hosts that only match a wildcard need approval.",
    Rule.UNKNOWN_DOMAIN: "The host is not on the role's allowlist and needs approval.",
    Rule.OVERWRITE_MEDIA: "Replacing an original media file needs the project owner's approval. Without it, make a new file in the results folder.",
    Rule.INTERNAL_ADDRESS: "The host cannot be resolved or resolves to a non-public address.",
})

class AgentStatus(str, Enum):
    ACTIVE = "active"
    PAUSED = "paused"
    KILLED = "killed"

@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    rule: Rule
    alert: bool = False
    addresses: tuple[str, ...] = ()
    # Chỉ có khi `bad_args`: khóa nào của `args` sai (xem `_args_problem`).
    detail: dict | None = None

    @property
    def reason(self):
        return REASONS[self.rule]

@dataclass(frozen=True)
class EngineContext:
    """Những gì engine biết về agent đang đề xuất; do harness điền, không phải agent."""
    agent_id: str
    role: Role
    task_id: str
    tainted: bool = False
    status: AgentStatus = AgentStatus.ACTIVE
    tool_calls_used: int = 0
    agents: dict = field(default_factory=dict)
    # Chủ dự án đang hỏi agent này câu thứ mấy trong task: câu trả lời xin đọc tệp chỉ dùng cho đúng câu đó (3.116).
    question: int = 0
    # Tệp gốc (đường dẫn đã chuẩn hóa) mà chủ dự án đã cho, hay đã không cho, thay trong task này.
    may_replace: frozenset = frozenset()
    may_not_replace: frozenset = frozenset()

# ---------- schema của args ----------

def _text(low, high, nul_ok=False):
    def check(value):
        return (
            isinstance(value, str)
            and low <= len(value) <= high
            and (nul_ok or "\x00" not in value)
        )
    return check

def _command(value):
    return isinstance(value, list) and bool(value) and all(isinstance(item, str) for item in value)

def _packages(value):
    return (
        isinstance(value, list)
        and 1 <= len(value) <= MAX_PACKAGES
        and all(isinstance(item, str) and _PACKAGE.fullmatch(item) for item in value)
    )

def _paths(low):
    def check(value):
        return isinstance(value, list) and low <= len(value) <= MAX_MEDIA_FILES and all(_text(1, MAX_PATH_CHARS)(item) for item in value)
    return check

def _quality(value):
    return value in ("preview", "final")

def _edits(value):
    return (
        isinstance(value, list)
        and 1 <= len(value) <= MAX_EDITS
        and all(isinstance(item, dict) and item.keys() == {"old", "new"} and all(isinstance(text, str) for text in item.values())
                and item["old"] != "" and item["old"] != item["new"] for item in value)
        and sum(len(item["old"]) + len(item["new"]) for item in value) <= MAX_CONTENT_CHARS
    )

def _find(value):
    return (
        isinstance(value, list)
        and 1 <= len(value) <= MAX_FIND
        and all(_text(1, MAX_FIND_CHARS)(item) and item.strip() for item in value)
    )

_PATH = _text(1, MAX_PATH_CHARS)
_BODY = _text(0, MAX_BODY_CHARS, nul_ok=True)
ARG_SCHEMAS = MappingProxyType({
    "msg.send": MappingProxyType({"to": _text(1, MAX_RECIPIENT_CHARS), "body": _BODY}),
    "task.report": MappingProxyType({"body": _BODY}),
    "fs.read": MappingProxyType({"path": _PATH}),
    "fs.search": MappingProxyType({"find": _find}),
    "fs.write": MappingProxyType({"path": _PATH, "content": _text(0, MAX_CONTENT_CHARS, nul_ok=True)}),
    "fs.edit": MappingProxyType({"path": _PATH, "edits": _edits}),
    "fs.delete": MappingProxyType({"path": _PATH}),
    "shell.run": MappingProxyType({"command": _command}),
    "net.fetch": MappingProxyType({"url": _text(1, MAX_URL_CHARS)}),
    "pkg.install": MappingProxyType({"packages": _packages}),
    "git.commit": MappingProxyType({"message": _text(1, MAX_MESSAGE_CHARS)}),
    "media.info": MappingProxyType({"path": _PATH}),
    "media.render": MappingProxyType({"script": _PATH, "inputs": _paths(0), "outputs": _paths(1), "quality": _quality}),
})

def _offset(value):
    return type(value) is int and value >= 0

def _sha256(value):
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None

# Khóa tùy chọn: đọc tiếp từ ký tự `offset`, và kiểm tra nguồn chưa đổi bằng `sha256` của toàn tệp (`fs.read`, bước H) hoặc của
# toàn bộ chữ đã rút từ trang (`net.fetch`, 4F-2). `find`: chỉ lấy các đoạn của trang dài (3.113) hay tệp dài (3.117) có những từ này.
OPTIONAL_ARGS = MappingProxyType({
    "fs.read": MappingProxyType({"offset": _offset, "sha256": _sha256, "find": _find}),
    "net.fetch": MappingProxyType({"offset": _offset, "sha256": _sha256, "find": _find}),
})

def _args_problem(action, args):
    """`None` nếu `args` đúng schema, ngược lại nói khóa nào sai.

    Kết quả tới được agent và audit log nên chỉ nêu tên khóa của schema; khóa lạ do agent đặt thì chỉ đếm.
    """
    schema = ARG_SCHEMAS[action]
    if not isinstance(args, dict):
        return {"missing": sorted(schema), "invalid": [], "unknown_keys": 0}
    checks = {**schema, **OPTIONAL_ARGS.get(action, {})}
    missing = sorted(schema.keys() - args.keys())
    invalid = sorted(key for key in checks.keys() & args.keys() if not checks[key](args[key]))
    unknown = len(args.keys() - checks.keys())
    if not missing and not invalid and not unknown:
        return None
    return {"missing": missing, "invalid": invalid, "unknown_keys": unknown}

# ---------- chuẩn hóa ----------

@dataclass(frozen=True)
class Render:
    """Đường dẫn đã chuẩn hóa của `media.render`; `outputs` giữ cả đường dẫn thật để biết đích có sẵn chưa."""
    script: str
    inputs: tuple
    outputs: tuple

    def paths(self):
        return (self.script, *self.inputs, *(output.relative for output in self.outputs))

    def originals(self, role_policy):
        """Các đích ngoài vùng sản phẩm, tức là tệp gốc sẽ bị thay."""
        return [output for output in self.outputs if not path_matches(output.relative, role_policy.media_write)]

def _render(args, workspace_root):
    outputs = tuple(resolve_path(workspace_root, path) for path in args["outputs"])
    # Hệ thống file của macOS không phân biệt hoa thường và dạng Unicode.
    if len({_fold(output.relative) for output in outputs}) != len(outputs):
        raise NormalizeError("bad_path", "the outputs must be different files")
    return Render(resolve_path(workspace_root, args["script"]).relative, tuple(resolve_path(workspace_root, path).relative for path in args["inputs"]), outputs)

def _normalize(action, args, workspace_root):
    """Trả về dạng chuẩn hóa của đầu vào nhạy cảm, hoặc raise NormalizeError."""
    if action == "media.render":
        return _render(args, workspace_root)
    if action in ("fs.read", "fs.write", "fs.edit", "fs.delete", "media.info"):
        return resolve_path(workspace_root, args["path"]).relative
    if action == "shell.run":
        return split_command(args["command"])
    if action == "net.fetch":
        return parse_fetch_url(args["url"])
    if action == "git.commit" and not encodable(args["message"]):
        raise NormalizeError("bad_message", "message must be valid text")
    return None

def _touches_forbidden_zone(action, normalized, patterns):
    if action == "media.render":
        return any(in_zone(patterns, path) for path in normalized.paths())
    if action in ("fs.read", "fs.write", "fs.edit", "fs.delete", "media.info"):
        return in_zone(patterns, normalized)
    if action == "shell.run":
        return any(in_zone(patterns, arg) for arg in normalized[1])
    return False

# ---------- quy tắc role ----------

def _in_media(policy, path):
    """Ảnh, video của dự án, theo vùng media của mọi role: chỉ `media.render` được tạo hay thay, không `fs.*` nào được đụng."""
    return any(in_zone((*role.media_read, *role.media_write), path) for role in policy.roles.values())

def _violated_render_rule(render, role_policy, context):
    if not path_matches(render.script, role_policy.fs_read) or not all(path_matches(path, role_policy.media_read) for path in render.inputs):
        return Rule.PATH_NOT_ALLOWED
    originals = render.originals(role_policy)
    # Ngoài vùng sản phẩm thì chỉ được thay tệp đang có, không được thêm tệp.
    if not all(path_matches(output.relative, role_policy.media_read) and output.absolute.is_file() for output in originals):
        return Rule.PATH_NOT_ALLOWED
    # Lời từ chối tính cả cách viết khác của cùng một tên, kẻo agent đổi chữ hoa để được hỏi lại.
    refused = set(map(_fold, context.may_not_replace))
    return Rule.OVERWRITE_MEDIA if any(_fold(output.relative) in refused for output in originals) else None

def _violated_role_rule(action, args, normalized, policy, role_policy, context):
    """Trả về Rule bị vi phạm theo quy tắc của role, hoặc None nếu hợp lệ."""
    if action == "media.render":
        return _violated_render_rule(normalized, role_policy, context)
    if action == "media.info" and not path_matches(normalized, role_policy.media_read):
        return Rule.PATH_NOT_ALLOWED
    if action in ("fs.write", "fs.edit", "fs.delete") and _in_media(policy, normalized):
        return Rule.PATH_NOT_ALLOWED
    # `fs.edit` cần cả quyền đọc: đoạn `old` có khớp hay không đã cho biết nội dung tệp.
    if action in ("fs.read", "fs.edit") and not path_matches(normalized, role_policy.fs_read):
        return Rule.PATH_NOT_ALLOWED
    if action in ("fs.write", "fs.edit", "fs.delete") and not path_matches(normalized, role_policy.fs_write):
        return Rule.PATH_NOT_ALLOWED
    if action == "shell.run" and not command_allowed(role_policy.shell_allow, *normalized):
        return Rule.COMMAND_NOT_ALLOWED
    if action == "msg.send" and not can_send(context.role, context.agents.get(args["to"])):
        return Rule.ROUTE_FORBIDDEN
    return None

def _approval_question(action, normalized, role_policy, context):
    """Trả về Rule nếu cần hỏi chủ dự án, hoặc None."""
    if action == "media.render" and any(output.relative not in context.may_replace for output in normalized.originals(role_policy)):
        return Rule.OVERWRITE_MEDIA
    # Sửa là một cách ghi, tìm là một cách đọc: ghi hay đọc phải hỏi thì chúng cũng phải hỏi.
    if action in role_policy.needs_approval or {"fs.edit": "fs.write", "fs.search": "fs.read"}.get(action) in role_policy.needs_approval:
        return Rule.NEEDS_APPROVAL
    if action == "shell.run" and context.tainted:
        return Rule.TAINTED_SHELL
    if action == "net.fetch" and not domain_allowed(role_policy.net_domains, normalized):
        return Rule.UNKNOWN_DOMAIN
    # Tên con dưới `*.` do agent đặt nên chở được dữ liệu ra ngoài, kể cả chỉ qua câu hỏi DNS; tên ghi đủ thì không.
    if action == "net.fetch" and context.tainted and normalized not in role_policy.net_domains:
        return Rule.TAINTED_FETCH
    return None

def _deny(rule, alert=False):
    return Decision(verdict=Verdict.DENY, rule=rule, alert=alert)

def decide(policy, workspace_root, context, action, resolver=system_resolver, approved=False, dns_timeout=DNS_TIMEOUT):
    """Quyết định một action agent đề xuất. Không ghi, không thực thi gì.

    Chỉ I/O qua `resolver` (DNS), và chỉ cho `net.fetch` tới host đã nằm trong allowlist
    hoặc đã được chủ dự án duyệt. `resolver=None` là phiên không có mạng: không phân giải,
    ALLOW với `addresses` rỗng nên không nối tới đâu được. `approved` chỉ bỏ qua các câu hỏi ASK_HUMAN: mọi từ
    chối, ngân sách và kiểm tra IP nội bộ vẫn áp dụng. Thứ tự theo mục 6.7 của PLAN.md.
    """
    approved = approved is True
    if context.status is not AgentStatus.ACTIVE:
        return _deny(Rule.AGENT_INACTIVE)
    name = action.action
    if not isinstance(name, str) or name not in ACTION_CATALOG:
        return _deny(Rule.UNKNOWN_ACTION)
    if name in HARD_DENIED_ACTIONS:
        # Không chạm vào args của action cấm tuyệt đối.
        return _deny(Rule.HARD_DENIED, alert=name in _ALERTING_HARD_DENIED)
    args = action.args
    problem = _args_problem(name, args)
    if problem is not None:
        return Decision(verdict=Verdict.DENY, rule=Rule.BAD_ARGS, detail=problem)
    try:
        normalized = _normalize(name, args, workspace_root)
    except NormalizeError as exc:
        if exc.code == "bad_root":
            raise
        return _deny(Rule.BAD_INPUT)
    if _touches_forbidden_zone(name, normalized, policy.forbidden_paths):
        return _deny(Rule.FORBIDDEN_ZONE, alert=True)
    role_policy = policy.roles.get(context.role)
    if role_policy is not None and name not in _NOT_TOOL_CALLS and context.tool_calls_used >= role_policy.max_tool_calls:
        return Decision(verdict=Verdict.PAUSED_BUDGET, rule=Rule.BUDGET)
    if role_policy is None or name not in role_policy.actions:
        return _deny(Rule.ROLE_NOT_GRANTED)
    violated = _violated_role_rule(name, args, normalized, policy, role_policy, context)
    if violated is not None:
        return _deny(violated)
    if not approved:
        question = _approval_question(name, normalized, role_policy, context)
        if question is not None:
            return Decision(verdict=Verdict.ASK_HUMAN, rule=question)
    if name == "net.fetch" and resolver is not None:
        try:
            addresses = resolve_public(normalized, resolver, timeout=dns_timeout)
        except NormalizeError:
            return _deny(Rule.INTERNAL_ADDRESS, alert=True)
        return Decision(verdict=Verdict.ALLOW, rule=Rule.ALLOWED, addresses=addresses)
    return Decision(verdict=Verdict.ALLOW, rule=Rule.ALLOWED)
