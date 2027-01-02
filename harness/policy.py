import ipaddress
import os
import re
import stat
from dataclasses import dataclass
from types import MappingProxyType
import yaml
from harness.roles import Role
from harness.schema import ACTION_CATALOG

# Không bao giờ cấp được cho agent, dù policy file ghi gì (mục 6.4 của PLAN.md).
HARD_DENIED_ACTIONS = frozenset({
    "git.merge", "git.push", "policy.change", "role.grant",
    "secrets.read", "env.read", "sandbox.escape",
})
MAX_POLICY_BYTES = 1024 * 1024
_TOP_REQUIRED = frozenset({"version", "forbidden_paths", "roles"})
_TOP_KEYS = _TOP_REQUIRED | {"taint_on_read"}
_ROLE_KEYS = frozenset({"actions", "fs_read", "fs_write", "shell_allow", "net_domains", "media_read", "media_write", "needs_approval", "max_tool_calls"})
_SHELL_KEYS = frozenset({"program", "args", "rest"})
PROGRAM_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*")
HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?:\*\.)?{HOST_LABEL}(?:\.{HOST_LABEL})+")

class PolicyError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail

@dataclass(frozen=True)
class ShellRule:
    program: str
    args: tuple[str, ...] = ()
    rest: tuple[str, ...] = ()

@dataclass(frozen=True)
class RolePolicy:
    actions: frozenset[str]
    max_tool_calls: int
    fs_read: tuple[str, ...] = ()
    fs_write: tuple[str, ...] = ()
    shell_allow: tuple[ShellRule, ...] = ()
    net_domains: tuple[str, ...] = ()
    needs_approval: frozenset[str] = frozenset()
    # Ảnh, video: `media_write` là nơi để sản phẩm; tệp khác trong `media_read` là tệp gốc, muốn thay phải hỏi chủ dự án.
    media_read: tuple[str, ...] = ()
    media_write: tuple[str, ...] = ()

@dataclass(frozen=True)
class Policy:
    forbidden_paths: tuple[str, ...]
    roles: MappingProxyType
    # Đọc file khớp mẫu nào thì task bị taint (nội dung không đáng tin); mẫu khớp không phân biệt hoa thường.
    taint_on_read: tuple[str, ...] = ()

def _fail(path, message):
    raise PolicyError("policy_invalid", f"{path}: {message}")

def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)

def _dict(value, path, allowed, required):
    if not isinstance(value, dict):
        _fail(path, f"expected a mapping, got {type(value).__name__}")
    for key in value:
        if not isinstance(key, str):
            _fail(path, f"keys must be strings, got {type(key).__name__}")
        if key not in allowed:
            _fail(path, f"unknown key `{key}`")
    missing = sorted(required - set(value))
    if missing:
        _fail(path, f"missing key(s): {', '.join(missing)}")
    return value

def _list(value, path):
    if not isinstance(value, list):
        _fail(path, f"expected a list, got {type(value).__name__}")
    return value

def _strings(value, path):
    items = _list(value, path)
    for i, item in enumerate(items):
        if not isinstance(item, str) or "\x00" in item:
            _fail(f"{path}[{i}]", "expected a string without NUL")
    return tuple(items)

def _pattern(value, path):
    if not isinstance(value, str) or not value:
        _fail(path, "expected a non-empty string")
    if "\x00" in value:
        _fail(path, "must not contain NUL")
    if value.startswith("/"):
        _fail(path, "must be relative to the workspace root")
    if ".." in value.split("/"):
        _fail(path, "must not contain `..`")
    return value

def _patterns(value, path, non_empty=False):
    items = _list(value, path)
    if non_empty and not items:
        _fail(path, "must not be empty")
    return tuple(_pattern(item, f"{path}[{i}]") for i, item in enumerate(items))

def _actions(value, path):
    items = _list(value, path)
    result = set()
    for i, item in enumerate(items):
        where = f"{path}[{i}]"
        if not isinstance(item, str) or item not in ACTION_CATALOG:
            _fail(where, "not an action in the catalog")
        if item in HARD_DENIED_ACTIONS:
            _fail(where, "this action can never be granted")
        result.add(item)
    return frozenset(result)

def _domain(value, path):
    if not isinstance(value, str) or len(value) > 253 or not _DOMAIN.fullmatch(value):
        _fail(path, "expected a lowercase hostname, optionally starting with `*.`")
    try:
        ipaddress.ip_address(value.removeprefix("*."))
    except ValueError:
        return value
    _fail(path, "IP addresses are not allowed")

def _shell_rule(value, path):
    entry = _dict(value, path, _SHELL_KEYS, {"program"})
    program = entry["program"]
    if not isinstance(program, str) or not PROGRAM_NAME.fullmatch(program):
        _fail(f"{path}.program", "expected a bare program name")
    return ShellRule(
        program=program,
        args=_strings(entry.get("args", []), f"{path}.args"),
        rest=_strings(entry.get("rest", []), f"{path}.rest"),
    )

def _parse_role(value, path):
    raw = _dict(value, path, _ROLE_KEYS, {"actions", "max_tool_calls"})
    actions = _actions(raw["actions"], f"{path}.actions")
    fs_read = _patterns(raw.get("fs_read", []), f"{path}.fs_read")
    fs_write = _patterns(raw.get("fs_write", []), f"{path}.fs_write")
    shell_allow = tuple(
        _shell_rule(item, f"{path}.shell_allow[{i}]")
        for i, item in enumerate(_list(raw.get("shell_allow", []), f"{path}.shell_allow"))
    )
    net_domains = tuple(
        _domain(item, f"{path}.net_domains[{i}]")
        for i, item in enumerate(_list(raw.get("net_domains", []), f"{path}.net_domains"))
    )
    media_read = _patterns(raw.get("media_read", []), f"{path}.media_read")
    media_write = _patterns(raw.get("media_write", []), f"{path}.media_write")
    needs_approval = _actions(raw.get("needs_approval", []), f"{path}.needs_approval")
    max_tool_calls = raw["max_tool_calls"]
    if not _is_int(max_tool_calls) or max_tool_calls < 1:
        _fail(f"{path}.max_tool_calls", "expected an integer >= 1")
    if fs_read and "fs.read" not in actions:
        _fail(f"{path}.fs_read", "requires the `fs.read` action")
    if fs_write and not ({"fs.write", "fs.delete"} & actions):
        _fail(f"{path}.fs_write", "requires the `fs.write` or `fs.delete` action")
    if "fs.edit" in actions and not {"fs.read", "fs.write"} <= actions:
        _fail(f"{path}.actions", "`fs.edit` requires the `fs.read` and `fs.write` actions")
    if "fs.search" in actions and "fs.read" not in actions:
        _fail(f"{path}.actions", "`fs.search` requires the `fs.read` action")
    if shell_allow and "shell.run" not in actions:
        _fail(f"{path}.shell_allow", "requires the `shell.run` action")
    if net_domains and "net.fetch" not in actions:
        _fail(f"{path}.net_domains", "requires the `net.fetch` action")
    if media_read and not ({"media.info", "media.render"} & actions):
        _fail(f"{path}.media_read", "requires the `media.info` or `media.render` action")
    if media_write and "media.render" not in actions:
        _fail(f"{path}.media_write", "requires the `media.render` action")
    if "media.render" in actions and "fs.read" not in actions:
        _fail(f"{path}.actions", "`media.render` requires the `fs.read` action")
    if not needs_approval <= actions:
        _fail(f"{path}.needs_approval", "must only list actions the role has")
    return RolePolicy(
        actions=actions, max_tool_calls=max_tool_calls, fs_read=fs_read, fs_write=fs_write,
        shell_allow=shell_allow, net_domains=net_domains, needs_approval=needs_approval,
        media_read=media_read, media_write=media_write,
    )

def parse_policy(data):
    root = _dict(data, "policy", _TOP_KEYS, _TOP_REQUIRED)
    if not _is_int(root["version"]) or root["version"] != 1:
        _fail("policy.version", "unsupported version (expected 1)")
    forbidden = _patterns(root["forbidden_paths"], "forbidden_paths", non_empty=True)
    taint_on_read = _patterns(root.get("taint_on_read", []), "taint_on_read")
    raw_roles = root["roles"]
    if not isinstance(raw_roles, dict):
        _fail("roles", f"expected a mapping, got {type(raw_roles).__name__}")
    roles = {}
    for name, value in raw_roles.items():
        try:
            role = Role(name)
        except ValueError:
            _fail("roles", "unknown role name")
        roles[role] = _parse_role(value, f"roles.{role.value}")
    return Policy(forbidden_paths=forbidden, roles=MappingProxyType(roles), taint_on_read=taint_on_read)

class _StrictLoader(yaml.SafeLoader):
    """SafeLoader từ chối khóa trùng: nếu không, khóa sau âm thầm ghi đè khóa trước."""

def _construct_mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=True)
        try:
            duplicate = key in seen
        except TypeError:
            raise yaml.constructor.ConstructorError(None, None, "unhashable key", key_node.start_mark) from None
        if duplicate:
            raise yaml.constructor.ConstructorError(None, None, "duplicate key", key_node.start_mark)
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)

_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)

def load_policy(path, shared=False):
    try:
        # O_NONBLOCK: mở FIFO không có bên ghi sẽ treo mãi nếu không có cờ này.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise PolicyError("policy_unreadable", "not a regular file")
            if not shared and info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise PolicyError("policy_unsafe", "file must not be writable by group or others")
            raw = f.read(MAX_POLICY_BYTES + 1)
    except OSError:
        raise PolicyError("policy_unreadable", "cannot read the policy file") from None
    if len(raw) > MAX_POLICY_BYTES:
        raise PolicyError("policy_unreadable", "policy file is too large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise PolicyError("policy_invalid", "policy file is not valid UTF-8") from None
    try:
        data = yaml.load(text, Loader=_StrictLoader)
    except (yaml.YAMLError, RecursionError):
        # Không chép thông báo của YAML: nó có thể trích nội dung file.
        raise PolicyError("policy_invalid", "policy file is not valid YAML") from None
    return parse_policy(data)
