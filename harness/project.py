"""`harness.yaml`: cấu hình viết một lần cho một dự án, để mỗi việc mới chỉ cần lời yêu cầu."""
import os
from dataclasses import dataclass
from pathlib import Path
from harness.console import MAX_TASK_CALLS, MAX_TASK_HOPS, MAX_TASK_SECONDS, MAX_TASK_TOKENS, Scenario, ScenarioError, TaskSpec, _parse_agents, load_yaml, read_config
from harness.normalize import path_matches

FILE = "harness.yaml"
MAX_TASK_TEXT = 12_000
_MAX_RULES = 4_000
_MAX_BYTES = 1_000_000
_LIMITS = {"max_calls": MAX_TASK_CALLS, "max_tokens": MAX_TASK_TOKENS, "max_hop": MAX_TASK_HOPS, "time_limit": MAX_TASK_SECONDS}

@dataclass(frozen=True)
class Project:
    folder: Path
    policy: Path
    scenario: Scenario
    to: str
    rules: str
    limits: dict

    def task(self, task_id, text):
        """Việc mới: lời yêu cầu đứng trước, quy trình chung đứng sau, luôn đủ bốn trần."""
        return TaskSpec(self.to, task_id, f"{text}\n\nHow to work:\n{self.rules}", **self.limits)

def _invalid(path, message):
    raise ScenarioError("project_invalid", f"{path}: {message}")

def _keys(value, path, wanted):
    if not isinstance(value, dict) or set(value) != wanted:
        _invalid(path, f"expected exactly these keys: {', '.join(sorted(wanted))}")
    return value

def load_project(folder):
    folder = Path(folder)
    data = _keys(load_yaml(read_config(folder / FILE, "project", FILE, _MAX_BYTES), "project", FILE), FILE, {"version", "policy", "agents", "new_task"})
    if type(data["version"]) is not int or data["version"] != 1:
        _invalid("version", "unsupported version (expected 1)")
    if not (isinstance(data["policy"], str) and data["policy"].strip()):
        _invalid("policy", "expected the path of a policy file")
    try:
        agents = _parse_agents(data["agents"], "agents")
    except ScenarioError as exc:
        raise ScenarioError("project_invalid", exc.detail) from None
    new = _keys(data["new_task"], "new_task", {"to", "rules", *_LIMITS})
    if new["to"] not in [agent.agent_id for agent in agents]:
        _invalid("new_task.to", "unknown agent")
    rules = new["rules"]
    if not (isinstance(rules, str) and rules.strip() and len(rules) <= _MAX_RULES):
        _invalid("new_task.rules", f"expected a non-empty text of at most {_MAX_RULES} characters")
    for name, most in _LIMITS.items():
        if type(new[name]) is not int or not 1 <= new[name] <= most:
            _invalid(f"new_task.{name}", f"expected a whole number from 1 to {most}")
    return Project(folder, folder / data["policy"], Scenario(agents, ()), new["to"], rules.strip(), {name: new[name] for name in _LIMITS})

def check_exposure(policy, project):
    """Từ chối khi policy cho một role đọc hoặc ghi `harness.yaml`, hay chính tệp policy nếu nó nằm trong thư mục dự án."""
    root = os.path.realpath(project.folder)
    found = set()
    for path in (project.folder / FILE, project.policy):
        # Cả chỗ đặt tệp lẫn nơi nó trỏ tới nếu là symlink: sửa được một trong hai là đổi được cấu hình.
        found |= {os.path.join(os.path.realpath(path.parent), path.name), os.path.realpath(path)}
    for relative in sorted(os.path.relpath(path, root) for path in found):
        if relative.split(os.sep)[0] == ".." or path_matches(relative, policy.forbidden_paths, case_sensitive=False):
            continue
        for role in policy.roles.values():
            if path_matches(relative, (*role.fs_read, *role.fs_write), case_sensitive=False):
                raise ScenarioError("project_exposed", "the policy lets an agent read or write the configuration")

def read_task_text(path):
    """Lời yêu cầu trong một tệp văn bản thường."""
    raw = read_config(path, "task_text", "the request file", _MAX_BYTES)
    try:
        text = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        text = ""
    if not text or len(text) > MAX_TASK_TEXT or not all(char.isprintable() or char in "\n\t\r" for char in text):
        raise ScenarioError("task_text_invalid", f"expected plain UTF-8 text of 1 to {MAX_TASK_TEXT} characters")
    return text
