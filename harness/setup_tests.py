"""`harness setup-tests`: dựng image Docker để agent chạy `pytest` của dự án, rồi ghi `sandbox.yaml` cạnh policy.

Đây là lúc duy nhất có mạng, và do chủ dự án ra lệnh sau khi thấy danh sách thư viện. Chỉ nhận tên thư viện kèm phiên bản, chỉ cài gói
dựng sẵn (wheel), nên không dòng nào trong danh sách trỏ được tới nơi khác hay chạy mã lúc cài. Docker chỉ nhận ba tệp do harness viết,
không nhận mã của dự án. Lúc chạy test thì container không có mạng (`harness.sandbox`).
"""

import contextlib
import copy
import hashlib
import os
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path
import yaml
from harness import init, trust
from harness.console import ScenarioError, load_yaml, read_config
from harness.policy import PolicyError, load_policy
from harness.project import FILE, check_exposure, load_project, shares_policy
from harness.review import is_test
from harness.sandbox import _IMAGE, _INPUT_PATH, SandboxError, check_docker_host
from harness.sandbox_config import CONFIG_NAME, _out_of_reach, _parse, _read_config, load_sandbox

DEFAULT_HOST = "unix:///var/run/docker.sock"
_MAX_BYTES = 1_000_000
_NO_TESTER = "If verifier_1 is not among the agents you may message"
_GROUPS = ("test", "tests", "testing", "dev")
_VERSION = r"(?:===|[<>=!~]=|[<>])\s*[A-Za-z0-9.*+!_-]+"
_PACKAGE = re.compile(rf"([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[A-Za-z0-9._,\s-]*\])?\s*(?:{_VERSION}(?:\s*,\s*{_VERSION})*)?\s*(?:;[ -~]*)?")
_ITSELF = re.compile(r"(?:(?:-e|--editable)[ =]*)?\.(?:\[[A-Za-z0-9._,\s-]*\])?")
_INCLUDE = re.compile(r"(?:-r|--requirement)[ =]*(\S+)")
_DOCKERFILE = """\
FROM python:3.13-slim
COPY requirements.txt /tmp/requirements.txt
RUN python -m pip install --no-cache-dir --only-binary=:all: -r /tmp/requirements.txt
COPY run-tests /usr/local/bin/run-tests
RUN chmod 755 /usr/local/bin/run-tests
USER 65534:65534
"""
# Mã của dự án nằm ở /work, chỉ đọc. Không có PYTHONPATH thì test không import được mã khi dự án chưa có conftest.py.
_SCRIPT = """\
#!/bin/sh
PYTHONPATH=/work:/work/src exec python -m pytest -p no:cacheprovider "$@"
"""
_EXTRA_RULES = """
Tests: coder_1 writes pytest tests but runs nothing and never says that tests pass. When coder_1 reports, lead_1 gives verifier_1 the requirements and the paths of the changed files. verifier_1 reads them, runs the command ["pytest", "-q"] and tells lead_1 the exit code, what fails and why, and what the tests do not check. lead_1 has coder_1 fix what fails, at most two rounds, and puts the last test result in its report. If verifier_1 is not among the agents you may message, tests cannot run here: say in the report that no test ran.
"""

# ---------- danh sách thư viện ----------

def _unsupported(where, message="only package names with versions are supported"):
    raise ScenarioError("dependencies_unsupported", f"{where}: {message}")

def _read(path):
    """Tệp thường, không phải symlink, đọc có trần."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            regular = stat.S_ISREG(os.fstat(handle.fileno()).st_mode)
            raw = handle.read(_MAX_BYTES + 1) if regular else b""
        if regular and len(raw) <= _MAX_BYTES:
            return raw.decode("utf-8-sig")
    except (OSError, UnicodeDecodeError):
        pass
    _unsupported(path.name, "expected a plain text file")

def _name(text):
    """Tên thư viện đã chuẩn hóa, hoặc None nếu `text` không phải một thư viện kèm phiên bản."""
    match = _PACKAGE.fullmatch(text)
    return match and re.sub(r"[-_.]+", "-", match[1]).lower()

def _from_requirements(path, included):
    found, number, pending = [], 0, ""
    for line in _read(path).splitlines():
        number += 1
        pending += line
        if pending.endswith("\\"):
            pending = pending[:-1]
            continue
        text = re.sub(r"(^|\s)#.*", "", pending)
        text, pending = re.sub(r"\s--hash=\S+", "", text).strip(), ""
        match = _INCLUDE.fullmatch(text)
        if not text or _ITSELF.fullmatch(text) or match and match[1] in included:
            continue
        if _name(text) is None:
            _unsupported(f"{path.name}, line {number}")
        found.append(text)
    if pending:
        _unsupported(f"{path.name}, line {number}")
    return found

def _listed(value, where):
    if not isinstance(value, list):
        _unsupported(where, "expected a list of packages")
    return value

def _table(value, where):
    if not isinstance(value, dict):
        _unsupported(where, "expected a table")
    return value

def _group(groups, name, seen):
    """Các thư viện của một nhóm, kể cả nhóm mà nó gồm vào. `seen` chặn vòng lặp."""
    if name in seen:
        return []
    seen.add(name)
    if name not in groups:
        _unsupported("pyproject.toml", "a dependency group includes one that does not exist")
    found = []
    for item in _listed(groups[name], "pyproject.toml"):
        if isinstance(item, dict) and set(item) == {"include-group"} and isinstance(item["include-group"], str):
            found += _group(groups, item["include-group"], seen)
        else:
            found.append(item)
    return found

def _from_pyproject(path, others):
    where = path.name
    try:
        data = tomllib.loads(_read(path))
    except (tomllib.TOMLDecodeError, RecursionError):
        _unsupported(where, "not valid TOML")
    project = _table(data.get("project", {}), where)
    tool = data.get("tool", {})
    if "project" not in data and not others and isinstance(tool, dict) and "poetry" in tool:
        _unsupported(where, "lists of Poetry are not read; put the packages into a file named requirements-test.txt")
    found = [*_listed(project.get("dependencies", []), where)]
    optional, groups = _table(project.get("optional-dependencies", {}), where), _table(data.get("dependency-groups", {}), where)
    for name in _GROUPS:
        found += _listed(optional.get(name, []), where)
        if name in groups:
            found += _group(groups, name, set())
    own = _name(project["name"]) if isinstance(project.get("name"), str) else None
    for item in found:
        if not isinstance(item, str) or _name(item.strip()) is None:
            _unsupported(where)
    return [item.strip() for item in found if own is None or _name(item.strip()) != own]

def dependencies(folder):
    """Các thư viện mà dự án khai ở gốc: `requirements*.txt`, `pyproject.toml` (kể cả nhóm dành cho test)."""
    folder = Path(folder)
    names = sorted(name for name in os.listdir(folder) if re.fullmatch(r"requirements.*\.txt", name))
    found = [item for name in names for item in _from_requirements(folder / name, names)]
    if os.path.lexists(folder / "pyproject.toml"):
        found += _from_pyproject(folder / "pyproject.toml", names)
    return sorted(set(found))

def _to_install(folder):
    found = dependencies(folder)
    return found if any(_name(item) == "pytest" for item in found) else [*found, "pytest"]

def fingerprint(folder):
    """Đổi khi danh sách thư viện hoặc cách dựng image đổi."""
    return hashlib.sha256("\n".join([_DOCKERFILE, _SCRIPT, *_to_install(folder)]).encode("utf-8")).hexdigest()

# ---------- Docker của chủ dự án ----------

def _ask_docker(docker, *args):
    try:
        done = subprocess.run([docker, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    return done.stdout.strip() if done.returncode == 0 else None

def _find_docker():
    """(chương trình, địa chỉ socket). Chỉ nhận Docker trên chính máy này."""
    docker = shutil.which("docker")
    if docker is None:
        raise ScenarioError("docker_missing", "running tests needs Docker, and its docker command was not found")
    docker = os.path.abspath(docker)
    host = os.environ.get("DOCKER_HOST") or _ask_docker(docker, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    try:
        check_docker_host(host or "")
    except SandboxError:
        raise ScenarioError("docker_unsupported", "only a Docker that runs on this computer can be used") from None
    if _ask_docker(docker, "version", "--format", "{{.Server.Version}}") is None:
        raise ScenarioError("docker_off", "Docker is not running; start it and try again")
    return docker, host

def _build(docker, packages, folder):
    """Dựng image và trả về id của nó. Đầu ra của Docker hiện thẳng cho chủ dự án."""
    tag = "harness-tests:" + hashlib.sha256(str(folder).encode("utf-8", "surrogateescape")).hexdigest()[:12]
    with tempfile.TemporaryDirectory(prefix="harness-tests-") as temp:
        context = Path(temp)
        for name, text in (("Dockerfile", _DOCKERFILE), ("run-tests", _SCRIPT), ("requirements.txt", "".join(f"{item}\n" for item in packages))):
            (context / name).write_text(text, encoding="utf-8")
        try:
            done = subprocess.run([docker, "build", "--label", "harness-tests=1", "--tag", tag, str(context)], stdin=subprocess.DEVNULL)
            # Id mà `docker image inspect` nói, vì mỗi lần chạy sandbox cũng hỏi đúng chỗ đó.
            image = (_ask_docker(docker, "image", "inspect", "--format", "{{.Id}}", tag) or "") if done.returncode == 0 else ""
        except OSError:
            image = ""
    if not _IMAGE.fullmatch(image):
        raise ScenarioError("build_failed", "Docker could not build the image, see above; a package without a ready-made wheel for Linux cannot be installed")
    return image

# ---------- cấu hình ----------

@dataclass(frozen=True)
class Upgrade:
    """Nội dung mới của `harness.yaml` và policy; None là giữ nguyên. `notes`: những gì đổi, để chủ dự án đọc."""
    project: dict | None
    policy: dict | None
    notes: tuple

def _test_places(coder):
    writes = [item for item in coder.get("fs_write", []) if isinstance(item, str)]
    folders = [item[:-3] for item in writes if item.endswith("/**") and "*" not in item[:-3] and is_test(f"{item[:-3]}/_")]
    return [part for name in folders for part in (name, f"{name}/**")] + [item for item in writes if item.endswith(".py") and "*" not in item and is_test(item)]

def _add_role(policy):
    roles = policy["roles"]
    coder = roles.get("coder")
    places = _test_places(coder) if coder else []
    if not places:
        raise ScenarioError("no_tests_folder", "the policy gives coder no folder for tests, such as tests/**; add one to its fs_write")
    roles["verifier"] = {"actions": ["msg.send", "fs.read", "shell.run"], "fs_read": list(coder.get("fs_read", [])),
                         "shell_allow": [{"program": "pytest", "rest": ["-q", "-x", "-v", *places]}], "max_tool_calls": 100}
    rules = [rule for rule in coder.pop("shell_allow", []) if rule.get("program") != "pytest"]
    if rules:
        coder["shell_allow"] = rules
    else:
        coder["actions"] = [action for action in coder["actions"] if action != "shell.run"]
        if "needs_approval" in coder:
            coder["needs_approval"] = [action for action in coder["needs_approval"] if action != "shell.run"]

def _add_agent(data):
    agents, new = data["agents"], data["new_task"]
    lead = next((agent for agent in agents if agent["role"] == "lead"), None)
    if lead is None or any(agent["id"] == "verifier_1" for agent in agents):
        raise ScenarioError("tests_by_hand", "this project has its own team; add an agent with the role verifier to harness.yaml by hand")
    agents.append({**copy.deepcopy(lead), "id": "verifier_1", "role": "verifier"})
    for name, value in init._TEST_LIMITS.items():
        new[name] = max(new[name], value)
    new["rules"] = init._TEST_RULES if new["rules"].strip() == init._RULES.strip() else new["rules"].rstrip() + "\n" + _EXTRA_RULES.strip() + "\n"

def _upgrade(folder, project):
    """Thêm agent chạy test vào dự án cấu hình từ trước. Chỉ thêm phần thiếu, giữ những gì chủ dự án đã viết."""
    data, policy = load_yaml(read_config(folder / FILE, "project", FILE, _MAX_BYTES), "project", FILE), load_yaml(read_config(project.policy, "policy", "the policy", _MAX_BYTES), "policy", "the policy")
    no_role, no_agent = "verifier" not in policy["roles"], all(agent["role"] != "verifier" for agent in data["agents"])
    notes = []
    if no_role:
        _add_role(policy)
        notes += ["the role verifier may read the project and run pytest, and changes nothing", "coder no longer runs pytest itself"]
    if no_agent:
        _add_agent(data)
        new = data["new_task"]
        notes += ["a new agent verifier_1 runs the tests, with the model of the lead", "the rules for new tasks tell the agents how to use it",
                  f"limits of each task: {new['max_calls']} calls, {new['max_tokens']} tokens"]
    return Upgrade(data if no_agent else None, policy if no_role else None, tuple(notes))

def _target(project):
    return os.path.join(os.path.realpath(project.policy.parent), CONFIG_NAME)

def _keep(folder, path, raw):
    """Giữ bản cũ trong `.harness/backup`, nơi agent không với tới."""
    kept = folder / ".harness" / "backup"
    with contextlib.suppress(FileExistsError):
        os.mkdir(kept, 0o700)
    init.write_new(kept / f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}.{path.name}", raw.decode("utf-8"))

def _replace(path, text):
    temp = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
    made = init.write_new(temp, text)
    try:
        os.replace(temp, path)
    except OSError:
        init._remove(temp, made)
        raise

def _write(folder, project, texts):
    """Thay các tệp rồi nạp lại như lúc mở dự án; có gì không ổn thì trả mọi tệp về như cũ."""
    old = {path: path.read_bytes() if path.exists() else None for path in texts}
    for path, raw in old.items():
        if raw is not None:
            _keep(folder, path, raw)
    try:
        for path, text in texts.items():
            _replace(path, text)
        policy = load_policy(project.policy)
        check_exposure(policy, load_project(folder))
        load_sandbox(project.policy, folder, policy.forbidden_paths)
    except BaseException:
        for path, raw in old.items():
            if raw is None:
                path.unlink(missing_ok=True)
            else:
                _replace(path, raw.decode("utf-8"))
        raise

# ---------- lúc mở dự án ----------

@dataclass(frozen=True)
class Session:
    """`sandbox`: bật chạy lệnh thật; `without`: các agent không gọi tới trong phiên này; `notes`: lời báo cho chủ dự án."""
    sandbox: bool = False
    without: tuple = ()
    notes: tuple = ()

def _packages_changed(project):
    kept = _parse(_read_config(_target(project))).get("dependencies")
    try:
        return kept is not None and kept != fingerprint(project.folder)
    except (ScenarioError, OSError):
        return True

def for_session(project, options):
    """Phiên này có chạy test thật không. Không chạy được thì bỏ agent chạy test ra khỏi phiên, để không tốn lần gọi model nào cho nó."""
    if "--sandbox" in options:
        return Session()
    policy = load_policy(project.policy, shared=shares_policy(project))
    if not any("shell.run" in role.actions for role in policy.roles.values()):
        return Session()
    # Chỉ quy trình do harness viết mới nói phải làm gì khi thiếu agent này; đội hình riêng của chủ dự án thì để nguyên.
    without = ("verifier_1",) if _NO_TESTER in project.rules else ()
    if not os.path.lexists(_target(project)):
        return Session(without=without, notes=("note: tests are off; harness setup-tests lets an agent run them, in Docker",))
    try:
        load_sandbox(project.policy, project.folder, policy.forbidden_paths).check_backend()
        changed = _packages_changed(project)
    except SandboxError as exc:
        return Session(without=without, notes=(f"warning: tests are off in this session: {exc.detail}; start Docker, or run harness setup-tests again",))
    return Session(True, notes=("warning: the packages of the project changed; run harness setup-tests again so that tests can use them",) if changed else ())

# ---------- lệnh ----------

def _describe(packages, notes):
    lines = ["Agents will run pytest in a Docker image without network. Packages to download from PyPI for it:", *(f"  {item}" for item in packages)]
    if notes:
        lines += ["", "Changes to the configuration (the old files are kept in .harness/backup):", *(f"  {note}" for note in notes)]
    return "\n".join(lines)

def run(folder, ask):
    """Trả về mã thoát. `ask` nhận câu hỏi và trả về có đồng ý không; mọi thứ kiểm được đều kiểm trước khi hỏi."""
    folder = Path(folder)
    if not _INPUT_PATH.fullmatch(str(folder)):
        raise ScenarioError("folder_unsupported", "Docker cannot take a folder whose path has spaces or special characters")
    if not trust.keeps_permissions(folder):
        raise ScenarioError("folder_unsupported", "this drive does not keep file permissions, which the test configuration needs")
    try:
        project = load_project(folder)
        policy = load_policy(project.policy)
        target = Path(_target(project))
        if not _out_of_reach(str(target), str(folder), policy.forbidden_paths):
            raise ScenarioError("project_exposed", "the policy must list sandbox.yaml in forbidden_paths")
        packages, mark = _to_install(folder), fingerprint(folder)
        change = _upgrade(folder, project)
        docker, host = _find_docker()
        print(_describe(packages, change.notes), flush=True)
        if not ask("Build the image now? [y/N] "):
            print("nothing was changed")
            return 1
        settings = {"image": _build(docker, packages, folder), "programs": {"pytest": "/usr/local/bin/run-tests"}, "docker": docker}
        if host != DEFAULT_HOST:
            settings["docker_host"] = host
        texts = {target: init._dump(init.SANDBOX_NOTE, {**settings, "dependencies": mark})}
        if change.policy is not None:
            texts[project.policy] = init._dump(init.POLICY_NOTE, change.policy)
        if change.project is not None:
            texts[folder / FILE] = init._dump(init.PROJECT_NOTE, change.project)
        _write(folder, project, texts)
    except (PolicyError, SandboxError) as exc:
        raise ScenarioError(exc.code, exc.detail) from None
    print("tests are on: verifier_1 runs them in tasks started from now on; run this command again when the packages change")
    return 0
