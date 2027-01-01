"""`harness setup-tests`: dựng image Docker để agent chạy test của dự án (`pytest`, hoặc `npm test`), rồi ghi `sandbox.yaml` cạnh policy.

Đây là lúc duy nhất có mạng, và do chủ dự án ra lệnh sau khi thấy danh sách thư viện. Chỉ nhận tên thư viện kèm phiên bản, không
chạy mã của thư viện lúc cài (Python: chỉ wheel; npm: `--ignore-scripts`), nên không dòng nào trong danh sách trỏ được tới nơi khác hay chạy
mã lúc cài. Docker chỉ nhận vài tệp do harness viết và `package-lock.json` đã kiểm, không nhận mã của dự án. Lúc chạy test thì container không có mạng (`harness.sandbox`).
"""

import contextlib
import copy
import hashlib
import json
import os
import re
import secrets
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
from harness.roles import Role
from harness.sandbox import _IMAGE, _INPUT_PATH, SandboxError, check_docker_host
from harness.sandbox_config import CONFIG_NAME, _out_of_reach, _parse, _read_config, find_docker, load_sandbox
from harness.text import MAX_SHOW, sanitize

DEFAULT_HOST = "unix:///var/run/docker.sock"
_MAX_BYTES = 1_000_000
_MAX_LOCK_BYTES = 20_000_000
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
REGISTRY = "https://registry.npmjs.org/"
_NODE_PARTS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_NODE_NAME = re.compile(r"(?:@[a-z0-9~_-][a-z0-9._~-]*/)?[A-Za-z0-9~_][A-Za-z0-9._~-]*")
# Phiên bản hoặc thẻ. Không có `:`, `/`, `#`, nên không phải URL, đường dẫn hay kho git.
_NODE_VERSION = re.compile(r"(?!\.)[0-9A-Za-z^~<>=|*+. -]*(?<!\.tgz)(?<!\.tar)(?<!\.gz)")
_OTHER_LOCKS = ("yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")
# Thư viện nằm ở gốc container: mã ở /work tìm lên tới đó. Không cài thẳng ở gốc được: npm hỏng khi thư mục đang đứng là `/`. Vài công cụ ghi tệp tạm vào node_modules, nên các chỗ ấy trỏ sang /tmp.
_NODE_DOCKERFILE = """\
FROM node:24-slim
WORKDIR /packages
COPY package*.json ./
RUN npm INSTALL --ignore-scripts --no-audit --no-fund --registry=REGISTRY && mkdir -p node_modules && mv node_modules / && rm -rf /packages/* /root/.npm
RUN for name in .vite .vite-temp .cache; do rm -rf "/node_modules/$name" && ln -s "/tmp/$name" "/node_modules/$name"; done
COPY run-tests /usr/local/bin/run-tests
RUN chmod 755 /usr/local/bin/run-tests
USER 65534:65534
"""
_NO_SCRIPT = "no test specified"
_NODE_HAS_SCRIPT = (
    'let s; try { s = JSON.parse(require("fs").readFileSync("/work/package.json", "utf8")).scripts.test } catch {} '
    f'process.exit(typeof s === "string" && s && !s.includes("{_NO_SCRIPT}") ? 0 : 1)'
)
# Mã 5 nghĩa là không có test nào, như `pytest`. Công cụ khác thoát 5 vì lý do khác (Mocha: năm test hỏng), nên mọi lỗi đều thành 1.
_NODE_SCRIPT = f"""\
#!/bin/sh
export HOME=/tmp CI=true NO_COLOR=1 npm_config_update_notifier=false
mkdir -p /tmp/.vite /tmp/.vite-temp /tmp/.cache
if node -e '{_NODE_HAS_SCRIPT}'; then set -- npm test; else set -- node --test; fi
{{ "$@" 2>&1; echo $? > /tmp/.exit; }} | tee /tmp/.output
code=$(cat /tmp/.exit)
if grep -Eq '^No (tests|test files) found, exiting with code [01]$' /tmp/.output; then exit 5; fi
if [ "$code" != 0 ]; then exit 1; fi
if grep -Eq '^(ℹ|#) tests 0$|^ *0 passing( |$)' /tmp/.output; then exit 5; fi
exit 0
"""
_EXTRA_RULES = """
Tests: coder_1 writes {write} but runs nothing and never says that tests pass. When coder_1 reports, lead_1 gives verifier_1 the requirements and the paths of the changed files. verifier_1 reads them, runs the command {run} and tells lead_1 the exit code, what fails and why, and what the tests do not check. lead_1 has coder_1 fix only what fails or breaks a requirement, at most two rounds, and puts the last test result and anything else that verifier_1 noticed in its report. If verifier_1 is not among the agents you may message, tests cannot run here: say in the report that no test ran.
"""

# ---------- danh sách thư viện ----------

@dataclass(frozen=True)
class Recipe:
    """Cách dựng image. `files`: mọi thứ gửi cho Docker; `lines`: lời tả cho chủ dự án; `failed`: gợi ý khi dựng hỏng."""
    program: str
    files: dict
    lines: tuple
    failed: str

def _unsupported(where, message="only package names with versions are supported"):
    raise ScenarioError("dependencies_unsupported", f"{where}: {message}")

def _read(path, most=_MAX_BYTES):
    """Tệp thường, không phải symlink, đọc có trần."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            regular = stat.S_ISREG(os.fstat(handle.fileno()).st_mode)
            raw = handle.read(most + 1) if regular else b""
        if regular and len(raw) <= most:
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

def _python(folder):
    packages = _to_install(folder)
    files = {"Dockerfile": _DOCKERFILE, "run-tests": _SCRIPT, "requirements.txt": "".join(f"{item}\n" for item in packages)}
    lines = ("Agents will run pytest in a Docker image without network. Packages to download from PyPI for it:", *(f"  {item}" for item in packages))
    return Recipe("pytest", files, lines, "a package without a ready-made wheel for Linux cannot be installed")

# ---------- package.json ----------

def _json(path, most=_MAX_BYTES):
    try:
        data = json.loads(_read(path, most))
    except (ValueError, RecursionError):
        _unsupported(path.name, "not valid JSON")
    return _object(data, path.name)

def _object(value, where):
    if not isinstance(value, dict):
        _unsupported(where, "expected an object")
    return value

def _versions(value, where):
    """Kiểm một danh sách `tên: phiên bản`."""
    for name, version in _object(value, where).items():
        if not _NODE_NAME.fullmatch(name) or not isinstance(version, str) or not _NODE_VERSION.fullmatch(version):
            _unsupported(where)
    return value

def _check_overrides(value, where):
    """Như danh sách thư viện, nhưng lồng nhau được, và nhận `.` (chính thư viện đó) và `$tên` (cùng phiên bản với một thư viện đã khai)."""
    for name, item in _object(value, where).items():
        if name != "." and not _NODE_NAME.fullmatch(name.rpartition("@")[0] or name):
            _unsupported(where)
        if isinstance(item, dict):
            _check_overrides(item, where)
        elif not isinstance(item, str) or not (_NODE_VERSION.fullmatch(item) or item.startswith("$") and _NODE_NAME.fullmatch(item[1:])):
            _unsupported(where)

def _check_lock(data, where):
    """Mọi thư viện phải nằm trong node_modules và tải từ npm."""
    if "packages" not in data:
        _unsupported(where, "written by a very old npm; run npm install to renew it")
    for path, entry in _object(data["packages"], where).items():
        entry = _object(entry, where)
        source = entry.get("resolved", REGISTRY)
        if path and (not path.startswith("node_modules/") or entry.get("link") or not isinstance(source, str) or not source.startswith(REGISTRY)):
            _unsupported(where, "only packages from npm are supported")

def _node(folder):
    folder = Path(folder)
    where, sent, script = "package.json", {"private": True}, None
    if os.path.lexists(folder / where):
        data = _json(folder / where)
        if "workspaces" in data:
            _unsupported(where, "projects with workspaces are not supported")
        sent.update((part, _versions(data[part], where)) for part in _NODE_PARTS if part in data)
        if "overrides" in data:
            _check_overrides(data["overrides"], where)
            sent["overrides"] = data["overrides"]
        script = _object(data.get("scripts", {}), where).get("test")
    files, install = {"package.json": json.dumps(sent, indent=1)}, "install"
    notes = []
    if os.path.lexists(folder / "package-lock.json"):
        data = _json(folder / "package-lock.json", _MAX_LOCK_BYTES)
        _check_lock(data, "package-lock.json")
        files["package-lock.json"], install = json.dumps(data), "ci"
        notes = ["The exact versions come from package-lock.json."]
    else:
        notes = [f"warning: {name} is not read, so versions may differ from yours" for name in _OTHER_LOCKS if os.path.lexists(folder / name)]
    files.update({"Dockerfile": _NODE_DOCKERFILE.replace("INSTALL", install).replace("REGISTRY", REGISTRY), "run-tests": _NODE_SCRIPT})
    packages = sorted({f"  {name} {version}".rstrip() for part in _NODE_PARTS for name, version in sent.get(part, {}).items()})
    command = script if isinstance(script, str) and script and _NO_SCRIPT not in script else "node --test"
    lines = ("Agents will run npm test in a Docker image without network. Packages to download from npm for it:", *(packages or ["  (none)"]), *notes,
             f"In this project, npm test runs: {sanitize(command, MAX_SHOW)}")
    return Recipe("npm", files, lines, "package-lock.json must match package.json, and private packages cannot be installed")

_RECIPES = {"python": _python, "node": _node}

def fingerprint(folder, language="python"):
    """Đổi khi danh sách thư viện hoặc cách dựng image đổi."""
    if language == "python":
        parts = [_DOCKERFILE, _SCRIPT, *_to_install(folder)]
    else:
        parts = [text for _, text in sorted(_RECIPES[language](folder).files.items())]
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()

# ---------- Docker của chủ dự án ----------

def _ask_docker(docker, *args):
    try:
        done = subprocess.run([docker, *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    return done.stdout.strip() if done.returncode == 0 else None

def _find_docker(folder):
    """(chương trình, địa chỉ socket). Chỉ nhận Docker trên chính máy này."""
    docker = find_docker(os.path.realpath(folder))
    if docker is None:
        raise ScenarioError("docker_missing", "running tests needs Docker, and its docker command was not found")
    host = os.environ.get("DOCKER_HOST") or _ask_docker(docker, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    try:
        check_docker_host(host or "")
    except SandboxError:
        raise ScenarioError("docker_unsupported", "only a Docker that runs on this computer can be used") from None
    if _ask_docker(docker, "version", "--format", "{{.Server.Version}}") is None:
        raise ScenarioError("docker_off", "Docker is not running; start it and try again")
    return docker, host

def _build(docker, recipe, folder):
    """Dựng image và trả về id của nó. Đầu ra của Docker hiện thẳng cho chủ dự án."""
    tag = "harness-tests:" + hashlib.sha256(str(folder).encode("utf-8", "surrogateescape")).hexdigest()[:12]
    with tempfile.TemporaryDirectory(prefix="harness-tests-") as temp:
        context = Path(temp)
        for name, text in recipe.files.items():
            (context / name).write_text(text, encoding="utf-8")
        try:
            done = subprocess.run([docker, "build", "--label", "harness-tests=1", "--tag", tag, str(context)], stdin=subprocess.DEVNULL)
            # Id mà `docker image inspect` nói, vì mỗi lần chạy sandbox cũng hỏi đúng chỗ đó.
            image = (_ask_docker(docker, "image", "inspect", "--format", "{{.Id}}", tag) or "") if done.returncode == 0 else ""
        except OSError:
            image = ""
    if not _IMAGE.fullmatch(image):
        raise ScenarioError("build_failed", f"Docker could not build the image, see above; {recipe.failed}")
    return image

# ---------- cấu hình ----------

READ_NOTE = "the lead asks you before it reads files; one answer covers all it reads until it answers you"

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

def test_language(folder, policy):
    """Ngôn ngữ của test. Lệnh mà policy đã cho phép thắng, rồi tới các tệp ở gốc, rồi tới mã của dự án."""
    allowed = {rule.program for name, role in policy.roles.items() if name is Role.VERIFIER for rule in role.shell_allow}
    if allowed:
        return "node" if "npm" in allowed and "pytest" not in allowed else "python"
    return init.root_language(os.listdir(folder)) or init.propose(folder, init.PROGRAMS).language or "python"

def _add_role(policy, language):
    roles = policy["roles"]
    coder = roles.get("coder")
    places = _test_places(coder) if coder else []
    if coder is None or language == "python" and not places:
        raise ScenarioError("no_tests_folder", "the policy gives coder no folder for tests, such as tests/**; add one to its fs_write")
    roles["verifier"] = {"actions": ["msg.send", "fs.read", "shell.run"], "fs_read": list(coder.get("fs_read", [])),
                         "shell_allow": [init.pytest_command(places) if language == "python" else init.npm_command()], "max_tool_calls": 100}
    rules = [rule for rule in coder.pop("shell_allow", []) if rule.get("program") not in ("pytest", "npm")]
    if rules:
        coder["shell_allow"] = rules
    else:
        coder["actions"] = [action for action in coder["actions"] if action != "shell.run"]
        if "needs_approval" in coder:
            coder["needs_approval"] = [action for action in coder["needs_approval"] if action != "shell.run"]

def _add_agent(data, language):
    agents, new = data["agents"], data["new_task"]
    lead = next((agent for agent in agents if agent["role"] == "lead"), None)
    if lead is None or any(agent["id"] == "verifier_1" for agent in agents):
        raise ScenarioError("tests_by_hand", "this project has its own team; add an agent with the role verifier to harness.yaml by hand")
    agents.append({**copy.deepcopy(lead), "id": "verifier_1", "role": "verifier"})
    for name, value in init._TEST_LIMITS.items():
        new[name] = max(new[name], value)
    new["rules"] = init.test_rules(language) if new["rules"].strip() == init._RULES.strip() else new["rules"].rstrip() + "\n" + _EXTRA_RULES.strip().format(**init.TEST_WORDS[language]) + "\n"

def ask_to_read(policy):
    """Lead phải xin phép trước khi đọc tệp (3.116). Trả về có đổi gì không."""
    lead = policy["roles"].get("lead")
    if lead is None or "fs.read" not in lead["actions"] or "fs.read" in lead.get("needs_approval", []):
        return False
    lead["needs_approval"] = [*lead.get("needs_approval", []), "fs.read"]
    return True

def _upgrade(folder, project, language):
    """Thêm agent chạy test vào dự án cấu hình từ trước. Chỉ thêm phần thiếu, giữ những gì chủ dự án đã viết."""
    data, policy = load_yaml(read_config(folder / FILE, "project", FILE, _MAX_BYTES), "project", FILE), load_yaml(read_config(project.policy, "policy", "the policy", _MAX_BYTES), "policy", "the policy")
    no_role, no_agent = "verifier" not in policy["roles"], all(agent["role"] != "verifier" for agent in data["agents"])
    notes = []
    if no_role:
        _add_role(policy, language)
        command = "pytest" if language == "python" else "npm test"
        notes += [f"the role verifier may read the project and run {command}, and changes nothing", "coder runs no tests itself"]
    if no_agent:
        _add_agent(data, language)
        new = data["new_task"]
        notes += ["a new agent verifier_1 runs the tests, with the model of the lead", "the rules for new tasks tell the agents how to use it",
                  f"limits of each task: {new['max_calls']} calls, {new['max_tokens']} tokens"]
    # Chỉ ở lần bật test đầu tiên: chạy lại lệnh khi thư viện đổi thì giữ lựa chọn của chủ dự án.
    asks = not os.path.lexists(sandbox_file(project)) and ask_to_read(policy)
    if asks:
        notes.append(READ_NOTE)
    return Upgrade(data if no_agent else None, policy if no_role or asks else None, tuple(notes))

def sandbox_file(project):
    return os.path.join(os.path.realpath(project.policy.parent), CONFIG_NAME)

def keep(folder, path, raw):
    """Giữ bản cũ trong `.harness/backup`, nơi agent không với tới."""
    kept = folder / ".harness" / "backup"
    with contextlib.suppress(FileExistsError):
        os.mkdir(kept, 0o700)
    init.write_new(kept / f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}.{path.name}", raw.decode("utf-8"))

def replace_file(path, text):
    temp = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
    made = init.write_new(temp, text)
    try:
        os.replace(temp, path)
    except OSError:
        init._remove(temp, made)
        raise

def read_files(paths):
    """Nội dung từng tệp, None nếu chưa có. Đọc trước khi hỏi, để `require_same` biết chủ dự án có sửa tệp trong lúc chờ không."""
    kinds = {FILE: "project", CONFIG_NAME: "sandbox"}
    # Quyền tệp để các bộ nạp xét sau; ở đây chỉ cần không treo ở tệp đặc biệt và không đọc quá trần.
    return {path: read_config(path, kinds.get(path.name, "policy"), path.name, _MAX_BYTES, shared=True) if path.exists() else None for path in paths}

def require_same(seen):
    for path, raw in seen.items():
        try:
            same = read_files([path])[path] == raw
        except ScenarioError:
            same = False
        if not same:
            raise ScenarioError("config_changed", f"{path.name} changed in the meantime, so nothing was written; run the command again")

def _check_sandbox(project, policy):
    load_sandbox(project.policy, project.folder, policy.forbidden_paths)

def write_checked(project, texts, seen, check=None):
    """Thay các tệp rồi nạp lại như lúc mở dự án; có gì không ổn thì trả mọi tệp về như cũ. `seen`: nội dung lúc đọc để hỏi chủ dự án.

    `check(project, policy)`: kiểm thêm sau khi nạp lại."""
    folder = project.folder
    old = {path: seen[path] for path in texts}
    require_same(seen)
    for path, raw in old.items():
        if raw is not None:
            keep(folder, path, raw)
    try:
        for path, text in texts.items():
            replace_file(path, text)
        policy = load_policy(project.policy, shared=shares_policy(project))
        check_exposure(policy, load_project(folder, project.allowed))
        if check is not None:
            check(project, policy)
    except BaseException:
        for path, raw in old.items():
            if raw is None:
                path.unlink(missing_ok=True)
            else:
                replace_file(path, raw.decode("utf-8"))
        raise

# ---------- lúc mở dự án ----------

@dataclass(frozen=True)
class Session:
    """`sandbox`: bật chạy lệnh thật; `network`: bật mạng cho `net.fetch`; `without`: các agent không gọi tới trong phiên này; `notes`: lời báo cho chủ dự án."""
    sandbox: bool = False
    network: bool = False
    without: tuple = ()
    notes: tuple = ()

def _packages_changed(project):
    data = _parse(_read_config(sandbox_file(project)))
    kept = data.get("dependencies")
    try:
        return kept is not None and kept != fingerprint(project.folder, "node" if "npm" in data["programs"] else "python")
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
    if not os.path.lexists(sandbox_file(project)):
        return Session(without=without, notes=("note: tests are off; harness setup-tests lets an agent run them, in Docker",))
    try:
        load_sandbox(project.policy, project.folder, policy.forbidden_paths).check_backend()
        changed = _packages_changed(project)
    except SandboxError as exc:
        return Session(without=without, notes=(f"warning: tests are off in this session: {exc.detail}; start Docker, or run harness setup-tests again",))
    return Session(True, notes=("warning: the packages of the project changed; run harness setup-tests again so that tests can use them",) if changed else ())

# ---------- lệnh ----------

def _describe(recipe, notes):
    lines = [*recipe.lines]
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
        seen = read_files([folder / FILE])
        project = load_project(folder)
        target = Path(sandbox_file(project))
        seen.update(read_files([project.policy, target]))
        policy = load_policy(project.policy)
        if not _out_of_reach(str(target), str(folder), policy.forbidden_paths):
            raise ScenarioError("project_exposed", "the policy must list sandbox.yaml in forbidden_paths")
        language = test_language(folder, policy)
        recipe, mark = _RECIPES[language](folder), fingerprint(folder, language)
        change = _upgrade(folder, project, language)
        docker, host = _find_docker(folder)
        print(_describe(recipe, change.notes), flush=True)
        if not ask("Build the image now? [y/N] "):
            print("nothing was changed")
            return 1
        require_same(seen)
        settings = {"image": _build(docker, recipe, folder), "programs": {recipe.program: "/usr/local/bin/run-tests"}, "docker": docker}
        if host != DEFAULT_HOST:
            settings["docker_host"] = host
        texts = {target: init._dump(init.SANDBOX_NOTE, {**settings, "dependencies": mark})}
        if change.policy is not None:
            texts[project.policy] = init._dump(init.POLICY_NOTE, change.policy)
        if change.project is not None:
            texts[folder / FILE] = init._dump(init.PROJECT_NOTE, change.project)
        write_checked(project, texts, seen, _check_sandbox)
    except (PolicyError, SandboxError) as exc:
        raise ScenarioError(exc.code, exc.detail) from None
    print("tests are on: verifier_1 runs them in tasks started from now on; run this command again when the packages change")
    return 0
