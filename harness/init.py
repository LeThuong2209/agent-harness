"""Dò một dự án và đề xuất `harness.yaml` cùng `harness.policy.yaml`. Chỉ nhìn tên, loại và kích thước tệp; không gọi model.

Mặc định là không thấy: agent chỉ được đọc thư mục mã, test, tài liệu và các tệp cấu hình quen thuộc ở gốc. Tên giống tệp bí mật
bị cấm hẳn. Thứ mà bản nháp không nhận (symlink, tệp quá lớn...) bị loại đích danh để phiên đầu tiên không hỏng vì nó.
"""

import contextlib
import os
import stat
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
import yaml
from harness.console import ScenarioError
from harness.normalize import in_zone
from harness.project import FILE
from harness.review import is_test
from harness.snapshot import MAX_SNAPSHOT_FILE_BYTES, MAX_SNAPSHOT_TOTAL_BYTES

POLICY_FILE = "harness.policy.yaml"
PROGRAMS = ("claude", "codex")
POLICY_NOTE = "# What each agent may do in this project. Only you should edit this file. forbidden_paths always wins over fs_read and fs_write.\n"
PROJECT_NOTE = "# The agents, their models, and the limits of each task started with /new. Only you should edit this file. max_calls in options counts for the whole session.\n"
SANDBOX_NOTE = "# Where agents run the tests. Written by harness setup-tests; run it again when the packages of the project change.\n"
MAX_HIDDEN = 100
_MAX_ENTRIES = 200_000
_MAX_DEPTH = 60
_MAX_SHOWN = 20
_LEAD, _CODER = ("codex-cli", "gpt-6.2-sol"), ("claude-cli", "claude-sonnet-5-6")
_LIMITS = {"max_calls": 14, "max_tokens": 50_000, "max_hop": 20, "time_limit": 900}
# Có agent chạy test thì thêm chỗ cho lượt chạy và hai vòng sửa.
_TEST_LIMITS = {**_LIMITS, "max_calls": 20, "max_tokens": 90_000, "max_hop": 30}
_GENERATED = ("node_modules", "__pycache__", "venv", ".venv", "dist", "build", "target", "coverage", "vendor")
_CODE = frozenset((
    ".py .js .mjs .cjs .jsx .ts .tsx .vue .svelte .html .htm .css .scss .sass .less .go .rs .rb .php .java .kt .kts .scala .swift .c .h "
    ".cc .cpp .hpp .cs .m .ex .exs .lua .r .jl .dart .sql .sh"
).split())
_DOC_FOLDERS = ("doc", "docs", "documentation")
_DOCS = (".md", ".rst")
# Chưa có lúc tạo cấu hình thì chỉ Lead được đọc khi chúng xuất hiện, để trả lời dự án làm gì (3.121).
# Chỉ tệp chữ: cho cả `docs/**` thì một tệp quá cỡ bỏ vào đó sau này làm mọi bản nháp của dự án bị từ chối.
_LATER = (("README.md", "README.md"), *(("docs", f"docs/**/*{suffix}") for suffix in _DOCS))
# Tệp ở gốc điều khiển cách dự án được dựng hay chạy test: agent đọc được, không sửa được.
_SETTINGS = (
    "*.config.*", "setup.py", "setup.cfg", "conftest.py", "noxfile.py", "gulpfile.*", "gruntfile.*", "pyproject.toml", "requirements*.txt", "pytest.ini",
    "tox.ini", "package.json", "tsconfig*.json", "go.mod", "cargo.toml", "gemfile", "composer.json", "pom.xml", "build.gradle*", "makefile", "dockerfile",
)
# Tệp cấu hình có tên bắt đầu bằng dấu chấm của công cụ test JavaScript; mọi tên khác bắt đầu bằng dấu chấm đều không thấy.
_DOT_SETTINGS = (".babelrc", ".babelrc.json", ".mocharc.json", ".mocharc.yml", ".mocharc.yaml", ".mocharc.js", ".mocharc.cjs", ".swcrc")
_JAVASCRIPT = frozenset(".js .mjs .cjs .jsx .ts .tsx .vue .svelte".split())
# Dự án Python chưa có dòng mã nào vẫn nhận ra được nhờ các tệp này.
_PYTHON = ("setup.py", "setup.cfg", "conftest.py", "pyproject.toml", "requirements*.txt", "pytest.ini", "tox.ini")
_SECRET = (
    "**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx", "**/*.keystore", "**/id_rsa*", "**/id_ed25519*", "**/.npmrc", "**/.netrc",
    "**/.pypirc", "**/credentials*", "**/secrets.*", "**/secrets/**", "**/.ssh/**", "**/.aws/**",
)
_OWN = (FILE, POLICY_FILE, "sandbox.yaml", "audit/work.log", ".harness/**", ".github/**", "**/.git/**", "**/.git")
_FORBIDDEN = (*_OWN, *_SECRET, *(f"**/{name}/**" for name in _GENERATED))
_RULES = """\
The goal above comes from the project owner and may be short or in Vietnamese. Write to the owner in the language of the goal.
When the owner only asks or talks, answer with a message to human, after reading files if you need them, and start no work. This holds for every agent that the owner writes to, and for every later message of the owner.
lead_1: when files must change, turn the goal into a few numbered requirements and give coder_1 all of them. If the goal is unclear in a way that would change the result, do not start: ask the owner a short question with a message to human; the answer comes in this same task.
coder_1: read the files you need first; then, in one and the same reply, write the changed files and send lead_1 a report of a few lines, without pasting the files.
Change only what the goal needs and keep what the project does now. Match the style of the existing files. No new library unless the goal asks for one.
When coder_1 reports, lead_1 reads the changed files, checks them against the requirements, and asks for a fix only if one is broken. If all hold, lead_1 ends the task with its report.
"""
_WITH_TESTS = """\
The goal above comes from the project owner and may be short or in Vietnamese. Write to the owner in the language of the goal.
When the owner only asks or talks, answer with a message to human, after reading files if you need them, and start no work. This holds for every agent that the owner writes to, and for every later message of the owner.
lead_1: when files must change, turn the goal into a few numbered requirements and give coder_1 all of them. If the goal is unclear in a way that would change the result, do not start: ask the owner a short question with a message to human; the answer comes in this same task.
coder_1: read the files you need first; then, in one and the same reply, write the changed files and {write} for the requirements, and send lead_1 a report of a few lines, without pasting the files. You cannot run anything: never say that tests pass.
Change only what the goal needs and keep what the project does now. Match the style of the existing files. No new library unless the goal asks for one. Never weaken or remove a test to make it pass.
When coder_1 reports, lead_1 gives verifier_1 the numbered requirements and the paths of the changed files; the harness adds what changed. If verifier_1 is not among the agents you may message, tests cannot run here: check the changed files yourself and say in the report that no test ran.
verifier_1: judge the changes that came with the task, read a whole file only if they are not enough, and run the command {run}. Then tell lead_1 the exit code, the tests that fail and why, and any requirement that the tests do not check or the code breaks. If the command could not run, say so and do not try again.
Only a failing test or a broken requirement is a reason for another round: lead_1 gives coder_1 the exact findings, then asks verifier_1 again; at most two such rounds. Anything else that verifier_1 notices goes into the report for the owner to decide, not back to coder_1. Then lead_1 ends the task with its report: what was done, the last test result, and what is still broken or untested.
"""
# Theo ngôn ngữ: Coder viết loại test nào, Verifier gõ lệnh gì.
TEST_WORDS = {
    "python": {"write": "pytest tests", "run": '["pytest", "-q"] (add paths of test files to run only those)'},
    "node": {"write": "tests in files named like cart.test.js, with the test tool that package.json uses (node:test and node:assert if it names none),", "run": '["npm", "test"], exactly so'},
}

# SHA-256 của mọi lời hướng dẫn mà harness từng ghi vào `harness.yaml`. Đổi lời thì thêm mã mới và giữ mã cũ: `harness update-rules`
# nhờ đó phân biệt bản cũ của harness với lời do chủ dự án viết.
KNOWN_RULES = frozenset((
    "857f6ea3d611deec516dd2f6444b04cd02869cf043486986053200d875c4bba4",  # hai agent
    "3e2f6215224cd5fe0ef6ccb6ebe87267134f93cb82d1532cadb255a204ecef84",  # có pytest, bản 3.90
    "354452c590410bcb012f30c19cdef013c8b66c1f4913a5b01528e181e452ce76",  # có pytest
    "984d73c4d04c10ef5c0d6c8181c77e21535dcfb5754f54c2cb55e733ddf4503b",  # có npm test
    "314dccbfeb885b82eac78b25e740f516750d4fee72ec42c64dae89b60ac23b5b",  # hai agent, 3.97
    "bbdd13b6aefedd275f232cb2a7ac76979d02fa4613459a404541f9d2a2caea03",  # có pytest, 3.97
    "988dafbac966a5a27698e6a1b1d6779ef023b14e330ecf3612cd72bc62189409",  # có npm test, 3.97
    "fd108e39ee64b643906f9b5cc57f3b312f84bde766c3fed61f6e78ec2ad1b452",  # hai agent, 3.109
    "eda140afb987bab66f2e9e3fe2401033d4a131db44f84db023eb205beb942dad",  # có pytest, 3.109
    "bdaa3eafe355dea55dde6f44b3eae74a74518893548c2a3d30478c117344a8c8",  # có npm test, 3.109
    "7b377e5df2d685abc2873d7b614ea1131754084c3e2302aa07c57ed0f6c90f7e",  # có pytest, 3.110
    "8825e0bf880da79604334ceb13dbc48829540db040421a91a653a2030a00a931",  # có npm test, 3.110
))

@dataclass
class _Folder:
    """Những gì thấy trong một thư mục ở gốc dự án."""
    code: bool = False
    python: bool = False
    javascript: bool = False
    docs: bool = False
    hidden: list = field(default_factory=list)
    sizes: dict = field(default_factory=dict)
    with_code: set = field(default_factory=set)

@dataclass(frozen=True)
class Proposal:
    folder: Path
    write: tuple
    read: tuple
    later: tuple
    hidden: tuple
    unseen: tuple
    missing: tuple
    policy: dict
    project: dict
    language: str | None

def test_rules(language):
    return _WITH_TESTS.format(**TEST_WORDS[language])

def _literal(path):
    """Mẫu khớp đúng đường dẫn này. `*`, `?` và ký tự lạ trong tên thành `?` (một ký tự bất kỳ)."""
    return "".join("?" if char in "*?" or not char.isprintable() else char for char in path)

def _plain(name):
    return _literal(name) == name

def _suffix(name):
    return os.path.splitext(name)[1].lower()

def _forbidden(path):
    return in_zone(_FORBIDDEN, path)

def _entries(path, left):
    with os.scandir(path) as found:
        names = sorted(entry.name for entry in found)
    left[0] -= len(names)
    if left[0] < 0:
        raise ScenarioError("project_too_big", "the folder has too many files; write harness.yaml by hand")
    return names

def _usable(info):
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_SNAPSHOT_FILE_BYTES

def _look(path, relative, seen, left, depth=1):
    """Dò `path` vào `seen`. Trả về số byte agent sẽ thấy ở đây."""
    try:
        names = _entries(path, left)
    except OSError:
        names = None
    if names is None or depth > _MAX_DEPTH:
        seen.hidden.append(_literal(relative) + "/**")
        return 0
    total, code = 0, False
    for name in names:
        inner = f"{relative}/{name}"
        if _forbidden(inner):
            continue
        info = os.lstat(path / name)
        if stat.S_ISDIR(info.st_mode) and _plain(name):
            total += _look(path / name, inner, seen, left, depth + 1)
            code = code or inner in seen.with_code
        elif stat.S_ISDIR(info.st_mode):
            seen.hidden.append(_literal(inner) + "/**")
        elif not _usable(info) or not _plain(name):
            seen.hidden.append(_literal(inner))
        else:
            total += info.st_size
            suffix = os.path.splitext(name)[1].lower()
            code = code or suffix in _CODE
            seen.python = seen.python or suffix == ".py"
            seen.javascript = seen.javascript or suffix in _JAVASCRIPT
            seen.docs = seen.docs or suffix in _DOCS
    seen.sizes[relative] = total
    if code:
        seen.with_code.add(relative)
        seen.code = True
    return total

def _fit(folders, extra):
    """Loại các thư mục nặng nhất không có mã cho tới khi mọi thứ agent thấy vừa trần của bản nháp."""
    total = extra + sum(seen.sizes.get(name, 0) for name, seen in folders.items())
    while total > MAX_SNAPSHOT_TOTAL_BYTES:
        heavy = [(size, -path.count("/"), path, seen) for seen in folders.values() for path, size in seen.sizes.items() if path not in seen.with_code]
        size, _, path, seen = max(heavy, key=lambda item: item[:3], default=(0, 0, "", None))
        if size == 0:
            raise ScenarioError("project_too_big", "the code alone is over the limit of a draft; write harness.yaml by hand")
        seen.hidden.append(_literal(path) + "/**")
        total -= size
        # Thư mục cha nhẹ đi đúng phần đã loại; mọi thứ bên dưới không còn được tính.
        for other in list(seen.sizes):
            if path.startswith(other + "/"):
                seen.sizes[other] -= size
            elif other == path or other.startswith(path + "/"):
                seen.sizes[other] = 0

def _setting(name):
    return any(fnmatchcase(name.lower(), pattern) for pattern in _SETTINGS)

def root_language(names):
    """Ngôn ngữ của test theo tên các tệp cấu hình ở gốc, hoặc None. Có cả hai thì là Python."""
    names = [name.lower() for name in names]
    if any(fnmatchcase(name, pattern) for name in names for pattern in _PYTHON):
        return "python"
    return "node" if "package.json" in names else None

def _language(read, write, folders):
    """`python`, `node`, hoặc None nếu harness chưa biết chạy test của dự án này."""
    found = root_language(read)
    if found is not None:
        return found
    if any(_suffix(name) == ".py" for name in write) or any(seen.python for seen in folders):
        return "python"
    if any(_suffix(name) in _JAVASCRIPT for name in write) or any(seen.javascript for seen in folders):
        return "node"
    # Dự án còn trống thì chưa biết sẽ viết bằng gì: coi như Python.
    known = any(_setting(name) for name in read) or any(_suffix(name) in _CODE for name in write) or any(seen.code for seen in folders)
    return None if known else "python"

def propose(folder, programs):
    """Cấu hình đề xuất. `programs`: tên các CLI (`claude`, `codex`) có trên máy. Không ghi gì."""
    folder = Path(folder)
    left = [_MAX_ENTRIES]
    folders, write, read, unseen, extra = {}, [], [], [], 0
    for name in _entries(folder, left):
        info = os.lstat(folder / name)
        if name.startswith(".") and name not in _DOT_SETTINGS:
            continue
        if _forbidden(name):
            unseen.append(_literal(name) + ("/" if stat.S_ISDIR(info.st_mode) else ""))
            continue
        if stat.S_ISDIR(info.st_mode) and _plain(name):
            seen = _Folder()
            _look(folder / name, name, seen, left)
            if len(seen.hidden) <= MAX_HIDDEN and (seen.code or seen.docs or name.lower() in (*_DOC_FOLDERS, "src", "tests")):
                folders[name] = seen
            else:
                unseen.append(name + "/")
        elif not _usable(info) or not _plain(name):
            unseen.append(_literal(name))
        else:
            suffix = _suffix(name)
            if suffix in _CODE and not _setting(name) and name not in _DOT_SETTINGS:
                write.append(name)
            elif suffix in _DOCS or _setting(name) or name in _DOT_SETTINGS:
                read.append(name)
            else:
                unseen.append(name)
                continue
            extra += info.st_size
    _fit(folders, extra)
    places = [name for name, seen in folders.items() if seen.code or name.lower() in ("src", "tests")]
    # Chỗ mặc định cho dự án còn trống. Đã có thứ cùng tên mà không nằm trong `places` nghĩa là nó vừa bị loại: không cấp lại.
    free = [name for name in ("src", "tests") if not os.path.lexists(folder / name)]
    if not write and all(is_test(f"{name}/_") for name in places):
        places += [name for name in free if name == "src"]
    if not any(is_test(f"{name}/_") for name in places):
        places += [name for name in free if name == "tests"]
    if not write and not places:
        raise ScenarioError("project_unsupported", "found nothing that agents may change; write harness.yaml by hand")
    places = sorted(set(places))
    write = [f"{name}/**" for name in places] + write
    read = [f"{name}/**" for name in folders if name not in places] + read
    # Có sẵn thì đã xét ở trên; đã có mà bị loại thì không cấp lại.
    later = [pattern for name, pattern in _LATER if not os.path.lexists(folder / name)]
    hidden = tuple(sorted(pattern for seen in folders.values() for pattern in seen.hidden))
    language = _language(read, write, folders.values())
    command = None
    if language == "python":
        tests = [part for name in places if is_test(f"{name}/_") for part in (name, f"{name}/**")]
        command = pytest_command(tests + [name for name in write if _suffix(name) == ".py" and is_test(name)])
    elif language == "node":
        command = npm_command()
    return Proposal(folder, tuple(write), tuple(read), tuple(later), hidden, tuple(unseen), tuple(name for name in PROGRAMS if name not in programs),
                    _policy(write, read, later, hidden, command), _project(programs, language), language)

def npm_command():
    # Đúng lệnh này, không thêm đối số nào: `npm` còn cài gói và chạy chương trình khác được.
    return {"program": "npm", "args": ["test"]}

def pytest_command(tests):
    return {"program": "pytest", "rest": ["-q", "-x", "-v", *tests]}

def _policy(write, read, later, hidden, command):
    coder = {"actions": ["msg.send", "fs.read", "fs.search", "fs.write", "fs.edit", "fs.delete"], "fs_read": [*write, *read], "fs_write": [*write],
             "needs_approval": ["fs.delete"], "max_tool_calls": 200}
    lead = {"actions": ["msg.send", "task.report", "fs.read", "fs.search"], "fs_read": [*write, *read, *later], "max_tool_calls": 100}
    roles = {"coder": coder, "lead": lead}
    if command is not None:
        roles["verifier"] = {"actions": ["msg.send", "fs.read", "shell.run"], "fs_read": [*write, *read],
                             "shell_allow": [command], "max_tool_calls": 100}
    return {"version": 1, "forbidden_paths": [*_FORBIDDEN, *hidden], "roles": roles}

def _project(programs, language):
    lead, coder = _LEAD, _CODER
    if "codex" in programs and "claude" not in programs:
        coder = _LEAD
    if "claude" in programs and "codex" not in programs:
        lead = _CODER
    team = [("lead_1", "lead", lead), ("coder_1", "coder", coder)]
    limits, rules = _LIMITS, _RULES
    if language is not None:
        # Cùng model với Lead: khác model viết mã nếu máy có cả hai chương trình.
        team.append(("verifier_1", "verifier", lead))
        limits, rules = _TEST_LIMITS, test_rules(language)
    agents = [{"id": name, "role": role, "kind": kind, "options": {"model": model, "effort": "medium", "max_calls": 60, "timeout_s": 180}}
              for name, role, (kind, model) in team]
    return {"version": 1, "policy": POLICY_FILE, "agents": agents, "new_task": {"to": "lead_1", **limits, "rules": rules}}

def _listed(title, names):
    if not names:
        return []
    more = [f"  ... and {len(names) - _MAX_SHOWN} more"] if len(names) > _MAX_SHOWN else []
    return [title, *(f"  {name}" for name in names[:_MAX_SHOWN]), *more]

def describe(plan):
    agents = [f"{agent['id']} ({agent['role']}): {agent['kind']} {agent['options']['model']}" for agent in plan.project["agents"]]
    limits = plan.project["new_task"]
    lines = [
        f"No {FILE} here yet. Proposed configuration for {_literal(str(plan.folder))}:", "",
        *_listed("Agents may read and change (in a draft; you apply it):", plan.write),
        *_listed("Agents may only read:", plan.read),
        *_listed("Only lead_1 may read, once you create them:", plan.later),
        *_listed("Left out, a draft cannot hold them:", plan.hidden),
        *_listed("Not visible to agents:", plan.unseen),
        "Never visible: .env files, keys, credentials, .git, .github and this configuration.",
        *_listed("Agents:", agents),
        f"Limits of each task: {limits['max_calls']} calls, {limits['max_tokens']} tokens, {limits['time_limit']} seconds",
        *(["Tests: coder_1 writes them and verifier_1 runs them, in Docker only. Turn this on with: harness setup-tests"] if "verifier" in plan.policy["roles"] else []),
        *(f"warning: the program {name} was not found on this machine" for name in plan.missing),
    ]
    return "\n".join(lines)

def check_free(folder):
    for name in (FILE, POLICY_FILE):
        if os.path.lexists(Path(folder) / name):
            raise ScenarioError("project_exists", f"{name} is already there and is never replaced")

def write_new(path, text):
    """Ghi một tệp chưa tồn tại, chỉ chủ sở hữu đọc được. Không theo symlink, không đè. Ghi dở thì xóa đúng tệp vừa tạo.

    Trả về thông tin của tệp đã tạo, để người gọi xóa được đúng nó về sau."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    made = os.fstat(fd)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
    except BaseException:
        _remove(path, made)
        raise
    return made

def _remove(path, made):
    """Xóa `path` nếu nó vẫn là tệp `made`; ai đó đã thay bằng tệp khác thì để yên."""
    with contextlib.suppress(OSError):
        if os.path.samestat(os.lstat(path), made):
            os.unlink(path)

def _dump(comment, data):
    return comment + yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=1000)

def create(plan):
    """Ghi cả hai tệp hoặc không ghi gì."""
    texts = (
        (POLICY_FILE, _dump(POLICY_NOTE, plan.policy)),
        (FILE, _dump(PROJECT_NOTE, plan.project)),
    )
    written = []
    try:
        for name, text in texts:
            written.append((plan.folder / name, write_new(plan.folder / name, text)))
    except OSError as exc:
        for path, made in written:
            _remove(path, made)
        if isinstance(exc, FileExistsError):
            raise ScenarioError("project_exists", "a configuration appeared meanwhile and is never replaced") from None
        raise ScenarioError("project_unwritable", "cannot write the configuration into this folder") from None
