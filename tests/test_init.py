import json
import os
import re
import stat
import time
import pytest
import yaml
from harness import init, launch, snapshot
from harness.normalize import command_allowed, path_matches, split_command
from harness.policy import load_policy
from harness.project import check_exposure, load_project
from harness.roles import Role
from test_cli_run import ROOT, Session
from test_launch import call, code, command, home
from test_project import end

# 3.77b: dò một dự án và sinh `harness.yaml` cùng `harness.policy.yaml`. Không gọi model.

BOTH = ("claude", "codex")

@pytest.fixture
def folder(home):
    made = home / "code" / "app"
    made.mkdir(parents=True)
    return made

def fill(folder, *names, data="x"):
    for name in names:
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data, encoding="utf-8")

def made(folder, programs=BOTH):
    """Ghi hai tệp rồi nạp lại bằng đúng hàm mà `work` dùng."""
    init.create(init.propose(folder, programs))
    project = load_project(folder)
    policy = load_policy(project.policy)
    check_exposure(policy, project)
    return project, policy

def can(policy, path, role=Role.CODER, zone="fs_read"):
    return path_matches(path, getattr(policy.roles[role], zone)) and not path_matches(path, policy.forbidden_paths, case_sensitive=False)

def writes(policy, path):
    return can(policy, path, zone="fs_write")

# ---------- vùng quyền ----------

def test_a_python_project_gets_its_code_and_tests(folder):
    fill(folder, "app/main.py", "tests/test_main.py", "docs/guide.md", "pyproject.toml", "README.md", "data/people.csv")
    policy = made(folder)[1]
    assert all(writes(policy, path) for path in ("app/main.py", "app/new/deep.py", "tests/test_new.py"))
    assert all(can(policy, path) and not writes(policy, path) for path in ("docs/guide.md", "pyproject.toml", "README.md"))
    assert not can(policy, "data/people.csv")

def test_a_static_site_may_change_the_files_at_its_root(folder):
    fill(folder, "index.html", "style.css")
    policy = made(folder)[1]
    assert writes(policy, "index.html") and writes(policy, "style.css") and not writes(policy, "other.html")

def test_a_node_project_keeps_its_configuration_read_only(folder):
    fill(folder, "src/a.ts", "package.json", "vite.config.ts", "node_modules/x/index.js")
    policy = made(folder)[1]
    assert writes(policy, "src/a.ts") and not can(policy, "node_modules/x/index.js")
    assert all(can(policy, path) and not writes(policy, path) for path in ("package.json", "vite.config.ts"))

def test_an_empty_project_gets_a_place_for_code_and_tests(folder):
    policy = made(folder)[1]
    assert writes(policy, "src/a.py") and writes(policy, "tests/test_a.py") and not can(policy, "a.py")

def test_the_lead_reads_the_same_files_and_writes_nothing(folder):
    fill(folder, "src/a.py", "README.md", "docs/guide.md")
    policy = made(folder)[1]
    assert policy.roles[Role.LEAD].fs_read == policy.roles[Role.CODER].fs_read and policy.roles[Role.LEAD].fs_write == ()

@pytest.mark.parametrize("path", [".env", "src/.env", "src/.ENV", "src/.env.local", "src/key.pem", "src/server.key", "src/id_rsa", "src/.npmrc", "src/credentials.json", "src/secrets.yaml",
                                  "src/secrets/a.txt", "src/.git/config", ".github/workflows/a.yml", "harness.yaml", "harness.policy.yaml", "sandbox.yaml", "audit/work.log",
                                  ".harness/audit/work.log", "src/node_modules/x.js", "src/__pycache__/a.pyc"])
def test_private_files_are_out_of_reach(folder, path):
    fill(folder, "src/a.py")
    policy = made(folder)[1]
    assert path_matches(path, policy.forbidden_paths, case_sensitive=False)

# ---------- README và docs chưa có lúc tạo cấu hình (3.121) ----------

LATER = ("README.md", "docs/plan.md", "docs/deep/plan.rst")

@pytest.mark.parametrize("names", [[], ["src/a.py", "tests/test_a.py"], ["index.html"]])
def test_only_the_lead_may_read_the_readme_and_docs_that_come_later(folder, names):
    fill(folder, *names)
    policy = made(folder)[1]
    assert all(can(policy, path, Role.LEAD) for path in LATER)
    assert not any(can(policy, path, role) for path in LATER for role in policy.roles if role is not Role.LEAD)
    assert policy.roles[Role.LEAD].fs_write == ()

def test_each_of_them_counts_for_itself(folder):
    fill(folder, "src/a.py", "README.md")
    assert init.propose(folder, BOTH).later == ("docs/**/*.md", "docs/**/*.rst")
    fill(folder, "docs/guide.md")
    assert init.propose(folder, BOTH).later == ()

def test_private_files_in_later_docs_stay_out_of_reach(folder):
    policy = made(folder)[1]
    assert not any(can(policy, path, Role.LEAD) for path in ("docs/.env", "docs/key.pem", "docs/secrets/a.md", "docs/a.pdf", "notes.txt", "other/README.md"))

def test_a_file_too_big_for_a_draft_does_no_harm_in_later_docs(folder):
    fill(folder, "src/a.py")
    policy = made(folder)[1]
    fill(folder, "docs/plan.md")
    big(folder / "docs" / "manual.pdf", snapshot.MAX_SNAPSHOT_FILE_BYTES + 1)
    assert scan(folder, policy, Role.LEAD) == ["docs/plan.md", "src/a.py"]

def test_what_is_there_but_was_left_out_is_not_given_back(folder):
    fill(folder, "src/a.py", "notes.txt")
    os.symlink(folder / "notes.txt", folder / "README.md")
    os.symlink(folder / "gone", folder / "docs")
    plan = init.propose(folder, BOTH)
    assert plan.later == () and plan.policy["roles"]["lead"]["fs_read"] == plan.policy["roles"]["coder"]["fs_read"]

def test_the_proposal_says_what_only_the_lead_may_read(folder):
    title = "Only lead_1 may read, once you create them:"
    fill(folder, "src/a.py")
    lines = init.describe(init.propose(folder, BOTH)).splitlines()
    at = lines.index(title)
    assert lines[at + 1:at + 4] == ["  README.md", "  docs/**/*.md", "  docs/**/*.rst"]
    fill(folder, "README.md", "docs/guide.md")
    assert title not in init.describe(init.propose(folder, BOTH))

# ---------- agent chạy test (3.90) ----------

def ids(project):
    return [agent.agent_id for agent in project.scenario.agents]

@pytest.mark.parametrize("names", [["src/a.go"], ["index.html"], ["go.mod"], ["src/a.go", "go.mod"]])
def test_without_python_or_javascript_there_is_no_tester(folder, names):
    fill(folder, *names)
    project, policy = made(folder)
    assert ids(project) == ["lead_1", "coder_1"] and Role.VERIFIER not in policy.roles and "verifier_1" not in project.rules
    assert project.limits == {"max_calls": 14, "max_tokens": 50_000, "max_hop": 20, "time_limit": 900}

@pytest.mark.parametrize("names", [["src/a.py", "tests/test_a.py"], ["main.py"], ["requirements.txt"], ["requirements-dev.txt", "README.md"], ["pyproject.toml"], [], ["README.md"]])
def test_a_python_or_empty_project_gets_a_tester(folder, names):
    fill(folder, *names)
    project, policy = made(folder)
    assert ids(project) == ["lead_1", "coder_1", "verifier_1"] and Role.VERIFIER in policy.roles and "verifier_1" in project.rules
    assert project.limits == {"max_calls": 20, "max_tokens": 90_000, "max_hop": 30, "time_limit": 900}

def test_the_tester_runs_pytest_on_the_tests_only(folder):
    fill(folder, "src/a.py", "tests/test_a.py")
    rule, = made(folder)[1].roles[Role.VERIFIER].shell_allow
    assert rule.program == "pytest" and rule.rest == ("-q", "-x", "-v", "tests", "tests/**")

def test_test_files_at_the_root_can_be_run(folder):
    fill(folder, "main.py", "test_main.py")
    rule, = made(folder)[1].roles[Role.VERIFIER].shell_allow
    assert "test_main.py" in rule.rest and "main.py" not in rule.rest

def test_the_one_who_writes_runs_nothing_and_the_one_who_runs_writes_nothing(folder):
    fill(folder, "src/a.py", "tests/test_a.py")
    roles = made(folder)[1].roles
    assert "shell.run" not in roles[Role.CODER].actions | roles[Role.LEAD].actions
    assert set(roles[Role.VERIFIER].actions) == {"msg.send", "fs.read", "shell.run"} and roles[Role.VERIFIER].fs_write == ()
    assert roles[Role.VERIFIER].fs_read == roles[Role.CODER].fs_read

def test_the_rules_give_the_tester_a_command_that_the_policy_allows(folder):
    fill(folder, "src/a.py", "tests/test_a.py")
    project, policy = made(folder)
    command = json.loads(re.search(r'\["pytest".*?\]', project.rules)[0])
    assert command_allowed(policy.roles[Role.VERIFIER].shell_allow, *split_command(command))

@pytest.mark.parametrize("language", ["python", "node"])
def test_only_a_failure_or_a_broken_requirement_costs_another_round(language):
    # Vòng thật 3.93: một lưu ý ngoài yêu cầu của Verifier tốn thêm 19.000 token.
    rules = init.test_rules(language)
    assert "Only a failing test or a broken requirement is a reason for another round" in rules
    assert "Anything else that verifier_1 notices goes into the report" in rules and "at most two such rounds" in rules

@pytest.mark.parametrize("programs, kind", [(BOTH, "codex-cli"), (("claude",), "claude-cli"), (("codex",), "codex-cli"), ((), "codex-cli")])
def test_the_tester_is_not_the_model_that_writes_when_there_is_a_choice(folder, programs, kind):
    assert made(folder, programs)[0].scenario.agents[2].kind == kind

def test_the_proposal_names_the_tester_and_how_to_turn_it_on(folder):
    text = init.describe(init.propose(folder, BOTH))
    assert "verifier_1 (verifier): codex-cli" in text and "harness setup-tests" in text
    fill(folder, "a.go")
    assert "setup-tests" not in init.describe(init.propose(folder, BOTH))

# ---------- thứ harness không nhận ----------

def big(path, size):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as handle:
        handle.truncate(size)

def scan(folder, policy, role=Role.CODER):
    """Đúng bước quét của bản nháp: ném lỗi nếu còn thứ nó không nhận."""
    out = []
    fd = os.open(folder, os.O_RDONLY)
    try:
        snapshot._scan(fd, "", policy.forbidden_paths, None, out, 0, snapshot.MAX_SNAPSHOT_FILE_BYTES, policy.roles[role].fs_read)
    finally:
        os.close(fd)
    return [name for name, _ in out]

def test_what_a_draft_cannot_hold_is_left_out_and_named(folder, tmp_path):
    fill(folder, "src/a.py", "src/one.py")
    (tmp_path / "outside").write_text("x", encoding="utf-8")
    (folder / "src" / "link").symlink_to(tmp_path / "outside")
    os.link(folder / "src" / "one.py", folder / "src" / "two.py")
    os.mkfifo(folder / "src" / "pipe")
    big(folder / "src" / "movie.bin", snapshot.MAX_SNAPSHOT_FILE_BYTES + 1)
    (folder / "src" / "a*b\n.py").write_text("x", encoding="utf-8")
    plan = init.propose(folder, BOTH)
    init.create(plan)
    assert scan(folder, load_policy(folder / "harness.policy.yaml")) == ["src/a.py"]
    shown = init.describe(plan)
    assert "src/movie.bin" in shown and "src/link" in shown and "a*b\n" not in shown

def test_the_heaviest_folder_without_code_is_left_out_when_the_project_is_too_big(folder):
    fill(folder, "src/a.py", "src/small/note.txt")
    for number in range(6):
        big(folder / "src" / "assets" / f"{number}.bin", 9 * 1024 * 1024)
    policy = made(folder)[1]
    assert not can(policy, "src/assets/0.bin") and can(policy, "src/a.py") and can(policy, "src/small/note.txt")

def test_a_project_with_too_much_code_is_refused(folder):
    for number in range(6):
        big(folder / "src" / f"{number}.py", 9 * 1024 * 1024)
    assert code(init.propose, folder, BOTH) == "project_too_big"

def test_a_folder_with_too_many_problems_is_left_out_as_a_whole(folder, tmp_path):
    fill(folder, "src/a.py", "lib/b.py")
    for number in range(init.MAX_HIDDEN + 1):
        (folder / "lib" / f"l{number}").symlink_to(tmp_path)
    policy = made(folder)[1]
    assert can(policy, "src/a.py") and not can(policy, "lib/b.py")

@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_a_folder_that_cannot_be_read_is_left_out(folder):
    fill(folder, "src/a.py", "src/closed/b.py")
    (folder / "src" / "closed").chmod(0)
    try:
        policy = made(folder)[1]
        assert scan(folder, policy) == ["src/a.py"]
    finally:
        (folder / "src" / "closed").chmod(0o700)

def test_a_symlink_at_the_root_is_never_followed(folder, tmp_path):
    fill(tmp_path / "other", "x.py")
    (folder / "lib").symlink_to(tmp_path / "other")
    (folder / "main.py").symlink_to(tmp_path / "other" / "x.py")
    policy = made(folder)[1]
    assert not can(policy, "lib/x.py") and not can(policy, "main.py")

# ---------- agent ----------

@pytest.mark.parametrize("programs, kinds", [(BOTH, ["codex-cli", "claude-cli"]), (("claude",), ["claude-cli", "claude-cli"]), (("codex",), ["codex-cli", "codex-cli"]),
                                             ((), ["codex-cli", "claude-cli"])])
def test_the_agents_use_the_programs_on_this_machine(folder, programs, kinds):
    fill(folder, "src/a.go")
    project = made(folder, programs)[0]
    assert [agent.kind for agent in project.scenario.agents] == kinds and project.to == "lead_1"

def test_a_missing_program_is_reported(folder):
    assert "not found" in init.describe(init.propose(folder, ())) and "not found" not in init.describe(init.propose(folder, BOTH))

def test_every_task_gets_all_four_limits(folder):
    assert set(made(folder)[0].limits) == {"max_calls", "max_tokens", "max_hop", "time_limit"}

# ---------- ghi tệp ----------

def test_proposing_writes_nothing(folder):
    fill(folder, "src/a.py")
    init.describe(init.propose(folder, BOTH))
    assert sorted(path.name for path in folder.iterdir()) == ["src"]

def test_the_files_are_private(folder):
    made(folder)
    assert [stat.S_IMODE((folder / name).stat().st_mode) for name in ("harness.yaml", "harness.policy.yaml")] == [0o600, 0o600]

def test_the_comments_in_the_files_are_in_english(folder):
    made(folder)
    assert all((folder / name).read_text(encoding="utf-8").isascii() for name in ("harness.yaml", "harness.policy.yaml"))

@pytest.mark.parametrize("name", ["harness.yaml", "harness.policy.yaml"])
def test_an_existing_file_is_never_replaced(folder, name):
    plan = init.propose(folder, BOTH)
    fill(folder, name, data="mine")
    assert code(init.create, plan) == "project_exists"
    assert [path.name for path in folder.iterdir()] == [name] and (folder / name).read_text(encoding="utf-8") == "mine"

def test_an_existing_file_is_noticed_before_the_owner_is_asked(folder, monkeypatch):
    fill(folder, "harness.policy.yaml", data="mine")
    monkeypatch.chdir(folder)
    assert launch.main(["init"], ask=lambda: pytest.fail("asked")) == 2

def test_a_dangling_symlink_is_not_written_through(folder, tmp_path):
    (folder / "harness.yaml").symlink_to(tmp_path / "target")
    assert code(init.create, init.propose(folder, BOTH)) == "project_exists" and not (tmp_path / "target").exists()

# ---------- lệnh `harness` và `harness init` ----------

@pytest.fixture
def opened(monkeypatch):
    calls = []
    monkeypatch.setattr(launch, "_work", lambda argv, allowed=None, prepare=None: calls.append(argv) or 0)
    return calls

def test_the_first_run_asks_then_creates_and_opens(folder, opened, monkeypatch, capsys):
    fill(folder, "src/a.py")
    monkeypatch.chdir(folder)
    assert launch.main(["--no-tui"], ask=lambda: True) == 0
    assert (folder / "harness.yaml").exists() and "src/**" in capsys.readouterr().out
    assert opened == [[str(folder.resolve()), "--no-tui", "--log", str(folder.resolve() / ".harness" / "audit" / "work.log")]]

def test_a_no_leaves_the_folder_as_it_was(folder, opened, monkeypatch):
    monkeypatch.chdir(folder)
    assert launch.main([], ask=lambda: False) == 1 and list(folder.iterdir()) == [] and opened == []

def test_init_creates_without_opening(folder, opened, monkeypatch):
    monkeypatch.chdir(folder)
    assert launch.main(["init"], ask=lambda: True) == 0 and (folder / "harness.yaml").exists() and opened == []

def test_init_with_yes_does_not_ask(folder, opened, monkeypatch):
    monkeypatch.chdir(folder)
    assert launch.main(["init", "--yes"], ask=lambda: pytest.fail("asked")) == 0 and (folder / "harness.yaml").exists()

def test_init_refuses_a_project_that_is_already_set_up(folder, monkeypatch, capsys):
    monkeypatch.chdir(folder)
    launch.main(["init", "--yes"])
    before = (folder / "harness.yaml").read_bytes()
    assert launch.main(["init", "--yes"]) == 2 and "project_exists" in capsys.readouterr().err and (folder / "harness.yaml").read_bytes() == before

def test_the_first_run_sets_up_the_whole_git_repository(folder, opened, monkeypatch):
    fill(folder, "src/deep/a.py")
    (folder / ".git").mkdir()
    monkeypatch.chdir(folder / "src" / "deep")
    launch.main([], ask=lambda: True)
    assert (folder / "harness.yaml").exists() and not (folder / "src" / "deep" / "harness.yaml").exists()

def test_nothing_is_set_up_inside_the_harness_itself(monkeypatch, capsys, home):
    monkeypatch.chdir(ROOT / "tests")
    assert launch.main(["init", "--yes"]) == 2 and "folder_refused" in capsys.readouterr().err and not (ROOT / "tests" / "harness.yaml").exists()

def test_without_a_terminal_nothing_is_written(command, folder):
    result = call(command, folder, "--no-tui", stdin="y\n")
    assert result.returncode == 2 and "harness init --yes" in result.stderr and list(folder.iterdir()) == []

# ---------- trường hợp dễ cấp nhầm quyền ----------

@pytest.mark.parametrize("name", ["src", "tests"])
def test_a_folder_that_was_left_out_is_not_granted_as_the_default_place(folder, tmp_path, name):
    fill(folder, f"{name}/a.py", "index.html")
    for number in range(init.MAX_HIDDEN + 1):
        (folder / name / f"l{number}").symlink_to(tmp_path)
    policy = made(folder)[1]
    assert not can(policy, f"{name}/a.py") and scan(folder, policy) == ["index.html"]

def test_a_symlinked_src_is_not_granted(folder, tmp_path):
    fill(tmp_path / "other", "x.py")
    (folder / "src").symlink_to(tmp_path / "other")
    assert not writes(made(folder)[1], "src/x.py")

def test_a_project_where_nothing_may_be_written_is_refused(folder):
    (folder / "src").write_text("a file", encoding="utf-8")
    (folder / "tests").write_text("a file", encoding="utf-8")
    assert code(init.propose, folder, BOTH) == "project_unsupported"

def test_generated_folders_are_named_as_not_visible(folder):
    fill(folder, "src/a.js", "node_modules/x/index.js")
    assert "node_modules/" in init.propose(folder, BOTH).unseen

# ---------- trọn đường: sinh cấu hình, giao việc, apply ----------

def test_a_task_runs_and_is_applied_with_the_proposed_policy(folder):
    fill(folder, "app/main.py", "tests/test_main.py", ".env")
    init.create(init.propose(folder, BOTH))
    path = folder / "harness.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    act = {"kind": "action", "action": "fs.write", "args": {"path": "app/main.py", "content": "changed"}}
    scripts = {"lead_1": [[{"kind": "message", "to": "coder_1", "type": "task", "body": "do it"}]],
               "coder_1": [[act, {**act, "args": {"path": "harness.policy.yaml", "content": "open"}}, {"kind": "action", "action": "fs.read", "args": {"path": ".env"}}]]}
    data["agents"] = [{"id": agent["id"], "role": agent["role"], "kind": "mock", "script": scripts.get(agent["id"], [])} for agent in data["agents"]]
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    before = (folder / "harness.policy.yaml").read_bytes()
    log = launch.prepare_state(folder)
    run = Session(["work", folder, "--no-tui", "--log", log])
    run.send("new change it")
    run.wait_for(lambda line: "task_1" in line)
    for _ in range(100):
        run.send("changes task_1")
        if "app/main.py" in run.wait_for(lambda line: "main.py" in line or line.startswith("error")):
            break
        time.sleep(0.05)
    shown = run.wait_for(lambda line: "apply task_1 " in line)
    for _ in range(100):
        run.send(shown[shown.index("apply task_1 "):].split("  ")[0].strip())
        # Coder có thể còn đang làm dở: khi đó harness từ chối, và bản đã xem vẫn dùng được.
        if run.wait_for(lambda line: line.startswith(("ok apply", "error"))) != "error task_busy":
            break
        time.sleep(0.05)
    end(run)
    assert (folder / "app" / "main.py").read_text(encoding="utf-8") == "changed" and (folder / "harness.policy.yaml").read_bytes() == before
    entries = [json.loads(line) for line in open(log, encoding="utf-8")]
    assert sum(entry["type"] == "decided" and entry["data"]["verdict"] == "DENY" for entry in entries) == 2

class Full:
    """Tệp trên ổ hết chỗ: ghi được một phần rồi lỗi."""
    def __init__(self, handle, before=lambda: None):
        self.handle, self.before = handle, before

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.handle.close()

    def write(self, text):
        self.handle.write(text[:10])
        self.handle.flush()
        self.before()
        raise OSError(28, "no space left")

def fill_disk(monkeypatch, nth, before=lambda: None):
    real, opened = os.fdopen, []
    def fdopen(fd, *args, **kwargs):
        opened.append(fd)
        handle = real(fd, *args, **kwargs)
        return Full(handle, before) if len(opened) == nth else handle
    monkeypatch.setattr(init.os, "fdopen", fdopen)

@pytest.mark.parametrize("nth", [1, 2])
def test_a_full_disk_leaves_no_half_written_file_and_setup_can_be_tried_again(folder, monkeypatch, nth):
    plan = init.propose(folder, BOTH)
    fill_disk(monkeypatch, nth)
    assert code(init.create, plan) == "project_unwritable" and list(folder.iterdir()) == []
    init.check_free(folder)
    monkeypatch.undo()
    init.create(plan)
    assert len(list(folder.iterdir())) == 2

def test_a_file_that_took_the_place_of_the_half_written_one_is_kept(folder, monkeypatch):
    def swap():
        (folder / "harness.policy.yaml").unlink()
        fill(folder, "harness.policy.yaml", data="mine")
    plan = init.propose(folder, BOTH)
    fill_disk(monkeypatch, 1, swap)
    assert code(init.create, plan) == "project_unwritable"
    assert [(path.name, path.read_text(encoding="utf-8")) for path in folder.iterdir()] == [("harness.policy.yaml", "mine")]

def test_a_finished_file_that_was_replaced_before_the_failure_is_kept(folder, monkeypatch):
    policy_file = folder / "harness.policy.yaml"
    def swap():
        policy_file.unlink()
        policy_file.write_text("mine", encoding="utf-8")
    plan = init.propose(folder, BOTH)
    fill_disk(monkeypatch, 2, swap)
    assert code(init.create, plan) == "project_unwritable"
    assert [(path.name, path.read_text(encoding="utf-8")) for path in folder.iterdir()] == [("harness.policy.yaml", "mine")]
