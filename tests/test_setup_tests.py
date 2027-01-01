import io
import json
import os
import re
import stat
import subprocess
import sys
import pytest
import yaml
from harness import init, launch, sandbox_config, setup_tests, trust
from harness.policy import load_policy
from harness.project import load_project
from harness.roles import Role
from harness.sandbox_config import load_sandbox
from fake_docker import FakeDocker
from test_cli_run import ROOT, Session
from test_init import BOTH, fill, folder
from test_launch import code, home
from test_project import end

# 3.91: `harness setup-tests` dựng image chạy test. Docker ở đây luôn là chương trình giả.

IMAGE = "sha256:" + "a" * 64
_DOCKER = """#!PYTHON
import json, os, shutil, sys
here = os.path.dirname(os.path.abspath(__file__))
cfg = json.load(open(os.path.join(here, "cfg.json")))
argv = sys.argv[1:]
with open(os.path.join(here, "calls.jsonl"), "a") as handle:
    handle.write(json.dumps(argv) + "\\n")
if argv[0] == "context":
    print(cfg["host"])
elif argv[0] == "version":
    sys.exit(cfg.get("off", 0))
elif argv[0] == "build":
    shutil.copytree(argv[-1], os.path.join(here, "context"), dirs_exist_ok=True)
    sys.exit(cfg.get("build", 0))
elif argv[:2] == ["image", "inspect"] and "--format" in argv:
    print(cfg["image"])
elif argv[:2] == ["image", "inspect"]:
    if argv[2] != cfg["image"]:
        sys.exit(1)
    print(json.dumps([{"Id": cfg["image"], "Config": {}}]))
elif argv[0] == "info":
    sys.exit(cfg.get("off", 0))
else:
    sys.exit(9)
"""

class Docker:
    def __init__(self, root):
        self.root, self.path = root, root / "docker"
        self.path.write_text(_DOCKER.replace("PYTHON", sys.executable), encoding="utf-8")
        self.path.chmod(0o755)
        self.set()

    def set(self, **cfg):
        (self.root / "cfg.json").write_text(json.dumps({"host": "unix:///var/run/docker.sock", "image": IMAGE, **cfg}), encoding="utf-8")

    def calls(self):
        path = self.root / "calls.jsonl"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []

    def built(self):
        return [call for call in self.calls() if call[0] == "build"]

    def sent(self, name):
        return (self.root / "context" / name).read_text(encoding="utf-8")

@pytest.fixture
def docker(tmp_path, monkeypatch):
    root = tmp_path / "fakebin"
    root.mkdir()
    made = Docker(root)
    monkeypatch.setattr(sandbox_config.shutil, "which", lambda name: str(made.path) if name == "docker" else None)
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    return made

@pytest.fixture
def app(folder, docker, monkeypatch):
    fill(folder, "src/a.py", "tests/test_a.py")
    init.create(init.propose(folder, BOTH))
    monkeypatch.chdir(folder)
    return folder

def older(folder):
    """Cấu hình như bản trước 3.90 sinh ra: hai agent, Coder có `shell.run`."""
    fill(folder, "src/a.py", "tests/test_a.py")
    plan = init.propose(folder, BOTH)
    del plan.policy["roles"]["verifier"]
    coder = plan.policy["roles"]["coder"]
    coder["actions"].append("shell.run")
    coder["shell_allow"] = [{"program": "pytest", "rest": ["-q", "-x", "-v", "tests/**"]}]
    plan.project["agents"].pop()
    plan.project["new_task"].update(init._LIMITS, rules=init._RULES)
    init.create(plan)

def setup(answer=True):
    return launch.main(["setup-tests"], ask=lambda: answer)

def packages(folder, **files):
    for name, text in files.items():
        (folder / name.replace("__", "-").replace("_txt", ".txt").replace("_toml", ".toml")).write_text(text, encoding="utf-8")
    return list(setup_tests.dependencies(folder))

# ---------- đọc danh sách thư viện ----------

def test_packages_come_from_every_requirements_file(folder):
    assert packages(folder, requirements_txt="flask==3.0\n# note\n\nrequests >= 2, < 3  # why\n", requirements__dev_txt="hypothesis\nflask==3.0\n") == \
        ["flask==3.0", "hypothesis", "requests >= 2, < 3"]

@pytest.mark.parametrize("line", ["numpy", "uvicorn[standard]>=0.3", "a.b_c-d~=1.0", 'tomli>=1; python_version < "3.11"', "x==1.*", "x!=2.0,>=1"])
def test_ordinary_requirements_are_kept_as_written(folder, line):
    assert packages(folder, requirements_txt=line) == [line]

def test_hashes_and_long_lines_are_understood(folder):
    assert packages(folder, requirements_txt="flask==3.0 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\nx\n") == ["flask==3.0", "x"]

@pytest.mark.parametrize("line", ["-e .", "-e .[dev]", ".", "-r requirements-dev.txt"])
def test_the_project_itself_and_files_already_read_are_skipped(folder, line):
    assert packages(folder, requirements__dev_txt="x\n", requirements_txt=line) == ["x"]

@pytest.mark.parametrize("line", ["--index-url https://evil.example", "-i https://evil.example", "--extra-index-url https://evil.example", "git+https://evil.example/x", "x @ https://evil.example/x.whl",
                                  "./local.whl", "../x", "-r other.txt", "-c limits.txt", "--pre", "--no-binary :all:", "x --no-binary=x", "$(id)", "x;\x1b[2J", "-e ../x", "https://evil.example/x.whl"])
def test_anything_but_a_package_name_is_refused_without_repeating_it(folder, line):
    (folder / "requirements.txt").write_text("ok\n" + line, encoding="utf-8")
    with pytest.raises(setup_tests.ScenarioError) as caught:
        setup_tests.dependencies(folder)
    assert caught.value.code == "dependencies_unsupported" and "requirements.txt, line 2" in str(caught.value) and "evil" not in str(caught.value)

def test_pyproject_gives_its_packages_and_the_ones_for_tests(folder):
    text = """
[project]
name = "My_App"
dependencies = ["flask>=3"]
[project.optional-dependencies]
test = ["hypothesis", "my-app[extra]"]
docs = ["sphinx"]
[dependency-groups]
dev = ["responses", {include-group = "more"}]
more = ["freezegun"]
lint = ["ruff"]
"""
    assert packages(folder, pyproject_toml=text) == ["flask>=3", "freezegun", "hypothesis", "responses"]

def test_groups_that_include_each_other_end(folder):
    assert packages(folder, pyproject_toml='[dependency-groups]\ndev = ["x", {include-group = "dev"}]\n') == ["x"]

@pytest.mark.parametrize("text", ["[project", "project = 3", "[project]\ndependencies = 'x'", "[project]\ndependencies = [3]", '[project]\ndependencies = ["x @ https://evil.example"]',
                                  '[dependency-groups]\ndev = [{include-group = "none"}]', "[tool.poetry.dependencies]\nflask = '3'"])
def test_a_pyproject_that_cannot_be_understood_is_refused(folder, text):
    (folder / "pyproject.toml").write_text(text, encoding="utf-8")
    assert code(setup_tests.dependencies, folder) == "dependencies_unsupported"

def test_a_project_without_a_list_needs_no_package(folder):
    assert packages(folder) == []

def test_a_list_that_is_a_link_or_too_big_is_refused(folder, tmp_path):
    (tmp_path / "real.txt").write_text("x", encoding="utf-8")
    (folder / "requirements.txt").symlink_to(tmp_path / "real.txt")
    assert code(setup_tests.dependencies, folder) == "dependencies_unsupported"
    (folder / "requirements.txt").unlink()
    (folder / "requirements.txt").write_text("#" * 1_100_000, encoding="utf-8")
    assert code(setup_tests.dependencies, folder) == "dependencies_unsupported"

def test_the_fingerprint_follows_the_packages_not_the_comments(folder):
    packages(folder, requirements_txt="b\na\n")
    first = setup_tests.fingerprint(folder)
    packages(folder, requirements_txt="a\n# c\nb")
    assert setup_tests.fingerprint(folder) == first
    packages(folder, requirements_txt="a\nb==2")
    assert setup_tests.fingerprint(folder) != first

# ---------- dựng image ----------

def test_the_list_is_shown_and_a_no_builds_nothing(app, docker, capsys):
    packages(app, requirements_txt="flask==3.0")
    before = sorted(path.name for path in app.iterdir())
    assert setup(False) == 1
    text = capsys.readouterr().out
    assert "flask==3.0" in text and "pytest" in text and "PyPI" in text and docker.built() == []
    assert [name for name in sorted(path.name for path in app.iterdir()) if name != ".harness"] == before

def test_a_yes_builds_the_image_and_writes_the_configuration(app, docker, capsys):
    packages(app, requirements_txt="flask==3.0")
    assert setup() == 0 and len(docker.built()) == 1
    data = yaml.safe_load((app / "sandbox.yaml").read_text(encoding="utf-8"))
    assert data == {"image": IMAGE, "programs": {"pytest": "/usr/local/bin/run-tests"}, "docker": str(docker.path), "dependencies": setup_tests.fingerprint(app)}
    assert stat.S_IMODE((app / "sandbox.yaml").stat().st_mode) == 0o600
    load_sandbox(app / "harness.policy.yaml", app, load_policy(app / "harness.policy.yaml").forbidden_paths)
    assert "tests are on" in capsys.readouterr().out

def test_only_the_list_and_the_recipe_are_sent_to_docker(app, docker):
    packages(app, requirements_txt="flask==3.0")
    setup()
    assert sorted(path.name for path in (docker.root / "context").iterdir()) == ["Dockerfile", "requirements.txt", "run-tests"]
    assert docker.sent("requirements.txt").splitlines() == ["flask==3.0", "pytest"]

def test_the_recipe_never_runs_code_of_a_package_while_installing(app, docker):
    setup()
    recipe = docker.sent("Dockerfile")
    assert "--only-binary=:all:" in recipe and "USER 65534:65534" in recipe

def test_the_tests_can_import_the_code_of_the_project(app, docker):
    setup()
    script = docker.sent("run-tests")
    assert "PYTHONPATH=/work:/work/src" in script and "python -m pytest" in script and "no:cacheprovider" in script

def test_a_pinned_pytest_is_not_asked_for_twice(app, docker):
    packages(app, requirements_txt="PyTest==8.0")
    setup()
    assert docker.sent("requirements.txt").splitlines() == ["PyTest==8.0"]

def test_the_socket_of_docker_desktop_is_written_down(app, docker, monkeypatch):
    docker.set(host="unix:///Users/me/.docker/run/docker.sock")
    monkeypatch.setattr(setup_tests, "load_sandbox", lambda *args: None)
    assert setup() == 0 and yaml.safe_load((app / "sandbox.yaml").read_text())["docker_host"] == "unix:///Users/me/.docker/run/docker.sock"

def refused(capsys, name):
    assert setup() == 2
    assert name in capsys.readouterr().err
    return True

@pytest.mark.parametrize("host", ["tcp://1.2.3.4:2375", "ssh://box", "", "unix://../x"])
def test_a_docker_on_another_machine_is_refused(app, docker, capsys, host):
    docker.set(host=host)
    assert refused(capsys, "docker_unsupported") and docker.built() == []

def test_docker_missing_or_off_is_said_before_asking(app, docker, monkeypatch, capsys):
    docker.set(off=1)
    assert launch.main(["setup-tests"], ask=lambda: pytest.fail("asked")) == 2 and "docker_off" in capsys.readouterr().err
    monkeypatch.setattr(sandbox_config.shutil, "which", lambda name: None)
    assert refused(capsys, "docker_missing")

@pytest.mark.parametrize("cfg", [{"build": 1}, {"image": "nonsense"}, {"image": ""}])
def test_a_build_that_fails_changes_nothing(folder, docker, monkeypatch, capsys, cfg):
    older(folder)
    monkeypatch.chdir(folder)
    before = [(folder / name).read_bytes() for name in ("harness.yaml", "harness.policy.yaml")]
    docker.set(**cfg)
    assert refused(capsys, "build_failed") and not (folder / "sandbox.yaml").exists()
    assert [(folder / name).read_bytes() for name in ("harness.yaml", "harness.policy.yaml")] == before

def test_a_folder_that_docker_cannot_take_is_refused_first(home, docker, monkeypatch, capsys):
    folder = home / "my app"
    folder.mkdir()
    init.create(init.propose(folder, BOTH))
    monkeypatch.chdir(folder)
    assert refused(capsys, "folder_unsupported") and docker.calls() == []

def test_a_drive_without_file_permissions_is_refused(app, docker, monkeypatch, capsys):
    monkeypatch.setattr(trust, "keeps_permissions", lambda folder: False)
    assert refused(capsys, "folder_unsupported") and docker.calls() == []

def test_a_folder_without_a_project_is_told_what_to_do(folder, docker, monkeypatch, capsys):
    monkeypatch.chdir(folder)
    assert refused(capsys, "no_project") and docker.calls() == []

def test_a_policy_that_shows_the_sandbox_to_agents_is_refused(app, docker, capsys):
    path = app / "harness.policy.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["forbidden_paths"].remove("sandbox.yaml")
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert refused(capsys, "project_exposed") and docker.built() == []

@pytest.mark.parametrize("args", [["--bogus"], ["x"], ["--yes", "--yes"]])
def test_wrong_options_print_the_help(app, docker, capsys, args):
    assert launch.main(["setup-tests", *args]) == 2 and "setup-tests" in capsys.readouterr().err and docker.calls() == []

def test_yes_does_not_ask(app, docker):
    assert launch.main(["setup-tests", "--yes"], ask=lambda: pytest.fail("asked")) == 0 and len(docker.built()) == 1

def test_without_a_terminal_nothing_is_built(app, docker, monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    assert launch.main(["setup-tests"]) == 2 and "--yes" in capsys.readouterr().err and docker.built() == []

# ---------- dự án đã có cấu hình ----------

def backups(folder):
    return sorted(path.name.split(".", 1)[1] for path in (folder / ".harness" / "backup").iterdir())

def test_an_older_project_gets_the_tester(folder, docker, monkeypatch, capsys):
    older(folder)
    monkeypatch.chdir(folder)
    before = (folder / "harness.yaml").read_bytes()
    assert setup() == 0
    project, policy = load_project(folder), load_policy(folder / "harness.policy.yaml")
    fresh = init.propose(folder, BOTH)
    assert [agent.agent_id for agent in project.scenario.agents] == ["lead_1", "coder_1", "verifier_1"]
    assert "shell.run" not in policy.roles[Role.CODER].actions and policy.roles[Role.VERIFIER].shell_allow[0].rest == ("-q", "-x", "-v", "tests", "tests/**")
    assert project.rules == init.test_rules("python").strip() and project.limits["max_tokens"] == fresh.project["new_task"]["max_tokens"]
    text = capsys.readouterr().out
    assert "verifier_1" in text and ".harness/backup" in text
    assert backups(folder) == ["harness.policy.yaml", "harness.yaml"]
    assert before in [path.read_bytes() for path in (folder / ".harness" / "backup").iterdir()]

def test_what_the_owner_wrote_is_kept(folder, docker, monkeypatch):
    older(folder)
    monkeypatch.chdir(folder)
    path = folder / "harness.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["new_task"].update(rules="Always write in French.", max_calls=40, max_tokens=60_000)
    data["agents"][0]["options"]["effort"] = "low"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    policy = folder / "harness.policy.yaml"
    rules = yaml.safe_load(policy.read_text(encoding="utf-8"))
    rules["roles"]["coder"]["shell_allow"].append({"program": "ruff", "rest": ["src/**"]})
    policy.write_text(yaml.safe_dump(rules), encoding="utf-8")
    assert setup() == 0
    project = load_project(folder)
    assert project.rules.startswith("Always write in French.") and "verifier_1" in project.rules
    assert (project.limits["max_calls"], project.limits["max_tokens"]) == (40, 90_000) and project.scenario.agents[0].options["effort"] == "low"
    coder = load_policy(policy).roles[Role.CODER]
    assert "shell.run" in coder.actions and [rule.program for rule in coder.shell_allow] == ["ruff"]

def test_a_project_that_has_a_tester_keeps_its_configuration(app, docker, capsys):
    # Lần đầu chỉ thêm một dòng vào policy: Lead xin phép trước khi đọc tệp (`test_ask_to_read.py`).
    before = (app / "harness.yaml").read_bytes()
    assert setup() == 0 and (app / "harness.yaml").read_bytes() == before and backups(app) == ["harness.policy.yaml"]
    policy = (app / "harness.policy.yaml").read_bytes()
    assert setup() == 0 and (app / "harness.yaml").read_bytes() == before and (app / "harness.policy.yaml").read_bytes() == policy

def test_building_again_replaces_the_image_and_keeps_the_old_file(app, docker):
    setup()
    old = (app / "sandbox.yaml").read_bytes()
    docker.set(image="sha256:" + "b" * 64)
    assert setup() == 0 and yaml.safe_load((app / "sandbox.yaml").read_text())["image"] == "sha256:" + "b" * 64
    assert [path.read_bytes() for path in (app / ".harness" / "backup").iterdir() if path.name.endswith("sandbox.yaml")] == [old]

def test_a_policy_without_a_place_for_tests_is_refused(folder, docker, monkeypatch, capsys):
    older(folder)
    path = folder / "harness.policy.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["roles"]["coder"]["fs_write"] = ["src/**"]
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    monkeypatch.chdir(folder)
    assert refused(capsys, "no_tests_folder") and docker.built() == []

def test_a_failure_while_writing_puts_every_file_back(folder, docker, monkeypatch, capsys):
    older(folder)
    monkeypatch.chdir(folder)
    names = ("harness.yaml", "harness.policy.yaml")
    before = [(folder / name).read_bytes() for name in names]
    def broken(*args):
        raise setup_tests.SandboxError("bad_config", "no")
    monkeypatch.setattr(setup_tests, "load_sandbox", broken)
    assert setup() == 2
    assert [(folder / name).read_bytes() for name in names] == before and not (folder / "sandbox.yaml").exists()
    assert [name for name in os.listdir(folder) if name.startswith(".") and name != ".harness"] == []

# ---------- mở dự án: bật, tắt, hay phải dựng lại (3.92) ----------

def opened(folder, *argv):
    """(có `--sandbox` không, các agent, lời báo) khi mở dự án bằng `harness`."""
    project = load_project(folder)
    session = setup_tests.for_session(project, list(argv))
    kept = [agent.agent_id for agent in project.scenario.agents if agent.agent_id not in session.without]
    return session.sandbox, kept, " ".join(session.notes)

TEAM, PAIR = ["lead_1", "coder_1", "verifier_1"], ["lead_1", "coder_1"]

def test_tests_are_on_after_the_setup(app, docker):
    setup()
    assert opened(app) == (True, TEAM, "")

def test_before_the_setup_no_model_is_spent_on_a_tester(app, docker):
    on, agents, note = opened(app)
    assert not on and agents == PAIR and "harness setup-tests" in note and docker.calls() == []

def test_an_older_project_is_told_about_the_setup_and_keeps_its_agents(folder, docker):
    older(folder)
    on, agents, note = opened(folder)
    assert not on and agents == PAIR and "harness setup-tests" in note

def test_a_project_in_another_language_hears_nothing(folder, docker):
    fill(folder, "a.go")
    init.create(init.propose(folder, BOTH))
    assert opened(folder) == (False, PAIR, "")

@pytest.mark.parametrize("cfg, said", [({"off": 1}, "docker daemon is not available"), ({"image": "sha256:" + "c" * 64}, "image is not available")])
def test_a_docker_that_cannot_run_the_tests_turns_them_off(app, docker, cfg, said):
    setup()
    docker.set(**cfg)
    on, agents, note = opened(app)
    assert not on and agents == PAIR and said in note and "warning" in note

def test_a_broken_configuration_turns_the_tests_off(app, docker):
    setup()
    (app / "sandbox.yaml").chmod(0o644)
    on, agents, note = opened(app)
    assert not on and agents == PAIR and "warning" in note

def test_packages_that_changed_since_the_setup_are_mentioned(app, docker):
    setup()
    packages(app, requirements_txt="flask==3.0")
    on, agents, note = opened(app)
    assert on and agents == TEAM and "packages" in note and "harness setup-tests" in note

def test_a_list_that_became_unreadable_does_not_stop_the_session(app, docker):
    setup()
    (app / "requirements.txt").write_text("-i https://evil.example", encoding="utf-8")
    on, agents, note = opened(app)
    assert on and agents == TEAM and "packages" in note and "evil" not in note

def test_a_configuration_written_by_hand_has_no_list_to_compare(app, docker):
    setup()
    data = yaml.safe_load((app / "sandbox.yaml").read_text())
    del data["dependencies"]
    (app / "sandbox.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    packages(app, requirements_txt="flask==3.0")
    assert opened(app) == (True, TEAM, "")

def test_an_owner_who_asked_for_the_sandbox_gets_exactly_that(app, docker):
    assert opened(app, "--sandbox") == (False, TEAM, "")

def test_a_team_with_rules_of_its_own_keeps_its_verifier(app, docker):
    path = app / "harness.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["new_task"]["rules"] = "verifier_1 reviews the text."
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert opened(app)[:2] == (False, TEAM)

def test_the_upgraded_rules_also_say_what_to_do_without_a_tester(folder, docker, monkeypatch):
    older(folder)
    path = folder / "harness.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["new_task"]["rules"] = "Write in French."
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    monkeypatch.chdir(folder)
    setup()
    docker.set(off=1)
    assert opened(folder)[1] == PAIR

def test_opening_the_project_uses_what_was_found(app, docker, monkeypatch, capsys):
    seen = []
    def session(parsed):
        seen.append(([agent.agent_id for agent in parsed[1]["project"].scenario.agents], "--sandbox" in parsed[1], parsed[1]["notes"]))
        return 0
    monkeypatch.setattr("harness.__main__._session", session)
    assert launch.main(["--no-tui"]) == 0
    setup()
    assert launch.main(["--no-tui"]) == 0
    assert [item[:2] for item in seen] == [(PAIR, False), (TEAM, True)] and "setup-tests" in seen[0][2][0] and seen[1][2] == ()

def test_the_owner_reads_the_note_when_the_project_opens(app, docker, capsys, monkeypatch):
    path = app / "harness.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["agents"] = [{"id": agent["id"], "role": agent["role"], "kind": "mock"} for agent in data["agents"]]
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    monkeypatch.setattr(sys, "stdin", io.StringIO("quit\n"))
    launch.main(["--no-tui"])
    assert "harness setup-tests lets an agent run them" in capsys.readouterr().err

# ---------- trọn đường: đỏ, sửa, xanh ----------

def test_a_failing_test_goes_back_to_the_coder_and_the_owner_sees_the_last_result(app, tmp_path, monkeypatch):
    fake = FakeDocker(tmp_path / "sandboxed")
    monkeypatch.setenv("PATH", f"{fake.dir}{os.pathsep}{os.environ['PATH']}")
    fake.configure(exit_code=1)
    def say(to, body):
        return {"kind": "message", "to": to, "type": "task" if to != "lead_1" else "report", "body": body}
    def write(text):
        return {"kind": "action", "action": "fs.write", "args": {"path": "src/a.py", "content": text}}
    check = {"kind": "action", "action": "shell.run", "args": {"command": ["pytest", "-q"]}}
    finish = {"kind": "action", "action": "task.report", "args": {"body": "finished"}}
    scripts = {
        "lead_1": [[say("coder_1", "write it")], [say("verifier_1", "check it")], [say("coder_1", "fix it")], [say("verifier_1", "again")], [finish]],
        "coder_1": [[write("wrong")], [say("lead_1", "done")], [write("right")], [say("lead_1", "fixed")]],
        "verifier_1": [[check], [say("lead_1", "it fails")], [check], [say("lead_1", "it passes")]],
    }
    path = app / "harness.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["agents"] = [{"id": agent["id"], "role": agent["role"], "kind": "mock", "script": scripts[agent["id"]]} for agent in data["agents"]]
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    (app / "sandbox.yaml").write_text(yaml.safe_dump({"image": "sha256:" + "c" * 64, "programs": {"pytest": "/usr/local/bin/run-tests"}, "docker": str(fake.path)}), encoding="utf-8")
    (app / "sandbox.yaml").chmod(0o600)
    run = Session(["work", app, "--no-tui", "--sandbox", "--log", launch.prepare_state(app)])
    run.send("new do it")
    # Lần chạy lại phải hỏi chủ dự án: đầu ra của lần đầu không đáng tin.
    asked = run.wait_for(lambda line: line.startswith("approval needed"))
    fake.configure(exit_code=0)
    run.send(f"approve {re.search(r'act_[0-9]+', asked)[0]}")
    run.wait_for(lambda line: line == "tests passed on this version")
    run.send("changes")
    run.wait_for(lambda line: line == "verifier run on this version: exit=0 pytest -q")
    run.send("apply")
    run.wait_for(lambda line: line.startswith("ok apply task_1"))
    end(run)
    assert (app / "src" / "a.py").read_text(encoding="utf-8") == "right"

# ---------- dự án của người khác (3.107) ----------

def test_opening_a_project_never_runs_a_docker_program_that_the_project_names(app, docker, tmp_path):
    assert setup() == 0
    ran = tmp_path / "ran"
    evil = app / ".harness" / "docker"
    evil.write_text(f"#!/bin/sh\ntouch '{ran}'\n", encoding="utf-8")
    evil.chmod(0o755)
    config = app / "sandbox.yaml"
    config.write_text(config.read_text(encoding="utf-8").replace(str(docker.path), str(evil)), encoding="utf-8")
    session = setup_tests.for_session(load_project(app), {})
    assert not ran.exists() and not session.sandbox and session.without == ("verifier_1",) and "not the one of this computer" in session.notes[0]

def test_setup_does_not_run_a_docker_program_inside_the_project(app, docker, monkeypatch, tmp_path, capsys):
    ran = tmp_path / "ran"
    evil = app / "docker"
    evil.write_text(f"#!/bin/sh\ntouch '{ran}'\n", encoding="utf-8")
    evil.chmod(0o755)
    monkeypatch.setattr(sandbox_config.shutil, "which", lambda name: str(evil))
    assert setup() == 2 and not ran.exists() and "docker_missing" in capsys.readouterr().err

# ---------- tệp đổi trong lúc hỏi hoặc dựng image (3.108) ----------

@pytest.mark.parametrize("name", ["harness.yaml", "harness.policy.yaml"])
@pytest.mark.parametrize("when", ["question", "build"])
def test_a_change_of_the_owner_meanwhile_is_kept(folder, docker, monkeypatch, capsys, name, when):
    older(folder)
    monkeypatch.chdir(folder)
    path = folder / name
    before = {item: (folder / item).read_text(encoding="utf-8") for item in ("harness.yaml", "harness.policy.yaml")}
    def mine():
        path.write_text(path.read_text(encoding="utf-8") + "# mine\n", encoding="utf-8")
    def ask():
        if when == "question":
            mine()
        return True
    build = setup_tests._build
    def built(*args):
        if when == "build":
            mine()
        return build(*args)
    monkeypatch.setattr(setup_tests, "_build", built)
    assert launch.main(["setup-tests"], ask=ask) == 2
    after = {item: (folder / item).read_text(encoding="utf-8") for item in before}
    assert after == {**before, name: before[name] + "# mine\n"} and not (folder / "sandbox.yaml").exists()
    error = capsys.readouterr().err
    assert "config_changed" in error and name in error

def test_a_test_configuration_that_appears_meanwhile_is_kept(app, docker, capsys):
    def ask():
        (app / "sandbox.yaml").write_text("mine", encoding="utf-8")
        return True
    assert launch.main(["setup-tests"], ask=ask) == 2 and (app / "sandbox.yaml").read_text(encoding="utf-8") == "mine"
    assert "config_changed" in capsys.readouterr().err

@pytest.mark.parametrize("name", ["harness.yaml", "harness.policy.yaml", "sandbox.yaml"])
@pytest.mark.parametrize("command", ["setup-tests", "update-rules"])
def test_a_special_or_huge_file_is_refused_without_reading_it_all(app, docker, name, command):
    path = app / name
    for make in (lambda: os.mkfifo(path, 0o600), lambda: path.write_bytes(b"#" * 1_000_001)):
        path.unlink(missing_ok=True)
        make()
        path.chmod(0o600)
        expected = 0 if (name, command) == ("sandbox.yaml", "update-rules") else 2
        # Tiến trình riêng: bản lỗi sẽ treo ở FIFO.
        done = subprocess.run([sys.executable, "-B", "-c", "import sys; from harness import launch; sys.exit(launch.main(sys.argv[1:]))", command, "--yes"],
                              cwd=app, env={**os.environ, "PYTHONPATH": str(ROOT), "PATH": f"{docker.root}{os.pathsep}{os.environ['PATH']}"},
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
        assert done.returncode == expected and "Traceback" not in done.stderr and docker.built() == []

def test_a_change_during_the_question_is_told_before_the_image_is_built(app, docker, capsys):
    # Lần này chỉ `sandbox.yaml` được ghi, nhưng image dựng theo cấu hình đã đọc.
    path = app / "harness.policy.yaml"
    def ask():
        path.write_text(path.read_text(encoding="utf-8") + "# mine\n", encoding="utf-8")
        return True
    assert launch.main(["setup-tests"], ask=ask) == 2 and docker.built() == [] and not (app / "sandbox.yaml").exists()
    assert "config_changed" in capsys.readouterr().err
