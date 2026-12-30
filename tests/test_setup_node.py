import json
import os
import shutil
import subprocess
import pytest
import yaml
from harness import init, setup_tests
from harness.policy import load_policy
from harness.policy_engine import command_allowed
from harness.project import load_project
from harness.roles import Role
from harness.sandbox_config import load_sandbox
from harness.setup_tests import Session
from test_init import BOTH, fill, folder
from test_launch import code, home
from test_setup_tests import IMAGE, backups, docker, refused, setup

# 3.93: agent chạy test cho dự án JavaScript. Docker ở đây luôn là chương trình giả.

REGISTRY = "https://registry.npmjs.org/"

def package(folder, **data):
    (folder / "package.json").write_text(json.dumps(data), encoding="utf-8")

def lock(folder, version=3, **packages):
    entries = {"": {}, **{f"node_modules/{name}": entry for name, entry in packages.items()}}
    (folder / "package-lock.json").write_text(json.dumps({"lockfileVersion": version, "packages": entries}), encoding="utf-8")

def files(folder):
    return setup_tests._node(folder).files

def sent(folder):
    return json.loads(files(folder)["package.json"])

@pytest.fixture
def web(folder, docker, monkeypatch):
    fill(folder, "src/a.js", "tests/a.test.js")
    package(folder, scripts={"test": "jest"}, devDependencies={"jest": "^30.0.0"})
    init.create(init.propose(folder, BOTH))
    monkeypatch.chdir(folder)
    return folder

# ---------- nhận ra dự án JavaScript ----------

@pytest.mark.parametrize("names, language", [
    (["package.json"], "node"), (["src/a.js"], "node"), (["src/a.tsx"], "node"), (["a.ts"], "node"), (["index.html", "app.mjs"], "node"), (["src/a.tsx", "package.json"], "node"),
    (["package.json", "src/a.js", "tools/x.py"], "node"), (["package.json", "src/a.js", "pyproject.toml"], "python"), (["package.json", "requirements.txt"], "python"),
    (["src/a.js", "src/b.py"], "python"), (["src/a.py"], "python"), ([], "python"), (["src/a.go"], None), (["index.html"], None)])
def test_the_language_of_the_tests_follows_the_files(folder, names, language):
    fill(folder, *names)
    assert init.propose(folder, BOTH).language == language

def test_a_javascript_project_gets_a_tester_that_runs_npm_test_only(web):
    project, policy = load_project(web), load_policy(web / "harness.policy.yaml")
    rules = policy.roles[Role.VERIFIER].shell_allow
    assert [agent.agent_id for agent in project.scenario.agents] == ["lead_1", "coder_1", "verifier_1"] and project.limits["max_tokens"] == 90_000
    assert command_allowed(rules, "npm", ("test",))
    assert not any(command_allowed(rules, "npm", args) for args in ((), ("install",), ("test", "x"), ("run", "test"), ("exec", "x")))
    assert "shell.run" not in policy.roles[Role.CODER].actions

def test_agents_cannot_change_the_command_or_the_packages(web):
    coder = load_policy(web / "harness.policy.yaml").roles[Role.CODER]
    assert "package.json" in coder.fs_read and "package.json" not in coder.fs_write

def test_the_rules_name_the_command_of_the_language(web):
    rules = load_project(web).rules
    assert '["npm", "test"]' in rules and "pytest" not in rules and ".test.js" in rules and setup_tests._NO_TESTER in rules

def test_hidden_settings_of_test_tools_can_be_read(folder):
    fill(folder, "src/a.js", ".babelrc", ".mocharc.js", ".npmrc", ".env", ".secret.json", ".hidden.js")
    plan = init.propose(folder, BOTH)
    assert [name for name in plan.read if name.startswith(".")] == [".babelrc", ".mocharc.js"] and plan.write == ("src/**", "tests/**")

# ---------- đọc package.json ----------

def test_every_kind_of_package_is_sent_and_nothing_else(folder):
    package(folder, name="secret-name", scripts={"postinstall": "evil"}, dependencies={"a": "1"}, devDependencies={"@s/b": "~2"}, optionalDependencies={"c": "*"}, peerDependencies={"d": ">=1 <3"})
    assert sent(folder) == {"private": True, "dependencies": {"a": "1"}, "devDependencies": {"@s/b": "~2"}, "optionalDependencies": {"c": "*"}, "peerDependencies": {"d": ">=1 <3"}}

@pytest.mark.parametrize("spec", ["^1.2.3", "1.x || >=2.5.0 <3", "1.0.0 - 2.0.0", "2.0.0-beta.1", "latest", "", "*"])
def test_ordinary_versions_are_accepted(folder, spec):
    package(folder, dependencies={"a": spec})
    assert sent(folder)["dependencies"] == {"a": spec}

@pytest.mark.parametrize("data", [
    *({"dependencies": {"evil": spec}} for spec in ("https://evil.example/x.tgz", "git+ssh://evil.example/x", "github:evil/x", "evil/x", "file:../x", "link:x", "workspace:*", "npm:evil@1", "..", ".", "x.tgz", 3, None)),
    *({"devDependencies": {name: "1"}} for name in ("../evil", "evil x", "", "@evil", "--evil", "a\u001b[2J")),
    {"dependencies": ["evil"]}, {"workspaces": ["evil/*"]}, {"overrides": {"a": "file:evil"}}, {"overrides": {"a": {"b": "evil/x"}}}, {"overrides": {"../evil": "1"}}, {"overrides": ["evil"]}])
def test_anything_but_names_and_versions_is_refused_without_repeating_it(folder, data):
    package(folder, **data)
    with pytest.raises(setup_tests.ScenarioError) as caught:
        files(folder)
    assert caught.value.code == "dependencies_unsupported" and "package.json" in str(caught.value) and "evil" not in str(caught.value)

@pytest.mark.parametrize("text", ["{", "[]", "3", "[" * 100_000, '{"scripts": 3}'])
def test_a_package_json_that_cannot_be_understood_is_refused(folder, text):
    (folder / "package.json").write_text(text, encoding="utf-8")
    assert code(files, folder) == "dependencies_unsupported"

def test_overrides_are_sent(folder):
    package(folder, dependencies={"a": "1"}, overrides={"b": "2", "c": {".": "3", "d": "$a"}})
    assert sent(folder)["overrides"] == {"b": "2", "c": {".": "3", "d": "$a"}}

def test_a_project_without_package_json_needs_no_package(folder):
    assert sent(folder) == {"private": True} and "package-lock.json" not in files(folder)

# ---------- package-lock.json ----------

def test_a_lock_file_decides_the_versions(folder):
    package(folder, dependencies={"a": "1"})
    assert "npm install " in files(folder)["Dockerfile"]
    lock(folder, a={"version": "1.0.0", "resolved": REGISTRY + "a/-/a-1.0.0.tgz", "integrity": "sha512-x"})
    made = files(folder)
    assert "npm ci " in made["Dockerfile"] and json.loads(made["package-lock.json"])["packages"]["node_modules/a"]["version"] == "1.0.0"

@pytest.mark.parametrize("entry", [{"resolved": "https://evil.example/a.tgz"}, {"resolved": "git+ssh://evil.example/a"}, {"resolved": "https://registry.npmjs.org.evil.example/a"}, {"resolved": "evil", "link": True}, {"link": True}, {"resolved": 3}, "evil"])
def test_a_lock_file_that_points_elsewhere_is_refused(folder, entry):
    package(folder, dependencies={"a": "1"})
    lock(folder, a=entry)
    with pytest.raises(setup_tests.ScenarioError) as caught:
        files(folder)
    assert caught.value.code == "dependencies_unsupported" and "package-lock.json" in str(caught.value) and "evil" not in str(caught.value)

def test_a_lock_file_of_a_very_old_npm_is_refused(folder):
    package(folder)
    (folder / "package-lock.json").write_text('{"lockfileVersion": 1, "dependencies": {}}', encoding="utf-8")
    assert code(files, folder) == "dependencies_unsupported"

def test_a_package_outside_node_modules_is_refused(folder):
    package(folder)
    (folder / "package-lock.json").write_text('{"lockfileVersion": 3, "packages": {"": {}, "libs/x": {}}}', encoding="utf-8")
    assert code(files, folder) == "dependencies_unsupported"

def test_a_lock_file_may_be_larger_than_a_list(folder):
    package(folder)
    lock(folder, a={"resolved": REGISTRY + "a", "funding": "x" * 2_000_000})
    assert len(files(folder)["package-lock.json"]) > 2_000_000

@pytest.mark.parametrize("name", ["yarn.lock", "pnpm-lock.yaml", "bun.lock"])
def test_the_owner_hears_that_another_lock_file_is_not_read(web, docker, capsys, name):
    (web / name).write_text("x", encoding="utf-8")
    assert setup(False) == 1 and f"warning: {name} is not read" in capsys.readouterr().out
    lock(web)
    assert setup(False) == 1 and "is not read" not in capsys.readouterr().out

# ---------- dựng image ----------

def test_a_yes_builds_the_image_and_writes_the_configuration(web, docker, capsys):
    assert setup() == 0
    data = yaml.safe_load((web / "sandbox.yaml").read_text(encoding="utf-8"))
    assert data["image"] == IMAGE and data["programs"] == {"npm": "/usr/local/bin/run-tests"}
    load_sandbox(web / "harness.policy.yaml", web, load_policy(web / "harness.policy.yaml").forbidden_paths)
    assert sorted(path.name for path in (docker.root / "context").iterdir()) == ["Dockerfile", "package.json", "run-tests"]
    text = capsys.readouterr().out
    assert "jest ^30.0.0" in text and "from npm" in text and "PyPI" not in text and "pytest" not in text

def test_the_owner_sees_the_command_without_escapes(web, capsys):
    package(web, scripts={"test": "jest \x1b[2J"})
    setup(False)
    text = capsys.readouterr().out
    assert "npm test runs: jest" in text and "\x1b" not in text

@pytest.mark.parametrize("scripts", [None, {}, {"test": 'echo "Error: no test specified" && exit 1'}])
def test_without_a_test_script_the_tests_of_node_are_used(web, capsys, scripts):
    package(web, **({} if scripts is None else {"scripts": scripts}))
    setup(False)
    assert "npm test runs: node --test" in capsys.readouterr().out

def test_the_recipe_runs_no_code_of_a_package_and_asks_only_npm(web, docker):
    setup()
    recipe = docker.sent("Dockerfile")
    assert "--ignore-scripts" in recipe and f"--registry={REGISTRY}" in recipe and "USER 65534:65534" in recipe and "FROM node:24-slim" in recipe
    # npm hỏng khi cài ngay ở `/`, đã gặp với Docker thật.
    assert "WORKDIR /packages" in recipe and "mv node_modules /" in recipe

def test_a_failed_build_speaks_of_npm(web, docker, capsys):
    docker.set(build=1)
    assert setup() == 2
    text = capsys.readouterr().err
    assert "build_failed" in text and "package-lock.json" in text and "wheel" not in text

# ---------- script chạy trong container ----------

@pytest.fixture
def ran(tmp_path):
    """Chạy đúng script của image, với `npm` và `node` giả in ra `says` rồi thoát `code`."""
    work, tmp, tools = tmp_path / "work", tmp_path / "tmp", tmp_path / "tools"
    for path in (work, tmp, tools):
        path.mkdir()
    script = tmp_path / "run-tests"
    script.write_text(setup_tests._NODE_SCRIPT.replace("/tmp", str(tmp)).replace("/work", str(work)), encoding="utf-8")
    def run(says="", code=0, own=True):
        for name in ("npm", "node"):
            # `node -e` là câu hỏi của script: dự án có lệnh test riêng không.
            (tools / name).write_text(f"#!/bin/sh\n[ \"$1\" = -e ] && exit {0 if own else 1}\necho \"{name} $*\"\necho broken >&2\ncat <<'END'\n{says}\nEND\nexit {code}\n", encoding="utf-8")
            (tools / name).chmod(0o755)
        return subprocess.run(["/bin/sh", str(script), "test"], cwd=work, env={"PATH": f"{tools}:/usr/bin:/bin"}, capture_output=True, text=True, timeout=20)
    return run

@pytest.mark.parametrize("own, first", [(True, "npm test"), (False, "node --test")])
def test_the_script_runs_the_command_of_the_project_or_the_tests_of_node(ran, own, first):
    assert ran(own=own).stdout.splitlines()[0] == first

@pytest.mark.parametrize("code, seen", [(0, 0), (1, 1), (5, 1), (137, 1)])
def test_a_failure_is_never_taken_for_no_tests(ran, code, seen):
    # Mocha thoát bằng số test hỏng: năm test hỏng là mã 5.
    assert ran("ℹ tests 9", code).returncode == seen

@pytest.mark.parametrize("says, code", [("ℹ tests 0", 0), ("# tests 0", 0), ("No tests found, exiting with code 0", 0), ("No tests found, exiting with code 1", 1),
                                        ("No test files found, exiting with code 1", 1), ("  0 passing (2ms)", 0)])
def test_no_tests_is_not_a_pass(ran, says, code):
    assert ran(says, code).returncode == 5

@pytest.mark.parametrize("says", ["ℹ tests 10", "  10 passing", "it says No tests found, exiting with code 0"])
def test_similar_words_are_still_a_pass(ran, says):
    assert ran(says).returncode == 0

def test_a_failure_with_nothing_passing_is_a_failure(ran):
    assert ran("  0 passing (2ms)\n  3 failing", 3).returncode == 1

def test_the_output_of_both_streams_is_shown(ran):
    done = ran("hello")
    assert "hello" in done.stdout and "broken" in done.stdout

@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
@pytest.mark.parametrize("text, own", [('{"scripts": {"test": "jest"}}', 0), ('{"scripts": {"test": "echo \\"Error: no test specified\\" && exit 1"}}', 1), ("{}", 1), (None, 1)])
def test_the_question_to_node_is_understood(tmp_path, text, own):
    if text is not None:
        (tmp_path / "package.json").write_text(text, encoding="utf-8")
    question = setup_tests._NODE_HAS_SCRIPT.replace("/work", str(tmp_path))
    assert subprocess.run(["node", "-e", question], capture_output=True, timeout=20, env={"PATH": os.environ["PATH"]}).returncode == own

# ---------- dự án cũ và lúc mở dự án ----------

def older(folder):
    """Cấu hình như bản 3.92 sinh ra cho dự án JavaScript: hai agent, không ai chạy test."""
    plan = init.propose(folder, BOTH)
    del plan.policy["roles"]["verifier"]
    plan.project["agents"].pop()
    plan.project["new_task"].update(init._LIMITS, rules=init._RULES)
    init.create(plan)

def test_an_older_javascript_project_gets_the_tester(folder, docker, monkeypatch, capsys):
    fill(folder, "src/a.js", "src/a.test.js")
    package(folder, devDependencies={"vitest": "4"})
    older(folder)
    monkeypatch.chdir(folder)
    assert setup() == 0
    policy = load_policy(folder / "harness.policy.yaml")
    assert [(rule.program, rule.args) for rule in policy.roles[Role.VERIFIER].shell_allow] == [("npm", ("test",))]
    assert load_project(folder).rules == init.test_rules("node").strip() and backups(folder) == ["harness.policy.yaml", "harness.yaml"]
    assert "pytest" not in capsys.readouterr().out

def test_tests_may_live_next_to_the_code(folder, docker, monkeypatch):
    fill(folder, "src/a.js")
    older(folder)
    path = folder / "harness.policy.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["roles"]["coder"]["fs_write"] = ["src/**"]
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    monkeypatch.chdir(folder)
    assert setup() == 0

def test_a_file_at_the_root_answers_without_looking_through_the_project(folder, docker, monkeypatch):
    fill(folder, "src/a.js")
    package(folder)
    older(folder)
    monkeypatch.chdir(folder)
    monkeypatch.setattr(init, "propose", lambda *args: pytest.fail("looked"))
    assert setup() == 0

def test_rules_of_the_owner_get_the_command_of_the_language(folder, docker, monkeypatch):
    fill(folder, "src/a.js")
    older(folder)
    path = folder / "harness.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["new_task"]["rules"] = "Always write in French."
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    monkeypatch.chdir(folder)
    assert setup() == 0
    rules = load_project(folder).rules
    assert rules.startswith("Always write in French.") and '["npm", "test"]' in rules and "pytest" not in rules
    assert "fix only what fails or breaks a requirement" in rules

def test_the_policy_decides_the_language_of_a_project_that_has_a_tester(web, docker):
    # Tệp Python xuất hiện sau đó không đổi lệnh mà chủ dự án đã cho phép.
    (web / "requirements.txt").write_text("flask", encoding="utf-8")
    assert setup() == 0 and list(yaml.safe_load((web / "sandbox.yaml").read_text())["programs"]) == ["npm"]

def opened(folder):
    return setup_tests.for_session(load_project(folder), {})

def test_tests_are_on_after_the_setup(web, docker):
    assert opened(web).without == ("verifier_1",)
    setup()
    assert opened(web) == Session(sandbox=True)

@pytest.mark.parametrize("change", [lambda web: package(web, devDependencies={"jest": "^29"}), lambda web: lock(web), lambda web: (web / "package.json").write_text("{")])
def test_packages_that_changed_since_the_setup_are_mentioned(web, docker, change):
    setup()
    change(web)
    assert opened(web).sandbox and "packages of the project changed" in opened(web).notes[0]

def test_other_changes_of_package_json_are_not_mentioned(web, docker):
    setup()
    package(web, version="2.0.0", scripts={"test": "jest --ci"}, devDependencies={"jest": "^30.0.0"})
    assert opened(web).notes == ()
