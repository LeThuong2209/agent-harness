"""`harness setup-docs`: thêm agent tra tài liệu trên web, và tự bật mạng chỉ cho đúng cấu hình đó (3.113). Không test nào ra mạng."""

import sys
import pytest
import yaml
import harness.__main__ as main_module
from harness import init, launch, setup_docs, setup_tests, trust, update_rules
from harness.policy import load_policy
from harness.project import load_project
from harness.roles import Role
from test_init import BOTH, fill, folder
from test_launch import home
from test_setup_tests import backups, docker

HOSTS = ["docs.python.org", "developer.mozilla.org", "nodejs.org"]
DOC = {"id": "doc_1", "role": "doc_reader", "kind": "claude-cli",
       "options": {"model": "claude-sonnet-5-6", "effort": "low", "max_calls": 60, "timeout_s": 180}}
ROLE = {"actions": ["msg.send", "net.fetch"], "net_domains": HOSTS, "max_tool_calls": 30}

def read(folder, name="harness.yaml"):
    return yaml.safe_load((folder / name).read_text(encoding="utf-8"))

def edit(folder, name, change):
    data = read(folder, name)
    change(data)
    (folder / name).write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")

def both(folder):
    return [(folder / name).read_bytes() for name in ("harness.yaml", "harness.policy.yaml")]

def setup(answer=True):
    return launch.main(["setup-docs"], ask=lambda: answer)

def never():
    pytest.fail("asked")

@pytest.fixture
def app(folder, docker, monkeypatch):
    fill(folder, "src/a.py", "tests/test_a.py")
    init.create(init.propose(folder, BOTH))
    monkeypatch.chdir(folder)
    return folder

@pytest.fixture
def ready(app):
    assert setup() == 0
    return app

# ---------- thêm agent ----------

def test_the_agent_and_its_role_are_added_and_nothing_else_changes(app):
    project, policy = read(app), read(app, "harness.policy.yaml")
    old = both(app)
    assert setup() == 0
    new_project, new_policy = read(app), read(app, "harness.policy.yaml")
    assert new_project["agents"].pop() == DOC and new_policy["roles"].pop("doc_reader") == ROLE
    assert (new_project, new_policy) == (project, policy)
    assert backups(app) == ["harness.policy.yaml", "harness.yaml"]
    assert sorted(path.read_bytes() for path in (app / ".harness" / "backup").iterdir()) == sorted(old)

def test_the_reader_cannot_touch_the_project(ready):
    role = load_policy(ready / "harness.policy.yaml").roles[Role.DOC_READER]
    assert role.actions == {"msg.send", "net.fetch"} and role.fs_read == role.fs_write == role.shell_allow == ()

def test_the_owner_reads_what_it_may_do_before_the_question(app, capsys):
    before = both(app)
    assert setup(False) == 1
    text = capsys.readouterr().out
    assert all(host in text for host in HOSTS) and "doc_1" in text and "claude-sonnet-5-6" in text and "cannot read" in text and "approval" in text
    assert "nothing was changed" in text and both(app) == before and not (app / ".harness" / "backup").exists()

def test_yes_does_not_ask(app):
    assert launch.main(["setup-docs", "--yes"], ask=never) == 0 and read(app)["agents"][-1] == DOC

def test_without_a_terminal_nothing_is_changed(app, monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    before = both(app)
    assert launch.main(["setup-docs"]) == 2 and "setup-docs --yes" in capsys.readouterr().err and both(app) == before

def test_it_works_from_a_folder_inside_the_project(app, monkeypatch):
    monkeypatch.chdir(app / "src")
    assert setup() == 0 and read(app)["agents"][-1] == DOC

def test_a_second_time_there_is_nothing_to_do(ready, capsys):
    before = both(ready)
    assert launch.main(["setup-docs"], ask=never) == 0
    assert "already" in capsys.readouterr().out and both(ready) == before and len(backups(ready)) == 2

def test_a_project_with_only_codex_gets_a_reader_with_its_model(folder, monkeypatch):
    fill(folder, "src/a.py")
    init.create(init.propose(folder, ("codex",)))
    monkeypatch.chdir(folder)
    assert setup() == 0
    added = read(folder)["agents"][-1]
    assert (added["kind"], added["options"]) == ("codex-cli", {**DOC["options"], "model": "gpt-6.2-sol"})
    assert {agent["options"]["effort"] for agent in read(folder)["agents"][:-1]} == {"medium"}

def test_a_project_with_only_a_local_model_gets_a_reader_with_that_model(app):
    local = {"model": "qwen2.5:7b", "max_calls": 9, "timeout_s": 50}
    edit(app, "harness.yaml", lambda data: [agent.update(kind="ollama", options=dict(local)) for agent in data["agents"]])
    assert setup() == 0
    added = read(app)["agents"][-1]
    assert (added["id"], added["kind"], added["options"]) == ("doc_1", "ollama", local)

def test_a_missing_agent_is_added_to_a_policy_that_has_the_role(ready):
    edit(ready, "harness.yaml", lambda data: data["agents"].pop())
    edit(ready, "harness.policy.yaml", lambda data: data["roles"]["doc_reader"].update(net_domains=HOSTS[:1]))
    policy = both(ready)[1]
    assert setup() == 0 and read(ready)["agents"][-1] == DOC and both(ready)[1] == policy

def test_a_missing_role_is_added_for_an_agent_that_is_there(ready):
    edit(ready, "harness.policy.yaml", lambda data: data["roles"].pop("doc_reader"))
    project = both(ready)[0]
    assert setup() == 0 and read(ready, "harness.policy.yaml")["roles"]["doc_reader"] == ROLE and both(ready)[0] == project

def test_the_name_of_another_agent_is_not_taken(app, capsys):
    edit(app, "harness.yaml", lambda data: data["agents"][1].update(id="doc_1"))
    before = both(app)
    assert launch.main(["setup-docs"], ask=never) == 2 and "docs_by_hand" in capsys.readouterr().err and both(app) == before

@pytest.mark.parametrize("link", [True, False])
def test_a_policy_that_other_projects_may_use_is_not_changed(app, capsys, link):
    elsewhere = app.parent / "shared.yaml"
    (app / "harness.policy.yaml").rename(elsewhere)
    if link:
        (app / "harness.policy.yaml").symlink_to(elsewhere)
    else:
        edit(app, "harness.yaml", lambda data: data.update(policy="../shared.yaml"))
    before = elsewhere.read_bytes()
    assert launch.main(["setup-docs"], ask=never) == 2 and "docs_by_hand" in capsys.readouterr().err and elsewhere.read_bytes() == before

# ---------- lỗi ----------

def test_a_folder_without_a_project_is_told_what_to_do(folder, monkeypatch, capsys):
    monkeypatch.chdir(folder)
    assert setup() == 2 and "no_project" in capsys.readouterr().err

@pytest.mark.parametrize("args", [["setup-docs", "x"], ["setup-docs", "--yes", "--yes"], ["--yes", "setup-docs"]])
def test_wrong_options_print_the_help(app, capsys, args):
    assert launch.main(args, ask=never) == 2 and "harness setup-docs" in capsys.readouterr().err

@pytest.mark.parametrize("name", ["harness.yaml", "harness.policy.yaml"])
def test_a_change_of_the_owner_during_the_question_is_kept(app, capsys, name):
    path = app / name
    def ask():
        path.write_text(path.read_text(encoding="utf-8") + "# mine\n", encoding="utf-8")
        return True
    assert launch.main(["setup-docs"], ask=ask) == 2
    assert "config_changed" in capsys.readouterr().err and path.read_text(encoding="utf-8").endswith("# mine\n") and len(read(app)["agents"]) == 3

def test_files_that_cannot_be_loaded_again_are_put_back(app, monkeypatch):
    before = both(app)
    monkeypatch.setattr(setup_docs, "HOSTS", ("not a host",))
    assert setup() == 2 and both(app) == before

def test_a_policy_that_is_broken_is_reported(app, capsys):
    (app / "harness.policy.yaml").write_text("version: 7\n", encoding="utf-8")
    assert setup() == 2 and "error" not in capsys.readouterr().out

def test_a_drive_that_the_owner_allows_works_too(app, monkeypatch):
    for name in ("harness.yaml", "harness.policy.yaml"):
        (app / name).chmod(0o666)
    monkeypatch.setattr(trust, "keeps_permissions", lambda folder: False)
    before = both(app)
    assert launch.main(["setup-docs"], ask=never, choose=lambda: None) == 1 and both(app) == before
    assert launch.main(["setup-docs"], ask=lambda: True, choose=lambda: "once") == 0 and read(app)["agents"][-1] == DOC

def test_a_new_file_on_such_a_drive_is_accepted_too(app, monkeypatch):
    # Trên ổ như vậy, tệp vừa ghi cũng mở cho mọi tài khoản.
    write = init.write_new
    def open_to_all(path, text):
        made = write(path, text)
        path.chmod(0o666)
        return made
    monkeypatch.setattr(init, "write_new", open_to_all)
    monkeypatch.setattr(trust, "keeps_permissions", lambda folder: False)
    for name in ("harness.yaml", "harness.policy.yaml"):
        (app / name).chmod(0o666)
    assert launch.main(["setup-docs"], ask=lambda: True, choose=lambda: "once") == 0
    assert update_rules.for_session(load_project(app, "once"), {}).network is True

def test_a_broken_test_setup_does_not_stop_it(app):
    (app / "sandbox.yaml").write_text("nonsense: 1\n", encoding="utf-8")
    assert setup() == 0

# ---------- mạng trong phiên ----------

def session(folder, options=None):
    return update_rules.for_session(load_project(folder), {} if options is None else options)

def test_the_network_is_on_for_exactly_what_the_command_sets_up(ready):
    found = session(ready)
    assert found.network is True and "doc_1" not in found.without

def test_a_project_without_the_reader_stays_offline(app):
    assert session(app).network is False

def test_a_role_that_no_agent_has_turns_nothing_on(ready):
    edit(ready, "harness.yaml", lambda data: data["agents"].pop())
    found = session(ready)
    assert found.network is False and not any("--net" in note for note in found.notes)

def test_an_agent_without_its_role_turns_nothing_on(ready):
    edit(ready, "harness.policy.yaml", lambda data: data["roles"].pop("doc_reader"))
    assert session(ready).network is False

def test_a_part_of_the_sites_is_fine_too(ready):
    edit(ready, "harness.policy.yaml", lambda data: data["roles"]["doc_reader"].update(net_domains=HOSTS[:1]))
    assert session(ready).network is True

def with_net(role):
    return lambda roles: roles[role].update(actions=[*roles[role]["actions"], "net.fetch"], net_domains=HOSTS)

def more(**new):
    return lambda roles: roles["doc_reader"].update(new)

# Một dự án tải về có thể mang sẵn các tệp này: mạng không được tự bật cho thứ rộng hơn.
WIDER = {
    "another site": more(net_domains=[*HOSTS, "evil.example.com"]),
    "a pattern": more(net_domains=["*.mozilla.org"]),
    "reads files": more(actions=[*ROLE["actions"], "fs.read"], fs_read=["src/**"]),
    "runs commands": more(actions=[*ROLE["actions"], "shell.run"], shell_allow=[{"program": "pytest", "args": []}]),
    "the coder too": with_net("coder"),
    "the lead too": with_net("lead"),
}

@pytest.mark.parametrize("name", sorted(WIDER))
def test_the_network_is_never_turned_on_by_itself_for_more(ready, name):
    edit(ready, "harness.policy.yaml", lambda data: WIDER[name](data["roles"]))
    found = session(ready)
    assert found.network is False and any("--net" in note for note in found.notes)

@pytest.mark.parametrize("name, called", [("another site", False), ("the coder too", False), ("reads files", True), ("runs commands", True)])
def test_a_reader_that_can_do_nothing_offline_is_not_called(ready, name, called):
    edit(ready, "harness.policy.yaml", lambda data: WIDER[name](data["roles"]))
    assert ("doc_1" not in session(ready).without) is called

def test_the_option_of_the_owner_decides_over_all_this(ready):
    edit(ready, "harness.policy.yaml", lambda data: WIDER["another site"](data["roles"]))
    found = session(ready, {"--net": True})
    assert "doc_1" not in found.without and not any("--net" in note for note in found.notes)

def test_the_agent_that_gets_the_requests_is_never_left_out(ready):
    edit(ready, "harness.policy.yaml", lambda data: WIDER["another site"](data["roles"]))
    edit(ready, "harness.yaml", lambda data: data["new_task"].update(to="doc_1"))
    assert "doc_1" not in session(ready).without

def test_a_reader_of_local_documents_only_needs_no_word_about_it(ready):
    edit(ready, "harness.policy.yaml", lambda data: data["roles"].update(doc_reader={"actions": ["msg.send", "fs.read"], "fs_read": ["src/**"], "max_tool_calls": 5}))
    found = session(ready)
    assert found.network is False and "doc_1" not in found.without and not any("--net" in note for note in found.notes)

def test_the_notes_about_tests_are_kept(ready):
    edit(ready, "harness.policy.yaml", lambda data: WIDER["another site"](data["roles"]))
    found = session(ready)
    assert any("setup-tests" in note for note in found.notes) and found.without == ("verifier_1", "doc_1")

@pytest.mark.parametrize("wider, on", [(False, True), (True, False)])
def test_the_session_that_opens_has_the_network_only_then(ready, monkeypatch, wider, on):
    if wider:
        edit(ready, "harness.policy.yaml", lambda data: WIDER["another site"](data["roles"]))
    seen = []
    monkeypatch.setattr(main_module, "_session", lambda parsed: seen.append(parsed[1]) or 0)
    assert launch.main(["--no-tui"]) == 0
    assert seen[0].get("--net", False) is on
    assert ("doc_1" in [agent.agent_id for agent in seen[0]["project"].scenario.agents]) is on

def test_setting_up_tests_afterwards_keeps_the_reader(ready):
    session_before = session(ready)
    assert launch.main(["setup-tests"], ask=lambda: True) == 0
    assert read(ready)["agents"][-1] == DOC and session(ready).network is session_before.network is True
