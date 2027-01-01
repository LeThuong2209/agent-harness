"""`fs.search` (3.119): tìm từ trong mọi tệp mà role được đọc, trả về tệp, số dòng và dòng khớp."""

import json
import os
import pytest
import yaml
from harness import gateway as gateway_module, update_rules
from harness.approvals import ApprovalQueue
from harness.bus import HUMAN_ID, _meta_valid, _result_body
from harness.gateway import GatewayError, Status, ToolGateway, ToolResult
from harness.llm import build_system_prompt
from harness.policy import PolicyError, load_policy, parse_policy
from harness.policy_engine import AgentStatus, EngineContext, Rule, Verdict
from harness.project import load_project
from harness.roles import Role
from harness.schema import AgentAction
from harness.search import MAX_FOUND, listing, look
from harness.style import Activity
from test_ask_to_read import READ_A, app, ask, asked, lead_policy, outcome, run as command, waiting
from test_init import folder
from test_launch import home
from test_policy_engine import deny, expect, policy, run, ws
from test_threat_model import act, make_world
from test_setup_tests import docker

# ---------- một tệp ----------

CODE = "import os\n\ndef floor(value):\n    return value\n\ndef use(value):\n    return floor(value) + floors\n"

def test_the_lines_with_the_word_and_their_numbers():
    found = look("src/a.py", CODE, ["floor"])
    assert (found.path, found.lines, found.more) == ("src/a.py", ((3, "def floor(value):"), (7, "return floor(value) + floors")), 0)

@pytest.mark.parametrize("terms", [["zebra"], ["ceil", "zebra"]])
def test_a_file_without_the_words_gives_nothing(terms):
    assert look("src/a.py", CODE, terms) is None

def test_letters_and_spaces_are_forgiving():
    assert [line for line, _ in look("a.txt", "Làm  TRÒN xuống\n", ["làm tròn"]).lines] == [1]

def test_a_line_with_two_words_is_given_once():
    assert look("src/a.py", CODE, ["def", "floor", "value"]).lines[0] == (3, "def floor(value):")
    assert [line for line, _ in look("src/a.py", CODE, ["def", "floor"]).lines] == [3, 6, 7]

def test_only_some_lines_of_a_file_are_given_and_the_rest_is_counted():
    found = look("a.txt", "word\n" * 100, ["word"])
    assert len(found.lines) == 8 and found.more == 92

def test_the_definition_is_among_the_lines_that_are_given():
    text = "x = floor(1)\n" * 50 + "def floor(value):\n    return value\n"
    assert (51, "def floor(value):") in look("a.py", text, ["floor"]).lines

def test_a_long_line_is_cut_around_the_word():
    (line, text), = look("a.txt", "x" * 5000 + " needle " + "y" * 5000, ["needle"]).lines
    assert line == 1 and "needle" in text and len(text) <= 180

def test_a_file_whose_name_has_the_word_is_found_too():
    found = look("src/gateway.py", "x = 1\n", ["Gateway"])
    assert (found.path, found.lines) == ("src/gateway.py", ())

# ---------- danh sách ----------

def test_the_list_has_files_and_lines():
    out = listing([look("src/a.py", CODE, ["floor"])], 4, 0)
    assert out == "1 of 4 files have these words:\nsrc/a.py\n 3 def floor(value):\n 7 return floor(value) + floors\n"

def test_the_best_file_comes_first():
    found = [look("a.py", "x = floors\n", ["floor"]), look("b.py", "x = floor\n", ["floor"]), look("z.py", CODE, ["floor"])]
    out = listing(found, 3, 0)
    assert out.index("z.py") < out.index("b.py") < out.index("a.py")

def test_nothing_found_is_said():
    assert listing([], 4, 0) == "None of the 4 files have these words.\n"

def test_what_was_not_searched_is_said():
    assert "(3 files were not searched" in listing([], 4, 3) and "not searched" not in listing([], 4, 0)
    assert "too many files" in listing([], 4, 0, cut=True)

def test_the_list_has_an_upper_limit_and_counts_what_is_left():
    found = [look(f"src/{n:04}.py", "word = 1  # " + "x" * 300 + "\n", ["word"]) for n in range(500)]
    out = listing(found, 500, 0)
    shown = out.count("\nsrc/")
    assert len(out) <= MAX_FOUND + 200 and shown > 10 and f"({500 - shown} more files have them" in out

def test_more_lines_are_counted():
    assert " (92 more lines)\n" in listing([look("a.txt", "word\n" * 100, ["word"])], 1, 0)

# ---------- schema và quyền ----------

@pytest.mark.parametrize("args, rule", [({}, Rule.BAD_ARGS), ({"find": []}, Rule.BAD_ARGS), ({"find": "a"}, Rule.BAD_ARGS), ({"find": ["a"], "path": "x"}, Rule.BAD_ARGS), ({"find": ["x" * 81]}, Rule.BAD_ARGS)])
def test_the_arguments_are_checked(run, args, rule):
    deny(run("fs.search", args), rule)

def test_a_role_with_the_permission_may_search(run):
    expect(run("fs.search", {"find": ["floor"]}), Verdict.ALLOW, Rule.ALLOWED)

def test_a_role_without_the_permission_may_not(run):
    deny(run("fs.search", {"find": ["floor"]}, role=Role.VERIFIER), Rule.ROLE_NOT_GRANTED)

def test_searching_needs_the_permission_to_read():
    data = {"version": 1, "forbidden_paths": ["policy/**"], "roles": {"lead": {"actions": ["fs.search"], "max_tool_calls": 1}}}
    with pytest.raises(PolicyError, match="requires the `fs.read` action"):
        parse_policy(data)

# ---------- Gateway ----------

ROLE = {"actions": ["fs.read", "fs.search", "fs.write"], "fs_read": ["src/**", "docs/**"], "fs_write": ["src/**"], "max_tool_calls": 20}

@pytest.fixture
def world(log, tmp_path):
    made = []
    root = tmp_path / "project"
    for name, text in {"src/a.py": CODE, "src/deep/b.py": "x = floor\n", "src/c.txt": "nothing\n", "docs/a.md": "floor in docs\n", "other/a.py": "floor OTHER\n",
                       "src/locked/key.py": "floor LOCKED\n", "src/.hidden": "floor HIDDEN\n", "src/node_modules/x.js": "floor MODULE\n", ".git/config": "floor GIT\n"}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    (tmp_path / "outside.py").write_text("floor OUTSIDE\n", encoding="utf-8")
    def make(role=ROLE, drafts=True):
        rules = parse_policy({"version": 1, "forbidden_paths": ["policy/**", "src/locked/**"], "taint_on_read": ["docs/**"], "roles": {"coder": role}})
        made.append(ToolGateway(rules, root, ApprovalQueue(log, root), log, drafts=drafts))
        return made[-1]
    make.root = root
    yield make
    for gateway in made:
        gateway.close()

CONTEXT = EngineContext(agent_id="coder_1", role=Role.CODER, task_id="task_1", status=AgentStatus.ACTIVE, tainted=False, tool_calls_used=0)

def find(gateway, *terms):
    return gateway.execute(CONTEXT, AgentAction("fs.search", {"find": list(terms)}))

NO_DOCS = {**ROLE, "fs_read": ["src/**"]}

@pytest.mark.parametrize("drafts", [True, False])
def test_every_readable_file_is_searched(world, drafts):
    result = find(world(NO_DOCS, drafts), "floor")
    assert result.status is Status.EXECUTED and result.data.startswith("2 of 3 files have these words:\nsrc/a.py\n 3 def floor(value):\n")
    assert "src/deep/b.py\n 1 x = floor\n" in result.data and result.meta == {"excerpts": True, "files": 3}
    assert (result.trust, result.taints) == ("untrusted_data", False)

def test_nothing_outside_the_reading_zone_shows_up(world):
    unwanted = ("OTHER", "LOCKED", "HIDDEN", "MODULE", "GIT", "OUTSIDE", "docs")
    assert not any(word in find(world(NO_DOCS), "floor").data for word in unwanted)
    (world.root / "src/link.py").symlink_to(world.root.parent / "outside.py")
    (world.root / "src/folder").symlink_to(world.root / "other")
    os.link(world.root.parent / "outside.py", world.root / "src/hard.py")
    data = find(world(NO_DOCS, drafts=False), "floor").data
    assert data.startswith("2 of 3 files") and not any(word in data for word in unwanted)

def test_a_found_file_that_taints_taints_the_task(world):
    assert find(world(), "floor").taints is True

def test_a_file_that_taints_but_does_not_match_does_not(world):
    assert find(world(), "return").taints is False

def test_changes_in_the_draft_are_found(world):
    gateway = world(NO_DOCS)
    gateway.execute(CONTEXT, AgentAction("fs.write", {"path": "src/new.py", "content": "brand_new = 1\n"}))
    assert "src/new.py\n 1 brand_new = 1\n" in find(gateway, "brand_new").data and not (world.root / "src/new.py").exists()

def test_files_that_are_not_text_or_too_long_are_counted(world):
    (world.root / "src/bad.py").write_bytes(b"floor \xff\xfe")
    (world.root / "src/long.py").write_text("floor\n" + "x" * 1_100_000, encoding="utf-8")
    data = find(world(NO_DOCS), "floor").data
    assert "(2 files were not searched" in data and "bad.py" not in data and "long.py" not in data

@pytest.mark.parametrize("name", ["src/a\nsrc/fake.py", "src/floor\x1b[2J.py", 'src/"floor".py'])
def test_a_strange_name_never_reaches_the_agent(world, name):
    (world.root / name).parent.mkdir(exist_ok=True)
    (world.root / name).write_text("floor STRANGE\n", encoding="utf-8")
    data = find(world(NO_DOCS, drafts=False), "floor").data
    assert "STRANGE" not in data and "(1 file was not searched" in data

def test_there_is_a_limit_on_how_much_is_read(world, monkeypatch):
    monkeypatch.setattr(gateway_module, "_MAX_SEARCH_BYTES", len(CODE) + 5)
    assert find(world(NO_DOCS), "floor").data.startswith("1 of 1 file has these words:")

def test_there_is_a_limit_on_how_many_files_are_looked_at(world, monkeypatch):
    gateway = world(NO_DOCS, drafts=False)
    monkeypatch.setattr(gateway_module, "_MAX_WALK", 3)
    assert "too many files" in find(gateway, "floor").data

def test_a_search_is_one_tool_call_and_one_entry_in_the_log(world, events, log_path):
    gateway = world({**NO_DOCS, "max_tool_calls": 1})
    find(gateway, "floor", "MARKER_WORD")
    (entry,) = events("executed")
    assert (entry["data"]["action"], entry["data"]["files"], entry["data"]["matched"]) == ("fs.search", 3, 2)
    assert find(gateway, "floor").status is Status.PAUSED and "MARKER_WORD" not in log_path.read_text(encoding="utf-8")

def test_a_log_that_fails_gives_nothing_away_and_is_not_called_a_lost_change(world, log, monkeypatch):
    gateway, append = world(NO_DOCS), log.append
    def fail(name, data):
        if name == "executed":
            raise OSError
        return append(name, data)
    monkeypatch.setattr(log, "append", fail)
    with pytest.raises(GatewayError) as caught:
        find(gateway, "floor")
    assert caught.value.code == "log_failed"

def test_searching_changes_nothing(world):
    gateway = world(NO_DOCS)
    find(gateway, "floor")
    assert gateway.unapplied() == ()

# ---------- Bus ----------

def result(data="x", **meta):
    return ToolResult(Status.EXECUTED, Rule.ALLOWED, "act_001", data, "untrusted_data", meta=meta)

@pytest.mark.parametrize("meta, valid", [
    ({"excerpts": True, "files": 0}, True), ({"excerpts": False, "files": 1}, False), ({"excerpts": True, "files": -1}, False), ({"excerpts": True, "files": True}, False), ({"excerpts": True, "files": 1, "x": 1}, False),
])
def test_the_bus_checks_the_result(meta, valid):
    assert _meta_valid(result(**meta)) is valid

def test_the_agent_gets_the_list():
    body = json.loads(_result_body(result("list", excerpts=True, files=3)))
    assert (body["data"], body["excerpts"], body["files"], body["truncated"]) == ("list", True, 3, False)

# ---------- Lead xin phép ----------

SEARCH = act("fs.search", find=["old", "new"])

def searching(**lead):
    return lead_policy(actions=["msg.send", "task.report", "fs.read", "fs.search"], **lead)

def test_a_lead_that_must_ask_to_read_must_ask_to_search(ask):
    world = ask([SEARCH], policy=searching())
    assert waiting(world) == ["act_001"] and outcome(world) == [] and world.gateway.request("act_001").for_question is True

def test_one_answer_covers_reading_and_searching(ask):
    world = ask([SEARCH, READ_A], policy=searching())
    world.bus.approve("act_001", HUMAN_ID)
    world.bus.run()
    assert waiting(world) == [] and [status for status, _ in outcome(world)] == ["executed", "executed"]

def test_a_lead_that_reads_freely_searches_freely(ask):
    world = ask([SEARCH], policy=searching(needs_approval=[]))
    assert waiting(world) == [] and [status for status, _ in outcome(world)] == ["executed"]

def test_the_window_shows_that_all_files_are_searched(ask):
    (one,) = asked(ask([SEARCH, READ_A], policy=searching()))
    assert "all files it may read, for the words: old, new" in one[4] and READ_A["args"]["path"] in one[4]

# ---------- lời dặn và màn hình ----------

def test_the_agent_is_told_how_to_search():
    text = build_system_prompt(Role.CODER, ("fs.read", "fs.search"))
    assert 'args_json of fs.search: {"find": [' in text and "do not know which file" in text
    assert "do not know which file" not in build_system_prompt(Role.CODER, ("fs.read",))

def test_the_lead_is_told_that_searching_needs_permission_too():
    assert "fs.read or fs.search" in build_system_prompt(Role.LEAD, ("fs.read", "fs.search"), asks=("fs.read",))
    assert "fs.search" not in build_system_prompt(Role.LEAD, ("fs.read",), asks=("fs.read",))

def test_the_screen_says_what_was_searched():
    said = []
    Activity(said.append).action("coder_1", AgentAction("fs.search", {"find": ["floor", "two words"]}), result())
    assert said == ["* coder_1 searched for floor 'two words'"]

# ---------- cấu hình ----------

def actions(folder):
    roles = load_policy(folder / "harness.policy.yaml").roles
    return {role.value for role, granted in roles.items() if "fs.search" in granted.actions}

@pytest.fixture
def older(app):
    """Dự án sinh ra trước 3.119."""
    path = app / "harness.policy.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    for role in data["roles"].values():
        role["actions"] = [name for name in role["actions"] if name != "fs.search"]
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return app

def test_a_new_project_may_search(app):
    assert actions(app) == {"coder", "lead"}

def test_an_older_project_gets_it_with_update_rules(older, capsys):
    assert command("update-rules") == 0 and actions(older) == {"coder", "lead"}
    assert "fs.search" in capsys.readouterr().out and command("update-rules", None) == 0

def test_an_older_project_may_say_no(older):
    before = (older / "harness.policy.yaml").read_bytes()
    assert command("update-rules", False) == 1 and (older / "harness.policy.yaml").read_bytes() == before

def test_a_role_that_may_not_read_is_left_alone(older):
    path = older / "harness.policy.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["roles"]["lead"].update(actions=["msg.send", "task.report"], fs_read=[])
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert command("update-rules") == 0 and actions(older) == {"coder"}

def test_a_policy_kept_elsewhere_is_left_alone(older):
    path, shared = older / "harness.policy.yaml", older.parent / "shared.yaml"
    path.rename(shared)
    path.symlink_to(shared)
    before = shared.read_bytes()
    command("update-rules")
    assert shared.read_bytes() == before and path.is_symlink()

@pytest.mark.parametrize("old, told", [(True, True), (False, False)])
def test_opening_an_older_project_mentions_it(request, old, told):
    notes = " ".join(update_rules.for_session(load_project(request.getfixturevalue("older" if old else "app")), {}).notes)
    assert ("search all files at once" in notes) is told

@pytest.mark.parametrize("name", ["default", "dev-review", "team"])
def test_the_sample_policies_let_coder_and_lead_search(name):
    roles = load_policy(f"policy/{name}.yaml").roles
    assert {role for role, granted in roles.items() if "fs.search" in granted.actions} == {Role.CODER, Role.LEAD}
