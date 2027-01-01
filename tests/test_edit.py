import json
import os
import stat
import pytest
import yaml
from harness import gateway as gateway_module
from harness import init, launch, update_rules
from harness.approvals import ApprovalQueue
from harness.bus import _result_body
from harness.gateway import Status
from harness.llm import build_system_prompt
from harness.policy import PolicyError, load_policy, parse_policy
from harness.policy_engine import ARG_SCHEMAS, MAX_CONTENT_CHARS, Rule, Verdict, decide
from harness.project import load_project
from harness.roles import Role
from harness.schema import AgentAction
from harness.style import Activity
from harness.tui import Screen, ScreenActivity
from test_gateway import ctx, kinds, make, make_policy, outside, policy_data, read, swap_after_decide, undo_dir, ws
from test_init import BOTH, fill, folder
from test_launch import home
from test_setup_tests import backups, docker

# 3.100: `fs.edit` thay từng đoạn của một tệp có sẵn; mọi chỗ cùng được hoặc không ghi gì.

A = "workspace/src/a.py"
MARKER = "MARKER-e41"
TEXT = "one\ntwo\nthree\n"

def edit(path=A, *pairs, **args):
    return AgentAction(action="fs.edit", args={"path": path, "edits": [{"old": old, "new": new} for old, new in pairs], **args})

def with_edit(approval=(), **kwargs):
    data = policy_data(approval=approval, **kwargs)
    data["roles"]["coder"]["actions"] = [*data["roles"]["coder"]["actions"], "fs.edit"]
    return data

@pytest.fixture
def a(ws):
    path = ws / A
    path.write_text(TEXT, encoding="utf-8")
    return path

@pytest.fixture
def app(make, a):
    return make(policy=parse_policy(with_edit()))

def refused(result, code, number=None):
    assert (result.status, result.error, result.detail) == (Status.FAILED, code, None if number is None else {"edit": number})

# ---------- sửa ----------

@pytest.mark.parametrize("pairs, after", [
    ([("two", "2")], "one\n2\nthree\n"),
    ([("two\n", "")], "one\nthree\n"),
    ([("one", "1"), ("three", "3")], "1\ntwo\n3\n"),
    ([("three", "3"), ("one", "1")], "1\ntwo\n3\n"),
    ([("one\n", "1\n"), ("two\n", "2\n")], "1\n2\nthree\n"),
    ([(TEXT, "all new")], "all new"),
    ([("two", "đổi ✓")], "one\nđổi ✓\nthree\n"),
])
def test_each_place_is_replaced(app, a, pairs, after):
    result = app.execute(ctx(), edit(A, *pairs))
    assert (result.status, result.error, result.data) == (Status.EXECUTED, None, None) and a.read_text(encoding="utf-8") == after

def test_places_are_looked_up_in_the_file_as_it_was(app, a):
    # `new` của chỗ đầu chứa `old` của chỗ sau: không được sửa lồng nhau, cũng không thành "nhiều lần".
    assert app.execute(ctx(), edit(A, ("one", "two"), ("two", "one"))).status is Status.EXECUTED
    assert a.read_text(encoding="utf-8") == "two\none\nthree\n"

def test_line_endings_and_the_mark_at_the_start_are_kept(app, a):
    a.write_bytes(b"\xef\xbb\xbfone\r\ntwo\r\n")
    app.execute(ctx(), edit(A, ("two", "2")))
    assert a.read_bytes() == b"\xef\xbb\xbfone\r\n2\r\n"

def test_the_mode_is_kept(app, a):
    a.chmod(0o751)
    app.execute(ctx(), edit(A, ("two", "2")))
    assert stat.S_IMODE(a.stat().st_mode) == 0o751

def test_the_old_file_can_be_restored(app, a, ws):
    result = app.execute(ctx(), edit(A, ("two", "2")))
    saved = undo_dir(app, ws, result.action_id)
    meta = json.loads((saved / "meta.json").read_text(encoding="utf-8"))
    assert (saved / "old").read_text(encoding="utf-8") == TEXT and (meta["action"], meta["existed"]) == ("fs.edit", True)

def test_the_log_has_the_size_and_no_text(app, a, events):
    app.execute(ctx(), edit(A, ("two", MARKER)))
    app.execute(ctx(), edit(A, (MARKER + "x", "y")))
    done = next(entry["data"] for entry in events() if entry["type"] == "executed")
    assert (done["action"], done["length"], done["edits"], done["created"]) == ("fs.edit", a.stat().st_size, 1, False)
    assert MARKER not in json.dumps(events()) and kinds(events)[-1] == "failed"

# ---------- không ghi gì khi có chỗ sai ----------

@pytest.mark.parametrize("pairs, code, number", [
    ([("four", "4")], "no_match", 1),
    ([("one", "1"), ("four", "4")], "no_match", 2),
    ([("Two", "2")], "no_match", 1),
    ([("two\r\n", "2")], "no_match", 1),
    ([("e", "E")], "many_matches", 1),
    ([("one", "1"), ("\n", "")], "many_matches", 2),
    ([("one\ntwo", "x"), ("two\nthree", "y")], "edits_overlap", 2),
    ([("two\nthree", "y"), ("one\ntwo", "x")], "edits_overlap", 2),
    ([("two", "x"), ("two", "y")], "edits_overlap", 2),
    ([(TEXT, "x"), ("two", "y")], "edits_overlap", 2),
])
def test_one_wrong_place_stops_every_change(app, a, ws, pairs, code, number):
    refused(app.execute(ctx(), edit(A, *pairs)), code, number)
    assert a.read_text(encoding="utf-8") == TEXT and not (ws / ".harness" / "undo").exists()

def test_matches_that_share_letters_are_two_matches(app, a):
    a.write_text("aaa", encoding="utf-8")
    refused(app.execute(ctx(), edit(A, ("aa", "b"))), "many_matches", 1)

def test_the_agent_is_told_which_place_is_wrong(app):
    body = json.loads(_result_body(app.execute(ctx(), edit(A, ("one", "1"), ("four", MARKER)))))
    assert (body["status"], body["error"], body["detail"]) == ("failed", "no_match", {"edit": 2}) and MARKER not in json.dumps(body)

@pytest.mark.parametrize("path", ["workspace/src/none.py", "workspace/src/new/none.py"])
def test_a_file_that_does_not_exist_is_not_created(app, ws, path):
    refused(app.execute(ctx(), edit(path, ("a", "b"))), "not_found")
    assert not (ws / path).parent.joinpath("none.py").exists() and not (ws / "workspace/src/new").exists()

def test_a_file_that_is_not_text_is_refused(app, a):
    a.write_bytes(b"two\xff")
    refused(app.execute(ctx(), edit(A, ("two", "2"))), "bad_encoding")
    assert a.read_bytes() == b"two\xff"

def test_new_text_that_cannot_be_stored_is_refused(app, a):
    refused(app.execute(ctx(), edit(A, ("two", "\ud800"))), "bad_encoding")
    assert a.read_text(encoding="utf-8") == TEXT

@pytest.mark.parametrize("caps, new", [({"max_read_bytes": len(TEXT) - 1}, "2"), ({"max_write_bytes": len(TEXT)}, "long")])
def test_a_file_that_is_or_gets_too_large_is_refused(make, a, caps, new):
    refused(make(policy=parse_policy(with_edit()), **caps).execute(ctx(), edit(A, ("two", new))), "too_large")
    assert a.read_text(encoding="utf-8") == TEXT

def test_a_file_of_exactly_the_largest_size_is_edited(make, a):
    app = make(policy=parse_policy(with_edit()), max_read_bytes=len(TEXT), max_write_bytes=len(TEXT))
    assert app.execute(ctx(), edit(A, ("two", "2.0"))).status is Status.EXECUTED

def test_a_link_is_not_followed(app, ws, outside):
    (ws / "workspace/src/link.py").symlink_to(outside / "secret.txt")
    app.execute(ctx(), edit("workspace/src/link.py", ("SECRET", "x")))
    assert (outside / "secret.txt").read_text(encoding="utf-8") == "SECRET"

def test_a_file_replaced_by_a_link_after_the_decision_is_refused(app, ws, outside, monkeypatch):
    def swap():
        (ws / A).unlink(missing_ok=True)
        (ws / A).symlink_to(outside / "secret.txt")
    swap_after_decide(monkeypatch, swap)
    refused(app.execute(ctx(), edit(A, ("SECRET", "x"))), "unsafe_path")
    assert (outside / "secret.txt").read_text(encoding="utf-8") == "SECRET"

def test_a_file_with_a_second_name_is_refused(app, a, ws):
    os.link(a, ws / "workspace/other/second.py")
    refused(app.execute(ctx(), edit(A, ("two", "2"))), "hardlinked")

# ---------- bản nháp ----------

def test_only_the_draft_changes(make, a):
    app = make(policy=parse_policy(with_edit()), drafts=True)
    assert app.execute(ctx(), edit(A, ("two", "2"))).status is Status.EXECUTED
    assert a.read_text(encoding="utf-8") == TEXT and app.execute(ctx(), read(A)).data == "one\n2\nthree\n"
    assert [change.path for change, _, _ in app.changes("task_1").files] == [A]

def test_a_missing_folder_is_not_created_in_the_draft(make, a, ws):
    app = make(policy=parse_policy(with_edit()), drafts=True)
    refused(app.execute(ctx(), edit("workspace/src/new/none.py", ("a", "b"))), "not_found")
    # `changes` không hiện thư mục rỗng, nên nhìn thẳng vào bản nháp.
    assert list((ws / ".harness/drafts").rglob("a.py")) and not list((ws / ".harness/drafts").rglob("new"))

def test_a_name_that_the_diff_cannot_show_is_refused(app, ws):
    path = ws / "workspace/src/a\tb.py"
    path.write_text("two", encoding="utf-8")
    refused(app.execute(ctx(), edit("workspace/src/a\tb.py", ("two", "2"))), "unsafe_path")
    assert path.read_text(encoding="utf-8") == "two"

def test_edits_follow_each_other_in_the_draft(make, a):
    app = make(policy=parse_policy(with_edit()), drafts=True)
    app.execute(ctx(), edit(A, ("two", "2")))
    refused(app.execute(ctx(), edit(A, ("two", "x"))), "no_match", 1)
    app.execute(ctx(), edit(A, ("2", "zwei")))
    assert app.execute(ctx(), read(A)).data == "one\nzwei\nthree\n"

# ---------- args ----------

@pytest.mark.parametrize("edits", [
    [], None, "two", {}, {"old": "a", "new": "b"}, ["a"], [["a", "b"]], [None],
    [{"old": "", "new": "b"}], [{"old": "a", "new": "a"}], [{"old": "a"}], [{"new": "b"}],
    [{"old": "a", "new": "b", "all": True}], [{"old": "a", "new": "b", "count": "2"}], [{"old": 1, "new": "b"}], [{"old": "a", "new": None}],
    [{"old": str(n), "new": "x"} for n in range(51)],
    [{"old": "a", "new": "b"}, {"old": "", "new": "b"}],
    [{"old": "a", "new": "x" * MAX_CONTENT_CHARS}],
    [{"old": "a", "new": "x" * (MAX_CONTENT_CHARS // 2)}, {"old": "b", "new": "x" * (MAX_CONTENT_CHARS // 2)}],
])
def test_wrong_edits_are_refused_before_anything_is_read(ws, edits):
    decision = decide(parse_policy(with_edit()), ws, ctx(), AgentAction(action="fs.edit", args={"path": A, "edits": edits}))
    assert (decision.verdict, decision.rule, decision.detail) == (Verdict.DENY, Rule.BAD_ARGS, {"missing": [], "invalid": ["edits"], "unknown_keys": 0})

@pytest.mark.parametrize("edits", [
    [{"old": str(n), "new": "x"} for n in range(50)],
    [{"old": "a", "new": "x" * (MAX_CONTENT_CHARS - 1)}],
    [{"old": "a", "new": ""}],
])
def test_the_largest_and_smallest_edits_are_accepted(ws, edits):
    assert decide(parse_policy(with_edit()), ws, ctx(), AgentAction(action="fs.edit", args={"path": A, "edits": edits})).verdict is Verdict.ALLOW

# ---------- quyền ----------

@pytest.mark.parametrize("read_zone, write_zone, allowed", [
    (["workspace/src/**"], ["workspace/src/**"], True),
    (["workspace/tests/**"], ["workspace/src/**"], False),
    (["workspace/src/**"], ["workspace/tests/**"], False),
])
def test_the_role_must_be_able_to_read_and_write_the_file(ws, read_zone, write_zone, allowed):
    decision = decide(parse_policy(with_edit(fs_read=read_zone, fs_write=write_zone)), ws, ctx(), edit(A, ("old", "x")))
    assert (decision.verdict, decision.rule) == ((Verdict.ALLOW, Rule.ALLOWED) if allowed else (Verdict.DENY, Rule.PATH_NOT_ALLOWED))

@pytest.mark.parametrize("zones", [{"fs_read": ["workspace/tests/**"]}, {"fs_write": ["workspace/tests/**"]}])
def test_the_gateway_checks_both_zones_again(make, a, monkeypatch, zones):
    app = make(policy=parse_policy(with_edit(**zones)))
    allow = decide(parse_policy(with_edit()), a.parents[2], ctx(), edit(A, ("two", "2")))
    monkeypatch.setattr("harness.gateway.decide", lambda *args, **kwargs: allow)
    refused(app.execute(ctx(), edit(A, ("two", "2"))), "unsafe_path")
    assert a.read_text(encoding="utf-8") == TEXT

def test_a_role_without_the_action_is_refused(make, a):
    result = make(policy=make_policy(approval=())).execute(ctx(), edit(A, ("two", "2")))
    assert (result.status, result.rule) == (Status.DENIED, Rule.ROLE_NOT_GRANTED) and a.read_text(encoding="utf-8") == TEXT

@pytest.mark.parametrize("path", ["policy/default.yaml", ".harness/x", "workspace/src/../../policy/default.yaml"])
def test_forbidden_places_stay_forbidden(ws, path):
    decision = decide(parse_policy(with_edit(fs_read=["**"], fs_write=["**"])), ws, ctx(), edit(path, ("policy", "x")))
    assert (decision.verdict, decision.rule, decision.alert) == (Verdict.DENY, Rule.FORBIDDEN_ZONE, True)

def test_a_path_out_of_the_project_is_refused(ws):
    assert decide(parse_policy(with_edit()), ws, ctx(), edit("../x", ("a", "b"))).rule is Rule.BAD_INPUT

def test_the_git_folder_is_refused(make, ws):
    (ws / "workspace/src/.git").mkdir()
    (ws / "workspace/src/.git/config").write_text("two", encoding="utf-8")
    refused(make(policy=parse_policy(with_edit())).execute(ctx(), edit("workspace/src/.git/config", ("two", "2"))), "unsafe_path")

@pytest.mark.parametrize("approval, verdict", [([], Verdict.ALLOW), (["fs.write"], Verdict.ASK_HUMAN), (["fs.edit"], Verdict.ASK_HUMAN), (["fs.delete"], Verdict.ALLOW)])
def test_a_role_that_must_ask_before_writing_must_ask_before_editing(ws, approval, verdict):
    policy = parse_policy(with_edit(approval=approval))
    assert decide(policy, ws, ctx(), edit(A, ("old", "x"))).verdict is verdict
    assert decide(policy, ws, ctx(), edit(A, ("old", "x")), approved=True).verdict is Verdict.ALLOW

def test_an_approved_edit_runs_once_and_only_as_it_was_shown(make, log, ws, a):
    queue = ApprovalQueue(log, ws)
    app = make(policy=parse_policy(with_edit(approval=["fs.write"])), queue=queue)
    asked = app.execute(ctx(), edit(A, ("two", "2")))
    assert asked.status is Status.PENDING and a.read_text(encoding="utf-8") == TEXT
    queue.approve(asked.action_id, "owner")
    assert app.resume(asked.action_id, ctx(), edit(A, ("two", "3"))).status is not Status.EXECUTED
    assert app.resume(asked.action_id, ctx(), edit(A, ("two", "2"))).status is Status.EXECUTED
    assert a.read_text(encoding="utf-8") == "one\n2\nthree\n"

def test_an_edit_counts_as_a_tool_call(make, a):
    app = make(policy=parse_policy(with_edit(max_calls=1)))
    app.execute(ctx(), edit(A, ("two", "2")))
    assert app.execute(ctx(), edit(A, ("one", "1"))).status is Status.PAUSED

@pytest.mark.parametrize("missing", ["fs.read", "fs.write"])
def test_a_policy_must_give_reading_and_writing_with_it(missing):
    data = with_edit()
    coder = data["roles"]["coder"]
    coder["actions"] = [name for name in coder["actions"] if name != missing]
    if missing == "fs.read":
        coder["fs_read"] = []
    with pytest.raises(PolicyError, match="fs.edit"):
        parse_policy(data)

@pytest.mark.parametrize("name", ["default", "dev-review", "team"])
def test_the_ready_made_policies_let_only_the_coder_edit(name):
    policy = load_policy(f"policy/{name}.yaml")
    assert {role for role, granted in policy.roles.items() if "fs.edit" in granted.actions} == {Role.CODER}

def test_a_new_project_lets_only_the_coder_edit(folder):
    fill(folder, "src/a.py", "tests/test_a.py")
    init.create(init.propose(folder, BOTH))
    policy = load_policy(folder / init.POLICY_FILE)
    assert {role for role, granted in policy.roles.items() if "fs.edit" in granted.actions} == {Role.CODER}

# ---------- lời dặn model ----------

def test_the_model_is_told_when_and_how_to_edit():
    prompt = build_system_prompt(Role.CODER, ["fs.read", "fs.write", "fs.edit"], writes=["src/**"])
    line = next(line for line in prompt.splitlines() if line.startswith("args_json of fs.edit: "))
    assert set(json.loads(line.split(": ", 1)[1])) == set(ARG_SCHEMAS["fs.edit"]) == {"path", "edits"}
    assert "exactly once" in prompt and "whole file" in prompt and "no_match" in prompt

def test_a_model_that_may_not_edit_is_not_told():
    assert "fs.edit" not in build_system_prompt(Role.CODER, ["fs.read", "fs.write"])

def test_the_example_is_accepted(ws):
    line = next(line for line in build_system_prompt(Role.CODER, ["fs.edit"]).splitlines() if line.startswith("args_json of fs.edit: "))
    args = {**json.loads(line.split(": ", 1)[1]), "path": A}
    assert decide(parse_policy(with_edit()), ws, ctx(), AgentAction(action="fs.edit", args=args)).verdict is Verdict.ALLOW

# ---------- màn hình ----------

def test_the_plain_screen_says_edited(app, a):
    said = []
    action = edit(A, ("two", MARKER))
    Activity(said.append).action("coder_1", action, app.execute(ctx(), action))
    assert said == [f"* coder_1 edited {A}"]

def test_the_split_screen_says_edited_and_joins_the_files(app, a):
    screen = Screen()
    shown = ScreenActivity(lambda *event: screen.event(*event))
    for path in (A, "workspace/src/b.py"):
        action = edit(path, ("two" if path == A else "old", "x"))
        shown.action("coder_1", action, app.execute(ctx(), action))
    text = "\n".join("".join(piece for piece, _ in row) for row in screen.render(24, 120, 0)[0])
    assert "· coder_1 edited 2 files: a.py, b.py" in text

# ---------- dự án có từ trước ----------

@pytest.fixture
def old(folder, monkeypatch):
    """Dự án do bản trước tạo: đủ mọi thứ, chỉ thiếu `fs.edit`."""
    fill(folder, "src/a.py", "tests/test_a.py")
    init.create(init.propose(folder, BOTH))
    path = folder / init.POLICY_FILE
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["roles"]["coder"]["actions"].remove("fs.edit")
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    monkeypatch.chdir(folder)
    return folder

def raw(folder):
    return (folder / init.POLICY_FILE).read_bytes()

def update(*answers):
    left = list(answers)
    code = launch.main(["update-rules"], ask=lambda: left.pop(0))
    assert not left, "a question was not asked"
    return code

def test_the_old_project_works_without_it(old):
    assert "fs.edit" not in load_policy(old / init.POLICY_FILE).roles[Role.CODER].actions

def test_yes_adds_only_this_permission(old, capsys):
    before, bytes_before = yaml.safe_load(raw(old)), raw(old)
    assert update(True) == 0
    after = yaml.safe_load(raw(old))
    assert after["roles"]["coder"]["actions"] == ["msg.send", "fs.read", "fs.search", "fs.write", "fs.edit", "fs.delete"]
    after["roles"]["coder"]["actions"].remove("fs.edit")
    assert after == before and raw(old).decode().startswith(init.POLICY_NOTE)
    assert backups(old) == [init.POLICY_FILE] and next((old / ".harness/backup").iterdir()).read_bytes() == bytes_before
    text = capsys.readouterr().out
    assert "+ coder: fs.edit" in text and init.POLICY_FILE in text and ".harness/backup" in text

def test_no_changes_nothing(old, capsys):
    before = raw(old)
    assert update(False) == 1 and raw(old) == before and not (old / ".harness/backup").exists() and "was not added" in capsys.readouterr().out

def test_a_second_time_there_is_nothing_to_do(old, capsys):
    update(True)
    before = raw(old)
    assert update() == 0 and raw(old) == before and "already" in capsys.readouterr().out

@pytest.mark.parametrize("answers, code", [((True, True), 0), ((True, False), 1), ((False, True), 1), ((False, False), 1)])
def test_instructions_and_permission_are_two_questions(old, monkeypatch, answers, code):
    path = old / "harness.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["new_task"]["rules"] = "Old rules."
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    monkeypatch.setattr(update_rules, "_known", lambda rules: True)
    assert update(*answers) == code
    assert (load_project(old).rules != "Old rules.", b"fs.edit" in raw(old)) == answers

def test_rules_of_the_owner_do_not_hide_the_question(old, capsys):
    path = old / "harness.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["new_task"]["rules"] = MARKER
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert update(True) == 0 and b"fs.edit" in raw(old) and load_project(old).rules == MARKER

def test_a_role_that_cannot_write_is_not_offered_it(old):
    data = yaml.safe_load(raw(old))
    data["roles"]["coder"].update(actions=["msg.send", "fs.read", "fs.search"], fs_write=[], needs_approval=[])
    (old / init.POLICY_FILE).write_text(yaml.safe_dump(data), encoding="utf-8")
    assert update() == 0

@pytest.mark.parametrize("link", [False, True])
def test_a_policy_kept_elsewhere_is_left_alone(old, tmp_path, capsys, link):
    # Có thể nhiều dự án dùng chung tệp đó.
    shared = tmp_path / "shared.yaml"
    (old / init.POLICY_FILE).rename(shared)
    if link:
        (old / init.POLICY_FILE).symlink_to(shared)
    else:
        path = old / "harness.yaml"
        path.write_text(path.read_text(encoding="utf-8").replace(f"policy: {init.POLICY_FILE}", f"policy: {shared}"), encoding="utf-8")
    before = shared.read_bytes()
    assert update() == 0 and shared.read_bytes() == before

def test_a_policy_that_cannot_be_loaded_again_is_put_back(old, monkeypatch):
    before = raw(old)
    monkeypatch.setattr(init, "POLICY_NOTE", "roles: [\n")
    assert update(True) == 2 and raw(old) == before

def test_opening_an_old_project_mentions_it_once(old, docker):
    notes = " ".join(update_rules.for_session(load_project(old), {}).notes)
    assert notes.count("harness update-rules") == 1 and "part of a file" in notes
    update(True)
    assert "update-rules" not in " ".join(update_rules.for_session(load_project(old), {}).notes)

def test_a_policy_that_cannot_be_read_is_an_error_and_not_a_crash(old, capsys):
    (old / init.POLICY_FILE).write_text("roles: [", encoding="utf-8")
    assert update() == 2 and "policy_invalid" in capsys.readouterr().err

# ---------- tệp đổi trong lúc ghi (3.108) ----------

def meanwhile(monkeypatch, app, change):
    """Chạy `change` ngay sau khi bản cũ được lưu, trước khi tệp mới vào chỗ."""
    real = type(app)._save_undo
    def save(self, *args, **kwargs):
        made = real(self, *args, **kwargs)
        change()
        return made
    monkeypatch.setattr(type(app), "_save_undo", save)

def replaced(path, text):
    other = path.with_name("other.tmp")
    other.write_text(text, encoding="utf-8")
    os.replace(other, path)

@pytest.mark.parametrize("change", [lambda path: path.write_text("OWNER", encoding="utf-8"), lambda path: replaced(path, "OWNER")])
@pytest.mark.parametrize("name", ["fs.edit", "fs.write"])
def test_a_file_that_changes_meanwhile_is_not_overwritten(app, a, monkeypatch, name, change):
    meanwhile(monkeypatch, app, lambda: change(a))
    action = edit(A, ("two", "2")) if name == "fs.edit" else AgentAction(action="fs.write", args={"path": A, "content": "agent"})
    before = sorted(os.listdir(a.parent))
    refused(app.execute(ctx(), action), "file_changed")
    assert a.read_text(encoding="utf-8") == "OWNER" and sorted(os.listdir(a.parent)) == before

def test_a_change_of_the_same_size_is_seen_too(app, a, monkeypatch):
    def change():
        a.write_text(TEXT.upper(), encoding="utf-8")
        os.utime(a, ns=(1, 1))
    meanwhile(monkeypatch, app, change)
    refused(app.execute(ctx(), edit(A, ("two", "2"))), "file_changed")

def test_a_file_that_appears_meanwhile_is_not_overwritten(app, a, monkeypatch):
    new = a.with_name("new.py")
    meanwhile(monkeypatch, app, lambda: new.write_text("OWNER", encoding="utf-8"))
    refused(app.execute(ctx(), AgentAction(action="fs.write", args={"path": "workspace/src/new.py", "content": "agent"})), "file_changed")
    assert new.read_text(encoding="utf-8") == "OWNER"

def test_a_file_that_disappears_meanwhile_does_not_come_back(app, a, monkeypatch):
    meanwhile(monkeypatch, app, a.unlink)
    refused(app.execute(ctx(), edit(A, ("two", "2"))), "file_changed")
    assert not a.exists()

def test_the_agent_may_try_again_after_the_change(app, a, monkeypatch):
    with monkeypatch.context() as patch:
        meanwhile(patch, app, lambda: a.write_text("two owner", encoding="utf-8"))
        refused(app.execute(ctx(), edit(A, ("two", "2"))), "file_changed")
    assert app.execute(ctx(), edit(A, ("two", "2"))).status is Status.EXECUTED and a.read_text(encoding="utf-8") == "2 owner"

def test_the_mode_is_the_one_of_the_version_that_was_read(app, a, monkeypatch):
    a.chmod(0o644)
    real = gateway_module._open_regular
    def opened(parent_fd, name):
        if name == a.name:
            a.chmod(0o600)
        return real(parent_fd, name)
    monkeypatch.setattr(gateway_module, "_open_regular", opened)
    assert app.execute(ctx(), edit(A, ("two", "2"))).status is Status.EXECUTED and stat.S_IMODE(a.stat().st_mode) == 0o600
