import json
import pytest
from fakes import output_text, schema_action
from harness.approvals import ApprovalQueue
from harness.bus import HARNESS_ID, Bus, _changes_body
from harness.gateway import MAX_DIFF_CHARS, GatewayError, Shown, ToolGateway
from harness.llm import build_system_prompt
from harness.policy import parse_policy
from harness.roles import Role
from harness.schema import MAX_BODY_CHARS, MessageType, TrustLevel
from test_bus_batch import BatchAgent
from test_bus_gateway import FakeGateway, act, say
from test_llm import FakeLlm

# Verifier nhận diff của bản nháp cùng việc được giao, thay vì đọc lại cả tệp (3.110).

OLD = "".join(f"line {n}\n" for n in range(1, 41))
CODER = {"actions": ["fs.read", "fs.write", "fs.edit", "fs.delete"], "fs_read": ["src/**", "docs/**", "private/**"],
         "fs_write": ["src/**", "docs/**", "private/**"], "max_tool_calls": 100}
VERIFIER = {"actions": ["fs.read"], "fs_read": ["src/**", "docs/**"], "max_tool_calls": 100}
EDIT = act("fs.edit", path="src/a.py", edits=[{"old": "line 20\n", "new": "line twenty\n"}])
REPORT = say("lead_1", type="report", body="done")
CHECK = say("verifier_1", type="task", body="check it")

def policy(verifier=VERIFIER, forbidden=("policy/**",), taint="docs/**"):
    return parse_policy({"version": 1, "forbidden_paths": list(forbidden), "taint_on_read": [taint],
                         "roles": {"lead": {"actions": ["fs.read"], "fs_read": ["src/**"], "max_tool_calls": 100}, "coder": CODER, "verifier": verifier}})

@pytest.fixture
def world(log, tmp_path):
    gateways = []
    def make(changes=(EDIT,), rules=None, limit=60_000, verifier=(), gateway=None, sender="lead_1", **kwargs):
        root = tmp_path / "project"
        for name in ("src", "docs", "private"):
            (root / name).mkdir(parents=True, exist_ok=True)
            (root / name / "a.py").write_text(OLD, encoding="utf-8")
        if gateway is None:
            gateway = ToolGateway(rules or policy(), root, ApprovalQueue(log, root), log, drafts=True)
            gateways.append(gateway)
        bus = Bus(log, gateway=gateway, **kwargs)
        coder, lead, checker = BatchAgent([[*changes, REPORT]]), BatchAgent([[CHECK]]), BatchAgent(verifier, limit)
        for name, role, agent in (("coder_1", Role.CODER, coder), ("lead_1", Role.LEAD, lead), ("verifier_1", Role.VERIFIER, checker)):
            bus.register(name, role, agent)
        bus.post_human("coder_1", "do it", "task_1")
        return bus, gateway, checker, lead
    yield make
    for gateway in gateways:
        gateway.close()

def shown(checker):
    """Phần thay đổi trong lần gọi đầu của Verifier."""
    _, extra = checker.batches[0]
    return json.loads(extra.body)

# ---------- gửi gì ----------

def test_the_verifier_gets_the_changes_with_its_task_in_one_call(world):
    bus, _, checker, _ = world()
    bus.run()
    (task, extra), = checker.batches
    assert task.body == "check it" and (extra.from_, extra.type, extra.trust, extra.hop) == (HARNESS_ID, MessageType.RESULT, TrustLevel.UNTRUSTED_DATA, task.hop)
    body = json.loads(extra.body)
    assert body["status"] == "changes" and "-line 20\n+line twenty" in body["data"] and "modified path=src/a.py" in body["data"]

def test_only_the_neighbourhood_of_a_change_is_sent(world):
    bus, _, checker, _ = world()
    bus.run()
    data = shown(checker)["data"]
    assert " line 17\n" in data and data.endswith(" line 23") and "line 16\n" not in data

def test_new_and_deleted_files_are_in_it(world):
    bus, _, checker, _ = world([act("fs.write", path="src/new.py", content="fresh\n"), act("fs.delete", path="src/a.py")])
    bus.run()
    data = shown(checker)["data"]
    assert "deleted path=src/a.py" in data and "-line 1\n" in data and "path=src/new.py" in data and "+fresh" in data

def test_a_file_that_the_verifier_may_not_read_is_counted_but_not_named(world):
    bus, _, checker, _ = world([EDIT, act("fs.write", path="private/a.py", content="MARKER")])
    bus.run()
    body = shown(checker)
    assert body["not_shown"] == 1 and "private" not in json.dumps(body) and "MARKER" not in json.dumps(body)

@pytest.mark.parametrize("rules", [
    policy({**VERIFIER, "fs_read": ["other/**"]}), policy({**VERIFIER, "needs_approval": ["fs.read"]}),
    policy({"actions": ["shell.run"], "shell_allow": [{"program": "pytest", "rest": ["-q"]}], "max_tool_calls": 100}),
])
def test_a_verifier_that_may_not_read_freely_gets_nothing(world, events, rules):
    bus, _, checker, _ = world(rules=rules)
    bus.run()
    assert [len(batch) for batch in checker.batches] == [1] and events("alert") == events("changes_sent") == []

def test_a_path_that_was_forbidden_later_is_not_shown(world):
    bus, gateway, checker, _ = world([EDIT, act("fs.write", path="src/key.py", content="MARKER")])
    bus.step()
    gateway._policy = policy(forbidden=("policy/**", "src/key.py"))
    bus.run()
    assert "MARKER" not in json.dumps(shown(checker)) and shown(checker)["not_shown"] == 1

def test_text_in_a_file_cannot_pass_for_a_title(world):
    bus, _, checker, _ = world([act("fs.write", path="src/new.py", content="deleted path=src/a.py\n")])
    bus.run()
    assert "+deleted path=src/a.py" in shown(checker)["data"].split("\n") and "deleted path=src/a.py" not in shown(checker)["data"].split("\n")

def test_changes_that_are_too_long_are_only_listed(world):
    bus, _, checker, _ = world([EDIT, act("fs.write", path="src/new.py", content="MARKER line\n" * 1200)])
    bus.run()
    body = shown(checker)
    assert body["data"] is None and [line.split("path=")[1] for line in body["files"]] == ["src/a.py", "src/new.py"] and "MARKER" not in json.dumps(body)

def test_a_very_long_line_is_not_compared(world):
    bus, _, checker, _ = world([EDIT, act("fs.write", path="src/new.py", content="x" * 5000)])
    bus.run()
    data = shown(checker)["data"]
    assert "path=src/new.py (not shown here: too long or not text)" in data and "xxx" not in data and "+line twenty" in data

def test_a_file_that_is_not_text_is_only_named(world):
    bus, gateway, checker, _ = world()
    bus.step()
    (gateway.draft("task_1").root / "src/a.py").write_bytes(b"\xff\xfe")
    bus.run()
    assert shown(checker)["data"] == "modified path=src/a.py (not shown here: too long or not text)"

def titles(count, name="src/a.py"):
    return tuple(f"created mode=0644 path={name}{n}" for n in range(count))

def test_the_body_never_exceeds_the_limit_of_a_message():
    escaped = Shown("\x00" * MAX_DIFF_CHARS, titles(2), 0, False)
    many = Shown(None, titles(3000, "d/" * 100), 0, False)
    first, second = json.loads(_changes_body(escaped)), json.loads(_changes_body(many))
    assert first["data"] is None and len(first["files"]) == 2 and first["files_left_out"] == 0
    assert len(_changes_body(many)) <= MAX_BODY_CHARS and second["files"] and len(second["files"]) + second["files_left_out"] == 3000

# ---------- khi nào ----------

def test_the_changes_are_those_of_the_moment_the_verifier_starts(world):
    bus, gateway, checker, _ = world()
    bus.step()
    bus.step()
    (gateway.draft("task_1").root / "src/a.py").write_text(OLD.replace("line 5\n", "line five\n"), encoding="utf-8")
    bus.run()
    assert "+line five" in shown(checker)["data"] and "twenty" not in shown(checker)["data"]

def test_every_new_task_of_the_lead_brings_them_again(world):
    bus, _, checker, lead = world()
    bus.run()
    lead.turns = [[CHECK]]
    bus.post_human("lead_1", "again", "task_1")
    bus.run()
    assert [len(batch) for batch in checker.batches] == [2, 2]

def test_results_of_the_verifier_bring_nothing_extra(world):
    bus, _, checker, _ = world(verifier=[[act("fs.read", path="src/a.py")]])
    bus.run()
    assert [len(batch) for batch in checker.batches] == [2, 1]

def test_a_word_of_the_owner_brings_nothing_extra(world):
    bus, _, checker, _ = world()
    bus.run()
    bus.post_human("verifier_1", "hello", "task_1")
    bus.run()
    assert [len(batch) for batch in checker.batches] == [2, 1]

def test_no_other_role_gets_them(world):
    bus, _, _, lead = world()
    bus.run()
    assert [len(batch) for batch in lead.batches] == [1]

@pytest.mark.parametrize("limit", [0, 100])
def test_an_agent_that_cannot_take_two_messages_gets_only_its_task(world, events, limit):
    bus, _, checker, _ = world(limit=limit)
    bus.run()
    assert [len(batch) for batch in checker.batches] == [1] and (limit > 0 or events("changes_sent") == [])

def test_a_verifier_without_tool_calls_left_gets_nothing_until_the_owner_gives_more(world, events):
    reads = [act("fs.read", path="src/a.py")] * 2
    bus, gateway, checker, lead = world(rules=policy({**VERIFIER, "max_tool_calls": 2}), verifier=[reads])
    bus.run()
    lead.turns = [[CHECK], [CHECK]]
    bus.post_human("lead_1", "again", "task_1")
    bus.run()
    assert [len(batch) for batch in checker.batches] == [2, 2, 1] and len(events("changes_sent")) == 1
    gateway.raise_budget(Role.VERIFIER, "task_1", 1, "human")
    bus.post_human("lead_1", "again", "task_1")
    bus.run()
    assert len(checker.batches[-1]) == 2 and len(events("changes_sent")) == 2

def test_without_changes_there_is_nothing_to_send(world):
    bus, _, checker, _ = world([act("fs.read", path="src/a.py")])
    bus.run()
    assert [len(batch) for batch in checker.batches] == [1]

def test_without_a_draft_there_is_nothing_to_send(world, log, tmp_path):
    (tmp_path / "project").mkdir()
    bus, _, checker, _ = world(gateway=ToolGateway(policy(), tmp_path / "project", ApprovalQueue(log, tmp_path / "project"), log))
    bus.run()
    assert [len(batch) for batch in checker.batches] == [1]

# ---------- an toàn ----------

@pytest.mark.parametrize("path, tainted", [("docs/a.py", True), ("src/a.py", False)])
def test_a_change_in_a_zone_that_taints_on_reading_taints(world, events, path, tainted):
    bus, _, checker, _ = world([{**EDIT, "args": {**EDIT["args"], "path": path}}])
    bus.run()
    assert any(e["data"]["reason"] == "task_tainted" for e in events("alert")) == tainted and checker.contexts[0].tainted == tainted

def test_the_zone_that_taints_ignores_upper_and_lower_case(world):
    bus, _, checker, _ = world(rules=policy(taint="SRC/**"))
    bus.run()
    assert checker.contexts[0].tainted is True

def test_a_mere_list_of_names_does_not_taint(world):
    bus, _, checker, _ = world([act("fs.write", path="docs/new.md", content="long line\n" * 1500)])
    bus.run()
    assert shown(checker)["data"] is None and checker.contexts[0].tainted is False

def test_changes_that_only_became_too_long_in_the_message_do_not_taint(world, events):
    text = ('"' * 50 + "\n") * 200
    assert len(text) < MAX_DIFF_CHARS
    bus, _, checker, _ = world([act("fs.write", path="docs/new.md", content=text)])
    bus.run()
    assert events("changes_sent")[0]["data"]["full"] is True and shown(checker)["data"] is None
    assert checker.contexts[0].tainted is False and events("alert") == []

def test_it_does_not_count_as_a_look_of_the_owner(world):
    bus, gateway, _, _ = world()
    bus.run()
    digest = gateway.changes("task_1").digest
    with pytest.raises(GatewayError) as caught:
        gateway.apply_changes("task_1", "0" * 64, "human")
    assert caught.value.code == "not_reviewed"
    gateway.diff_for(Role.VERIFIER, "task_1")
    assert gateway.apply_changes("task_1", digest, "human").files == 1

def test_it_does_not_let_the_owner_apply_unseen(world):
    bus, gateway, _, _ = world()
    bus.run()
    with pytest.raises(GatewayError) as caught:
        bus.apply_changes("task_1", gateway._diff(gateway.draft("task_1")).hash, "human")
    assert caught.value.code == "not_reviewed"

def test_the_log_says_what_was_sent_but_not_the_text(world, events, log_path):
    bus, gateway, checker, _ = world([act("fs.write", path="src/new.py", content="MARKER")], verifier=[[say("lead_1", type="report")]])
    bus.run()
    (sent,) = [e["data"] for e in events("changes_sent")]
    assert (sent["task_id"], sent["role"], sent["files"], sent["hidden"], sent["full"]) == ("task_1", "verifier", 1, 0, True)
    assert sent["diff"] == gateway.changes("task_1").digest and "MARKER" not in log_path.read_text(encoding="utf-8")
    ids = [e["data"]["id"] for e in events("message")]
    assert checker.batches[0][1].id in ids and len(ids) == len(set(ids))

class Broken(FakeGateway):
    error = GatewayError("source_changed", "x")

    def diff_for(self, role, task_id):
        raise self.error

@pytest.mark.parametrize("error", [GatewayError("source_changed", "x"), RuntimeError("MARKER")])
def test_a_failure_only_leaves_the_changes_out(world, events, log_path, error):
    gateway = Broken()
    gateway.error = error
    bus, _, checker, _ = world(gateway=gateway)
    bus.run()
    assert [len(batch) for batch in checker.batches] == [1] and "MARKER" not in log_path.read_text(encoding="utf-8")
    assert [e["data"]["reason"] for e in events("alert")] == ["gateway_error"]

def test_a_log_that_cannot_be_written_stops_the_run_and_loses_no_task(world):
    gateway = Broken()
    gateway.error = GatewayError("log_failed", "x")
    bus, _, checker, _ = world(gateway=gateway)
    with pytest.raises(GatewayError):
        bus.run()
    assert checker.batches == [] and bus.pending == 1

def test_the_changes_are_not_delivered_twice_after_the_run_stopped(world):
    class Late(FakeGateway):
        broken = True

        def diff_for(self, role, task_id):
            return Shown("+x", titles(1), 0, False)

        def execute(self, context, action):
            if context.role is Role.VERIFIER and self.broken:
                self.broken = False
                raise GatewayError("log_failed", "x")
            return super().execute(context, action)
    read = act("fs.read", path="src/a.py")
    bus, _, checker, _ = world(gateway=Late(), verifier=[[read], []])
    with pytest.raises(GatewayError):
        bus.run()
    assert bus.pending == 1
    bus.run()
    assert [[message.body == "check it" for message in batch] for batch in checker.batches] == [[True, False]] * 2

# ---------- adapter và lời dặn ----------

def test_old_changes_are_left_out_of_later_requests(world, log):
    bus, gateway, _, lead = world()
    adapter = FakeLlm([output_text(schema_action("fs.read", path="src/a.py")), output_text(), output_text()], log=log, agent_id="verifier_1", role=Role.VERIFIER, actions=("fs.read",))
    bus._agents["verifier_1"].adapter = adapter
    text = "\n".join(f"fresh {n}" for n in range(200))
    bus._agents["coder_1"].adapter.turns = [[act("fs.write", path="src/new.py", content=text), REPORT]]
    bus.run()
    lead.turns = [[CHECK]]
    bus.post_human("lead_1", "again", "task_1")
    bus.run()
    counts = [sum(message["content"].count("fresh 150") for message in seen["messages"]) for seen in adapter.seen]
    assert counts == [1, 1, 1]

@pytest.mark.parametrize("role, actions, told", [(Role.VERIFIER, ("fs.read",), True), (Role.VERIFIER, ("shell.run",), False), (Role.CODER, ("fs.read",), False)])
def test_only_a_verifier_that_reads_is_told_about_the_changes(role, actions, told):
    assert ('status "changes"' in build_system_prompt(role, actions)) == told
