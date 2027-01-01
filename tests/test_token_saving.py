import json
import pytest
from fakes import output_text, schema_action, schema_message
from harness.adapter import AgentContext
from harness.approvals import ApprovalQueue
from harness.bus import HARNESS_ID, Bus, _result_body
from harness.claude_cli import ClaudeCliAdapter
from harness.gateway import GatewayError, Status, ToolGateway, ToolResult
from harness.llm import build_system_prompt, parse_model_output
from harness.mock import MockAgent
from harness.policy import parse_policy
from harness.policy_engine import EngineContext, Rule, Verdict, decide
from harness.roles import Role
from harness.schema import AgentAction, Message, MessageType, TrustLevel
from test_bus_batch import BatchAgent
from test_bus_gateway import FakeGateway, act, executed, say
from test_llm import FakeLlm

# Bớt token (3.109). Bus: bản sửa và báo cáo trong cùng một câu trả lời thì không gọi lại agent chỉ để nó báo cáo.
# Adapter: chữ của tệp đã đọc hay đã ghi không gửi lại ở các lượt sau; agent cần thì đọc lại.

EDIT = act("fs.edit", path="a.py", edits=[{"old": "1", "new": "2"}])
WRITE = act("fs.write", path="b.py", content="x")
DELETE = act("fs.delete", path="c.py")
REPORT = say("lead_1", type="report", body="done")

def refused(**kwargs):
    return ToolResult(Status.DENIED, Rule.PATH_NOT_ALLOWED, "gw_1", **kwargs)

def failed():
    return ToolResult(Status.FAILED, Rule.ALLOWED, "gw_1", error="no_match", detail={"edit": 1})

@pytest.fixture
def world(log):
    def make(turns, results=None, lead=(), gateway=None, **kwargs):
        gateway = gateway or FakeGateway(results)
        bus = Bus(log, gateway=gateway, **kwargs)
        coder, other = BatchAgent(turns), BatchAgent(lead)
        bus.register("coder_1", Role.CODER, coder)
        bus.register("lead_1", Role.LEAD, other)
        bus.post_human("coder_1", "do it", "task_1")
        return bus, coder, other, gateway
    return make

def bodies(batch):
    return [json.loads(message.body) for message in batch]

# ---------- Bus: báo cáo đi cùng bản sửa ----------

@pytest.mark.parametrize("reply", [[EDIT, REPORT], [REPORT, EDIT], [EDIT, WRITE, REPORT], [DELETE, REPORT]])
def test_a_report_sent_with_changes_that_work_costs_no_second_call(world, reply):
    bus, coder, lead, gateway = world([reply])
    bus.run()
    assert len(coder.batches) == 1 and len(gateway.calls) == len(reply) - 1
    assert [message.body for batch in lead.batches for message in batch] == ["done"]

def test_the_changes_run_before_the_report_is_sent(world, events):
    seen = []
    class Watching(FakeGateway):
        def execute(self, context, action):
            seen.append([e["data"]["from"] for e in events("message")])
            return super().execute(context, action)
    bus, _, lead, _ = world([[REPORT, EDIT]], gateway=Watching())
    bus.run()
    assert seen == [["human"]] and len(lead.batches) == 1

@pytest.mark.parametrize("bad", [refused(), failed(), ToolResult(Status.STUBBED, Rule.ALLOWED, "gw_1")])
@pytest.mark.parametrize("place", [0, 1])
def test_a_change_that_does_not_work_keeps_the_report_back(world, events, bad, place):
    results = [executed(), executed()]
    results[place] = bad
    bus, coder, lead, _ = world([[EDIT, WRITE, REPORT]], results)
    bus.run()
    assert lead.batches == [] and len(coder.batches) == 2
    first, second, note = bodies(coder.batches[1])
    assert [first["status"], second["status"]][place] == bad.status.value and note["status"] == "not_sent"
    assert [(e["data"]["agent"], e["data"]["count"]) for e in events("alert") if e["data"]["reason"] == "message_not_sent"] == [("coder_1", 1)]

def test_the_text_of_a_report_that_was_kept_back_is_not_in_the_log(world, log_path):
    bus, _, _, _ = world([[EDIT, say("lead_1", type="report", body="MARKER")]], [failed()])
    bus.run()
    assert "MARKER" not in log_path.read_text(encoding="utf-8")

def test_the_agent_can_report_after_it_repaired_the_change(world):
    bus, coder, lead, _ = world([[EDIT, REPORT], [EDIT, REPORT]], [failed(), executed()])
    bus.run()
    assert len(coder.batches) == 2 and len(lead.batches) == 1

def test_a_gateway_error_keeps_the_report_back_and_tells_the_agent(world):
    bus, coder, lead, _ = world([[EDIT, REPORT]], [GatewayError("bad_context", "x")])
    bus.run()
    assert lead.batches == [] and [body["status"] for body in bodies(coder.batches[1])] == ["not_sent"]

def test_an_error_of_the_log_still_stops_the_run_and_the_next_turn_is_normal(world):
    bus, coder, lead, _ = world([[EDIT, REPORT], [act("fs.read", path="a.py")]], [GatewayError("log_failed", "x"), executed()])
    with pytest.raises(GatewayError):
        bus.run()
    assert lead.batches == [] and bus.pending == 1
    bus.run()
    assert [len(batch) for batch in coder.batches] == [1, 1, 1] and bodies(coder.batches[2])[0]["status"] == "executed"

@pytest.mark.parametrize("other", [act("fs.read", path="a.py"), act("shell.run", command=["pytest"])])
def test_a_reply_with_another_action_is_handled_as_before(world, other):
    bus, coder, lead, _ = world([[EDIT, other, REPORT]])
    bus.run()
    assert len(coder.batches[1]) == 2 and len(lead.batches) == 1

def test_changes_without_a_message_are_handled_as_before(world):
    bus, coder, _, _ = world([[EDIT, WRITE]])
    bus.run()
    assert [body["status"] for body in bodies(coder.batches[1])] == ["executed", "executed"]

@pytest.mark.parametrize("message", [say("nobody"), say("coder_1"), say("lead_1", type="control")])
def test_a_message_that_reaches_nobody_does_not_leave_the_work_hanging(world, message):
    bus, coder, lead, _ = world([[EDIT, message]])
    bus.run()
    assert lead.batches == [] and [body["status"] for body in bodies(coder.batches[1])] == ["executed", "not_sent"]

def test_every_message_of_the_reply_is_sent(world):
    bus, coder, lead, _ = world([[EDIT, REPORT, say("lead_1", body="second")]])
    bus.run()
    assert [message.body for batch in lead.batches for message in batch] == ["done", "second"] and len(coder.batches) == 1

LOST = say("nobody", body="lost")

@pytest.mark.parametrize("reply, places", [
    ([EDIT, REPORT, LOST], [2]), ([EDIT, LOST, REPORT], [1]), ([say("lead_1", type="control"), EDIT, REPORT, LOST], [1, 3]),
])
def test_the_agent_is_told_which_messages_did_not_arrive(world, events, reply, places):
    bus, coder, lead, _ = world([reply])
    bus.run()
    assert [message.body for batch in lead.batches for message in batch] == ["done"] and len(coder.batches) == 2
    result, note = bodies(coder.batches[1])
    assert result["status"] == "executed" and (note["status"], note["messages"]) == ("not_sent", places) and "do not send them again" in note["note"]
    assert [e["data"]["count"] for e in events("alert") if e["data"]["reason"] == "message_not_sent"] == [len(places)]

def test_the_note_names_no_places_when_nothing_was_sent(world):
    bus, coder, _, _ = world([[EDIT, LOST, LOST]])
    bus.run()
    assert sorted(bodies(coder.batches[1])[1]) == ["note", "status"]

def test_the_agent_is_told_that_the_owner_got_a_message_when_its_report_was_kept_back(world):
    bus, coder, _, _ = world([[EDIT, say("human", body="why"), REPORT]], [failed()])
    bus.run()
    assert bodies(coder.batches[1])[1]["messages"] == [2]

def test_an_answer_to_the_owner_does_not_hide_a_lost_message(world):
    bus, coder, lead, _ = world([[EDIT, say("human", type="report", body="changed"), LOST], [REPORT]])
    bus.run()
    assert bus.take_replies() == [("task_1", "coder_1", "changed")] and len(coder.batches) == 2 and len(lead.batches) == 1
    assert bus.task_state("task_1") == "awaiting_merge"

def test_the_note_and_the_log_do_not_repeat_a_lost_message(world, log_path):
    bus, coder, _, _ = world([[EDIT, REPORT, say("nobody_MARKER", body="MARKER")]])
    bus.run()
    assert "MARKER" not in coder.batches[1][1].body and "MARKER" not in log_path.read_text(encoding="utf-8")

def test_the_owner_gets_an_answer_that_came_with_changes(world):
    bus, coder, _, _ = world([[EDIT, say("human", type="report", body="changed")]])
    bus.run()
    assert bus.take_replies() == [("task_1", "coder_1", "changed")] and len(coder.batches) == 1
    assert bus.task_state("task_1") == "awaiting_merge"

def test_an_item_of_an_unknown_kind_is_still_reported(world, events):
    bus, _, lead, _ = world([[EDIT, REPORT, {"kind": "other"}]])
    bus.run()
    assert len(lead.batches) == 1 and len(events("alert")) == 1

class SlowGateway(FakeGateway):
    """Mỗi thao tác làm đồng hồ chạy thêm 100 giây."""
    now = 0.0

    def execute(self, context, action, cancel=None):
        self.now += 100
        return super().execute(context, action)

@pytest.mark.parametrize("changes", [[EDIT], [EDIT, WRITE]])
def test_a_task_that_runs_out_of_time_during_the_changes_sends_nothing_until_it_goes_on(world, changes):
    gateway = SlowGateway()
    bus, coder, lead, _ = world([[*changes, say("human", type="report"), REPORT]], gateway=gateway, clock=lambda: gateway.now, task_time_limit=50)
    bus.run()
    assert bus.task_state("task_1") == "paused_time" and len(gateway.calls) == 1
    assert (bus.take_replies(), lead.batches, len(coder.batches)) == ([], [], 1)
    bus.extend_task("task_1", 1000, "human")
    bus.run()
    assert [body["status"] for body in bodies(coder.batches[1])] == ["executed", "not_sent"]

def test_the_note_counts_as_a_hop(world):
    bus, coder, _, _ = world([[EDIT, REPORT]], [GatewayError("bad_context", "x")], max_hop=0)
    bus.run()
    assert bus.pause_reasons("task_1") == ("hop",) and len(coder.batches) == 1

def test_the_owner_hears_the_agent_at_once_when_a_change_waits_or_fails(world, events):
    note = say("human", type="report", body="why I ask")
    bus, coder, lead, _ = world([[EDIT, note, REPORT]], [failed()])
    bus.run()
    assert bus.take_replies() == [("task_1", "coder_1", "why I ask")] and lead.batches == []
    assert [body["status"] for body in bodies(coder.batches[1])] == ["failed", "not_sent"]
    assert [e["data"]["count"] for e in events("alert") if e["data"]["reason"] == "message_not_sent"] == [1]

def test_no_note_when_only_the_owner_was_written_to(world):
    bus, coder, _, _ = world([[EDIT, say("human", type="report")]], [failed()])
    bus.run()
    assert [body["status"] for body in bodies(coder.batches[1])] == ["failed"]

def test_changes_that_taint_still_taint_the_task(world):
    bus, _, _, gateway = world([[EDIT, REPORT]], [executed(taints=True)])
    bus.run()
    assert gateway.tainted == ["task_1"]

def test_an_empty_tool_budget_stops_the_task_and_keeps_the_report_back(world):
    paused = ToolResult(Status.PAUSED, Rule.BUDGET, None, error="budget", budget=(5, 5))
    bus, coder, lead, _ = world([[EDIT, REPORT]], [paused])
    bus.run()
    assert bus.task_state("task_1") == "paused_budget" and lead.batches == [] and len(coder.batches) == 1

def test_a_task_that_was_killed_during_the_changes_sends_no_report(world):
    bus, coder, lead, gateway = world([[EDIT, WRITE, REPORT]])
    run = gateway.execute
    def kill(context, action, **kwargs):
        bus.kill_task("task_1")
        return run(context, action)
    gateway.execute = kill
    bus.run()
    assert lead.batches == [] and len(coder.batches) == 1

def test_without_a_gateway_nothing_changes(log):
    bus = Bus(log)
    lead = MockAgent([])
    bus.register("coder_1", Role.CODER, MockAgent([[EDIT, REPORT]]))
    bus.register("lead_1", Role.LEAD, lead)
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert len(lead.received) == 1

POLICY = {
    "version": 1,
    "forbidden_paths": ["policy/**", ".git/**"],
    "taint_on_read": [],
    "roles": {
        "lead": {"actions": ["fs.read", "task.report"], "fs_read": ["src/**"], "max_tool_calls": 100},
        "coder": {"actions": ["fs.read", "fs.write", "fs.edit", "fs.delete"], "needs_approval": ["fs.delete"], "fs_read": ["src/**"], "fs_write": ["src/**"], "max_tool_calls": 100},
    },
}

@pytest.fixture
def real(log, tmp_path, world):
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "src/a.py").write_text("one\n", encoding="utf-8")
    policy = parse_policy(POLICY)
    gateway = ToolGateway(policy, root, ApprovalQueue(log, root), log)
    def make(turns):
        return (*world(turns, gateway=gateway), root)
    return make

def test_the_real_gateway_writes_then_the_report_goes_out(real):
    edit = act("fs.edit", path="src/a.py", edits=[{"old": "one", "new": "two"}])
    bus, coder, lead, _, root = real([[edit, REPORT]])
    bus.run()
    assert (root / "src/a.py").read_text(encoding="utf-8") == "two\n" and len(coder.batches) == len(lead.batches) == 1

def test_a_change_that_waits_for_the_owner_keeps_the_report_back_until_the_agent_knows(real):
    bus, coder, lead, _, root = real([[act("fs.delete", path="src/a.py"), REPORT], [REPORT]])
    bus.run()
    assert bus.task_state("task_1") == "waiting_approval" and lead.batches == [] and len(coder.batches) == 1
    bus.approve(bus.pending_approvals()[0], "human")
    bus.run()
    assert not (root / "src/a.py").exists() and len(lead.batches) == 1
    assert sorted(body["status"] for body in bodies(coder.batches[1])) == ["executed", "not_sent"]

# ---------- adapter: lịch sử không chép lại tệp ----------

BIG = "MARKER line of a file\n" * 100
ACTIONS = ("fs.read", "fs.write", "fs.edit", "net.fetch", "shell.run")
CTX = AgentContext(agent_id="coder_1", role=Role.CODER, task_id="task_1")

def incoming(body, number=2, from_=HARNESS_ID, type_=MessageType.RESULT, trust=TrustLevel.UNTRUSTED_DATA, task="task_1"):
    return Message(id=f"msg_{number:03d}", from_=from_, to="coder_1", type=type_, trust=trust, body=body, refs=(), task_id=task, hop=1)

def read(text=BIG):
    meta = {"offset": 0, "total_chars": len(text), "sha256": "a" * 64}
    return incoming(_result_body(ToolResult(Status.EXECUTED, Rule.ALLOWED, "gw_1", data=text, trust="untrusted_data", meta=meta)))

def done(status=Status.EXECUTED):
    return incoming(_result_body(ToolResult(status, Rule.ALLOWED, "gw_2")), trust=TrustLevel.AGENT)

def order(body="next", from_="lead_1", task="task_1"):
    return incoming(body, from_=from_, type_=MessageType.TASK, trust=TrustLevel.AGENT, task=task)

ASK = output_text(schema_action("fs.read", path="src/a.py"))
EDITED = output_text(schema_action("fs.edit", path="src/a.py", edits=[{"old": "a", "new": BIG}]))
SPOKEN = output_text(schema_message("lead_1", "report", "it is ready"))

@pytest.fixture
def talk(log):
    """Đưa lần lượt các tin vào adapter, trả về lời nhắc của lần gọi cuối, trừ tin mới."""
    def run(steps, **kwargs):
        adapter = FakeLlm([reply for _, reply in steps], log=log, actions=ACTIONS, **kwargs)
        for messages, _ in steps:
            adapter.receive_many(messages if isinstance(messages, list) else [messages], CTX)
        return adapter.seen[-1]["messages"][:-1]
    return run

def text(messages):
    return "\n".join(message["content"] for message in messages)

@pytest.mark.parametrize("sender", ["lead_1", "human"])
def test_a_new_request_does_not_carry_the_files_that_were_read_before(talk, sender):
    earlier = text(talk([(order(), ASK), (read(), SPOKEN), (order(from_=sender), output_text())]))
    assert "MARKER" not in earlier and "left out" in earlier

def test_what_was_said_and_which_files_were_read_stays(talk):
    earlier = text(talk([(order("first request"), ASK), (read(), SPOKEN), (order(), output_text())]))
    assert "first request" in earlier and "it is ready" in earlier and "src/a.py" in earlier and "a" * 64 in earlier

def test_the_file_is_there_in_full_the_first_time(log):
    adapter = FakeLlm(log=log, actions=ACTIONS)
    adapter.receive(read(), CTX)
    assert adapter.seen[0]["messages"][-1]["content"].count("MARKER") == 100

def test_files_stay_while_the_agent_is_still_gathering(talk):
    more = output_text(schema_action("fs.read", path="src/b.py"))
    assert text(talk([(order(), ASK), (read(), more), (read("other"), output_text())])).count("MARKER") == 100

def test_files_are_left_out_once_every_change_worked(talk):
    earlier = text(talk([(order(), ASK), (read(), EDITED), ([done(), done()], output_text())]))
    assert "MARKER" not in earlier and "left out" in earlier

@pytest.mark.parametrize("status", [Status.FAILED, Status.DENIED, Status.STUBBED])
def test_files_and_edits_stay_when_a_change_did_not_work(talk, status):
    earlier = text(talk([(order(), ASK), (read(), EDITED), ([done(), done(status)], output_text())]))
    assert earlier.count("MARKER") == 200

def test_files_stay_when_a_note_says_that_the_report_was_not_sent(talk):
    note = incoming('{"status":"not_sent"}', trust=TrustLevel.AGENT)
    assert "MARKER" in text(talk([(order(), ASK), (read(), EDITED), ([done(), note], output_text())]))

def test_files_stay_when_the_last_reply_was_refused(talk, log):
    adapter = FakeLlm([ASK, "not json", output_text()], log=log, actions=ACTIONS)
    adapter.receive(order(), CTX)
    with pytest.raises(ValueError):
        adapter.receive(read(), CTX)
    adapter.receive(incoming('{"status":"reply_refused"}', trust=TrustLevel.AGENT), CTX)
    assert "MARKER" in text(adapter.seen[-1]["messages"][:-1])

@pytest.mark.parametrize("action, args", [("fs.write", {"content": BIG}), ("fs.edit", {"edits": [{"old": "a", "new": BIG}]})])
def test_text_that_the_agent_wrote_is_left_out_and_the_path_stays(talk, action, args):
    reply = output_text(schema_action(action, path="src/a.py", **args), schema_message("lead_1", "report", "ready"))
    earlier = talk([(order(), reply), (order(), output_text())])
    first, second = parse_model_output(earlier[1]["content"])
    assert first["args"] == {"path": "src/a.py", "left_out": True} and first["action"] == action and second["body"] == "ready"

@pytest.mark.parametrize("action", ["fs.write", "fs.edit"])
def test_a_model_that_copies_the_shortened_form_writes_nothing(action, tmp_path):
    context = EngineContext(agent_id="coder_1", role=Role.CODER, task_id="task_1", tainted=False, agents={"coder_1": Role.CODER})
    decision = decide(parse_policy(POLICY), tmp_path, context, AgentAction(action, {"path": "src/a.py", "left_out": True}))
    assert (decision.verdict, decision.rule) == (Verdict.DENY, Rule.BAD_ARGS)

def test_short_texts_stay_as_they_are(talk):
    reply = output_text(schema_action("fs.write", path="src/a.py", content="tiny"))
    earlier = talk([(order(), reply), (read("small file"), output_text()), (order(), output_text())])
    assert earlier[1]["content"] == reply and "small file" in earlier[2]["content"]

def test_a_reply_without_long_texts_stays_letter_by_letter(talk):
    assert talk([(order(), '{ "outputs" :[] }'), (order(), output_text())])[1]["content"] == '{ "outputs" :[] }'

def test_a_file_that_came_with_a_refused_reply_is_left_out_later_too(log):
    adapter = FakeLlm([ASK, "not json", output_text()], log=log, actions=ACTIONS)
    adapter.receive(order(), CTX)
    with pytest.raises(ValueError):
        adapter.receive(read(), CTX)
    adapter.receive(order(), CTX)
    assert "MARKER" not in text(adapter.seen[-1]["messages"])

def test_the_output_of_a_command_stays_because_it_cannot_be_read_again(talk):
    ran = incoming(_result_body(ToolResult(Status.EXECUTED, Rule.ALLOWED, "gw_1", data=BIG, trust="untrusted_data")))
    assert "MARKER" in text(talk([(order(), ASK), (ran, SPOKEN), (order(), output_text())]))

def test_the_excerpts_of_a_page_are_left_out_too(talk):
    meta = {"total_chars": 9000, "sha256": "a" * 64, "excerpts": True}
    found = incoming(_result_body(ToolResult(Status.EXECUTED, Rule.ALLOWED, "gw_1", data=BIG, trust="untrusted_data", meta=meta)))
    content = text(talk([(order(), ASK), (found, SPOKEN), (order(), output_text())]))
    assert "MARKER" not in content and "left out" in content

def test_a_message_of_an_agent_that_looks_like_a_result_is_not_touched(talk):
    assert "MARKER" in text(talk([(order(read().body), SPOKEN), (order(), output_text())]))

@pytest.mark.parametrize("body", ["[]", "null", "not json " + "x" * 900, '{"next_offset": null, "data": 5}', "[" * 100_000])
def test_a_result_in_another_form_does_not_break_the_call(talk, body):
    assert talk([(incoming(body), SPOKEN), (order(), output_text())])

def test_the_shortened_result_is_still_marked_as_untrusted(talk):
    content = talk([(order(), ASK), (read(), SPOKEN), (order(), output_text())])[2]["content"]
    assert content.index("BEGIN-UNTRUSTED-") < content.index("left out") < content.index("END-UNTRUSTED-") and "trust=untrusted_data" in content

def test_another_task_keeps_its_files(log):
    adapter = FakeLlm([ASK, ASK, output_text()], log=log, actions=ACTIONS)
    other = AgentContext(agent_id="coder_1", role=Role.CODER, task_id="task_2")
    adapter.receive(read(), CTX)
    adapter.receive(order(task="task_2"), other)
    adapter.receive(read("next"), CTX)
    assert "MARKER" in text(adapter.seen[-1]["messages"][:-1])

def test_the_prompt_stays_flat_over_many_requests(log):
    adapter = FakeLlm([ASK, SPOKEN] * 6, log=log, actions=ACTIONS)
    for _ in range(6):
        adapter.receive(order(), CTX)
        adapter.receive(read(), CTX)
    assert text(adapter.seen[-1]["messages"]).count("MARKER") == 100

# ---------- lời dặn ----------

PEERS = (("lead_1", Role.LEAD),)

def test_an_agent_that_changes_files_is_told_to_report_in_the_same_reply():
    assert "in that same reply" in build_system_prompt(Role.CODER, ("fs.read", "fs.edit"), PEERS)

@pytest.mark.parametrize("actions, peers", [(("fs.read",), PEERS), (("fs.read", "fs.edit"), ())])
def test_the_advice_about_reports_needs_changes_and_somebody_to_tell(actions, peers):
    assert "in that same reply" not in build_system_prompt(Role.CODER, actions, peers)

@pytest.mark.parametrize("actions, told", [(("fs.read",), True), (("net.fetch",), True), (("shell.run",), False), ((), False)])
def test_an_agent_that_reads_is_told_that_old_texts_are_left_out(actions, told):
    assert ("read it again" in build_system_prompt(Role.VERIFIER, actions, PEERS)) == told

# ---------- chữ có dấu trong lịch sử ----------

def answer(body):
    line = {"type": "result", "subtype": "success", "is_error": False, "structured_output": {"outputs": [schema_message("lead_1", "report", body)]}}
    class Result:
        returncode, stdout = 0, json.dumps(line)
    return ClaudeCliAdapter._content(Result).text

def test_letters_with_accents_are_not_escaped_in_the_history():
    assert "Đã thêm phép chia" in answer("Đã thêm phép chia")

def test_half_a_character_does_not_break_the_next_call():
    text_ = answer("a\ud800b")
    assert text_.encode("utf-8") and parse_model_output(text_)[0]["body"] == "a\ud800b"
