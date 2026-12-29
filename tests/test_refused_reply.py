import json
import pytest
from fakes import output_text, schema_message
from harness.bus import HARNESS_ID, Bus
from harness.gateway import Status, ToolResult
from harness.llm import MAX_OUTPUTS, AdapterError, Completion
from harness.mock import MockAgent
from harness.policy_engine import Rule
from harness.roles import Role
from harness.schema import MessageType, TrustLevel
from test_llm import FakeLlm
from test_task_tokens import console_for

# Bước 3.61: câu trả lời của model bị bỏ (quá nhiều đề xuất, sai định dạng) thì agent được báo một lần.

MARKER = "SECRET-MARKER-123"
BROKEN = f"not json {MARKER}"
TOO_MANY = output_text(*[schema_message("lead_1", body=MARKER)] * (MAX_OUTPUTS + 1))
OK = output_text()
REPLIES = [(TOO_MANY, "too_many_outputs"), (BROKEN, "bad_output")]
EMPTY = {"role": "assistant", "content": '{"outputs": []}'}

@pytest.fixture
def start(log):
    """Coder là model giả với các câu trả lời cho trước; Lead là mock. Chạy tới khi hết tin."""
    def run(*replies, limit=None, max_hop=10, **options):
        bus = Bus(log, max_hop=max_hop)
        bus.coder = FakeLlm(list(replies), log=log, **options)
        bus.lead = MockAgent([])
        bus.register("coder_1", Role.CODER, bus.coder)
        bus.register("lead_1", Role.LEAD, bus.lead)
        bus.post_human("coder_1", "the job", "task_1")
        if limit is not None:
            bus.set_task_call_limit("task_1", limit)
        bus.run()
        return bus
    return run

def notices(bus):
    return [m for m in bus.history if m.from_ == HARNESS_ID]

# ---------- báo cho agent ----------

@pytest.mark.parametrize("reply, code", REPLIES)
def test_the_agent_is_told_that_its_reply_was_refused(start, reply, code):
    bus = start(reply)
    (notice,) = notices(bus)
    assert (notice.to, notice.type, notice.trust, notice.task_id, notice.hop) == ("coder_1", MessageType.RESULT, TrustLevel.AGENT, "task_1", 1)
    body = json.loads(notice.body)
    assert (body["status"], body["error"]) == ("reply_refused", code)
    assert "nothing" in body["note"].lower() and str(MAX_OUTPUTS) in body["note"]
    assert len(bus.coder.seen) == 2

def test_nothing_in_a_reply_with_too_many_items_is_done(start):
    assert start(TOO_MANY).lead.received == []

def test_a_corrected_reply_is_handled(start):
    bus = start(BROKEN, output_text(schema_message("lead_1", body="fixed")))
    assert [m.body for m, _ in bus.lead.received] == ["fixed"] and bus.take_refused_replies() == []

@pytest.mark.parametrize("reply, _", REPLIES)
def test_the_agent_still_sees_the_job_when_it_answers_again(start, reply, _):
    again = start(reply).coder.seen[1]["messages"]
    assert "the job" in again[0]["content"] and again[1] == EMPTY and "reply_refused" in again[2]["content"]

@pytest.mark.parametrize("reply, _", REPLIES)
def test_the_refused_reply_is_never_repeated(start, log_path, reply, _):
    bus = start(reply, reply)
    assert MARKER not in json.dumps(bus.coder.seen) + "".join(m.body for m in bus.history)
    assert MARKER not in log_path.read_text(encoding="utf-8")

def test_a_refused_batch_keeps_its_results_for_the_next_reply(start):
    bus = start(OK, BROKEN)
    parent = bus.history[0]
    for name in ("act_1", "act_2"):
        bus._send_result("coder_1", parent, ToolResult(Status.EXECUTED, Rule.ALLOWED, name))
    bus.run()
    again = json.dumps(bus.coder.seen[2]["messages"])
    assert "act_1" in again and "act_2" in again

# ---------- không lặp mãi ----------

@pytest.mark.parametrize("reply, code", REPLIES)
def test_a_second_refusal_in_a_row_goes_to_the_owner_not_to_the_agent(start, reply, code):
    bus = start(reply, reply)
    assert len(bus.coder.seen) == 2 and len(notices(bus)) == 1 and bus.pending == 0
    assert bus.take_refused_replies() == [("coder_1", "task_1", code)]
    assert bus.take_refused_replies() == []

def test_the_first_refusal_is_not_shown_to_the_owner(start):
    assert start(BROKEN).take_refused_replies() == []

def test_a_good_reply_makes_the_next_refusal_a_first_one_again(start):
    bus = start(BROKEN, OK, BROKEN, OK)
    bus.post_human("coder_1", "more", "task_1")
    bus.run()
    assert len(notices(bus)) == 2 and len(bus.coder.seen) == 4 and bus.take_refused_replies() == []

def test_after_two_refusals_a_word_from_the_owner_does_not_start_the_notices_again(start):
    bus = start(BROKEN, BROKEN, BROKEN)
    bus.post_human("coder_1", "more", "task_1")
    bus.run()
    assert len(bus.coder.seen) == 3 and len(notices(bus)) == 1
    assert bus.take_refused_replies() == [("coder_1", "task_1", "bad_output")] * 2

def test_each_task_and_agent_has_its_own_first_refusal(start, log):
    bus = start(BROKEN, BROKEN, BROKEN, OK)
    other = FakeLlm([BROKEN], log=log, agent_id="coder_2")
    bus.register("coder_2", Role.CODER, other)
    bus.post_human("coder_1", "go", "task_2")
    bus.post_human("coder_2", "go", "task_1")
    bus.run()
    assert [(m.to, m.task_id) for m in notices(bus)] == [("coder_1", "task_1"), ("coder_1", "task_2"), ("coder_2", "task_1")]

# ---------- lỗi khác giữ như cũ ----------

@pytest.mark.parametrize("error", [AdapterError("timeout", "x"), AdapterError("unavailable", "x"), AdapterError("cancelled", "x"), RuntimeError("bad_output")])
def test_other_failures_are_not_told_to_the_agent(start, alerts, error):
    bus = start(error, error)
    assert notices(bus) == [] and len(bus.coder.seen) == 1 and bus.take_refused_replies() == []
    assert len(alerts("adapter_error")) == 1

def test_other_failures_leave_no_trace_in_the_history(start):
    bus = start(AdapterError("timeout", "x"))
    bus.post_human("coder_1", "more", "task_1")
    bus.run()
    assert len(bus.coder.seen[1]["messages"]) == 1

@pytest.mark.parametrize("reply, _", REPLIES)
def test_a_refused_reply_is_still_an_alert_and_a_failed_call(start, alerts, events, reply, _):
    start(reply)
    assert len(alerts("adapter_error")) == 1 and [e["data"]["ok"] for e in events("adapter_call")] == [False, True]

# ---------- trần và lệnh dừng vẫn giữ ----------

def test_the_second_try_counts_as_a_call_and_costs_tokens(start):
    bus = start(Completion(BROKEN, 100, 5), Completion(OK, 200, 5))
    assert bus.task_calls() == [("task_1", 2, None)] and bus.task_tokens() == [("task_1", 310, None)]

def test_a_task_out_of_calls_holds_the_notice(start):
    bus = start(BROKEN, limit=1)
    assert len(bus.coder.seen) == 1 and bus.held == 1 and bus.task_state("task_1") == "paused_budget"

def test_the_notice_counts_as_a_hop(start, alerts):
    hop = output_text(schema_message("coder_1", type_="task"))
    bus = Bus(start(OK)._log, max_hop=1)
    coder = FakeLlm([BROKEN], log=bus._log)
    bus.register("lead_1", Role.LEAD, FakeLlm([hop], log=bus._log, agent_id="lead_1", role=Role.LEAD))
    bus.register("coder_1", Role.CODER, coder)
    bus.post_human("lead_1", "go", "task_1")
    bus.run()
    assert len(coder.seen) == 1 and bus.task_state("task_1") == "paused_budget" and len(alerts("hop_limit_exceeded")) == 1

class KillsItself(FakeLlm):
    def _complete(self, *args):
        self.on_call()
        return super()._complete(*args)

@pytest.mark.parametrize("stop", [lambda bus: bus.kill("coder_1"), lambda bus: bus.kill_task("task_1")])
def test_a_stopped_agent_or_task_gets_no_notice(log, stop):
    bus = Bus(log)
    coder = KillsItself([BROKEN], log=log)
    coder.on_call = lambda: stop(bus)
    bus.register("coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert notices(bus) == [] and len(coder.seen) == 1 and bus.pending == 0

# ---------- console ----------

def test_the_console_tells_the_owner_about_the_second_refusal(log):
    bus = Bus(log)
    bus.register("coder_1", Role.CODER, FakeLlm([BROKEN, BROKEN], log=log))
    bus.post_human("coder_1", "go", "task_1")
    _, text = console_for(bus, log)
    line = "agent coder_1 in task task_1: two replies in a row were refused (bad_output) and nothing in them ran; say coder_1 task_1 <text> tries again\n"
    assert text.count(line) == 1 and MARKER not in text

def test_the_console_is_silent_after_one_refusal(log):
    bus = Bus(log)
    bus.register("coder_1", Role.CODER, FakeLlm([BROKEN], log=log))
    bus.post_human("coder_1", "go", "task_1")
    assert "refused" not in console_for(bus, log)[1]
