import pytest
from fakes import output_text, schema_action, schema_message
from harness.adapter import AgentContext
from harness.bus import HARNESS_ID, Bus
from harness.gateway import GatewayError
from harness.llm import DEFAULT_HISTORY_CHARS, AdapterError
from harness.mock import MockAgent
from harness.roles import Role
from harness.schema import Message, MessageType, TrustLevel
from test_bus_gateway import FakeGateway, act, executed, say, tainting
from test_llm import FakeLlm, calls

# Gom tin kết quả: các kết quả Gateway đang chờ của cùng agent, cùng task đi chung một lần gọi model. Tin của chủ dự án hay của
# agent khác không bao giờ bị gom, và agent luôn nhận tin theo đúng thứ tự.

class BatchAgent(MockAgent):
    """Agent giả nhận gom: `batches` ghi id các tin của từng lần gọi."""
    batch_chars = 60_000

    def __init__(self, turns=(), limit=60_000):
        super().__init__([])
        self.turns = list(turns)
        self.batch_chars = limit
        self.batches = []
        self.contexts = []

    def _answer(self, messages, context):
        self.batches.append(tuple(messages))
        self.contexts.append(context)
        turn = self.turns.pop(0) if self.turns else []
        if isinstance(turn, Exception):
            raise turn
        return turn() if callable(turn) else turn

    def receive(self, message, context):
        return self._answer([message], context)

    def receive_many(self, messages, context):
        return self._answer(messages, context)

READS = [act("fs.read", path="a.py"), act("fs.read", path="b.py"), act("fs.read", path="c.py")]

def ids(agent):
    return [[message.id for message in batch] for batch in agent.batches]

@pytest.fixture
def world(log):
    def make(turns, *, lead=(), results=None, limit=60_000, coder=None, **kwargs):
        gateway = FakeGateway(results)
        bus = Bus(log, gateway=gateway, **kwargs)
        coder = coder or BatchAgent(turns, limit)
        other = BatchAgent(lead)
        bus.register("coder_1", Role.CODER, coder)
        bus.register("lead_1", Role.LEAD, other)
        bus.post_human("coder_1", "do it", "task_1")
        return bus, coder, other, gateway
    return make

# ---------- Bus: gom gì ----------

def test_the_results_of_one_turn_arrive_in_one_call(world):
    bus, coder, _, _ = world([READS])
    bus.run()
    assert ids(coder) == [["msg_001"], ["msg_002", "msg_003", "msg_004"]]
    assert all(m.from_ == HARNESS_ID and m.type is MessageType.RESULT for m in coder.batches[1])

def test_a_single_result_arrives_alone(world):
    bus, coder, _, _ = world([READS[:1]])
    bus.run()
    assert ids(coder) == [["msg_001"], ["msg_002"]]

def test_every_result_keeps_its_own_log_line(world, events):
    bus, _, _, _ = world([READS])
    bus.run()
    assert [e["data"]["id"] for e in events("message")] == ["msg_001", "msg_002", "msg_003", "msg_004"]

def test_an_agent_that_does_not_ask_for_batches_gets_one_message_at_a_time(world):
    mock = MockAgent([READS])
    bus, _, _, _ = world([], coder=mock)
    bus.run()
    assert [message.id for message, _ in mock.received] == ["msg_001", "msg_002", "msg_003", "msg_004"]

def test_a_message_to_another_agent_between_results_does_not_split_them(world):
    bus, coder, lead, _ = world([[READS[0], say("lead_1"), READS[1]]])
    bus.run()
    assert ids(coder)[1] == ["msg_002", "msg_004"] and ids(lead) == [["msg_003"]]

def test_a_human_message_is_never_batched_and_keeps_its_place(world):
    bus, coder, _, _ = world([lambda: (bus.post_human("coder_1", "wait", "task_1"), READS[:2])[1]])
    bus.run()
    assert ids(coder) == [["msg_001"], ["msg_002"], ["msg_003", "msg_004"]]

@pytest.mark.parametrize("sender, kind, trust", [("human", MessageType.TASK, TrustLevel.HUMAN), ("lead_1", MessageType.REPORT, TrustLevel.AGENT),
                                                 ("lead_1", MessageType.RESULT, TrustLevel.AGENT), (HARNESS_ID, MessageType.TASK, TrustLevel.AGENT)])
def test_a_result_never_overtakes_another_message_to_the_same_agent(world, sender, kind, trust):
    bus, coder, _, _ = world([])
    bus.step()
    for number, from_, type_, level in ((2, HARNESS_ID, MessageType.RESULT, TrustLevel.AGENT), (3, sender, kind, trust),
                                        (4, HARNESS_ID, MessageType.RESULT, TrustLevel.AGENT)):
        bus._accept(Message(id=f"msg_{number:03d}", from_=from_, to="coder_1", type=type_, trust=level, body="{}", refs=(),
                            task_id="task_1", hop=1))
    bus.run()
    assert ids(coder) == [["msg_001"], ["msg_002"], ["msg_003"], ["msg_004"]]

def test_agent_messages_are_not_batched(world):
    bus, coder, lead, _ = world([[say("lead_1"), say("lead_1")]])
    bus.run()
    assert ids(lead) == [["msg_002"], ["msg_003"]]

def test_results_of_two_tasks_are_not_mixed(world):
    bus, coder, _, _ = world([READS[:2], READS[:2]])
    bus.post_human("coder_1", "other", "task_2")
    bus.run()
    assert all(len({m.task_id for m in batch}) == 1 for batch in coder.batches)
    assert ids(coder)[2:] == [["msg_003", "msg_004"], ["msg_005", "msg_006"]]

def test_results_of_two_agents_are_not_mixed(world):
    bus, coder, lead, _ = world([READS[:2]], lead=[READS[:2]])
    bus.post_human("lead_1", "check", "task_1")
    bus.run()
    assert {m.to for m in coder.batches[1]} == {"coder_1"} and {m.to for m in lead.batches[1]} == {"lead_1"}
    assert len(coder.batches[1]) == len(lead.batches[1]) == 2

# ---------- Bus: giới hạn và điều khiển ----------

def test_a_batch_stops_before_the_size_limit_and_the_rest_comes_next(world):
    big = [executed(data="x" * 400) for _ in READS]
    bus, coder, _, _ = world([READS], results=big, limit=1200)
    bus.run()
    assert ids(coder)[1:] == [["msg_002", "msg_003"], ["msg_004"]]
    assert all(sum(len(m.body) for m in batch) <= 1200 for batch in coder.batches)

def test_a_result_larger_than_the_limit_is_still_delivered(world):
    bus, coder, _, _ = world([READS[:2]], results=[executed(data="x" * 400) for _ in READS], limit=10)
    bus.run()
    assert ids(coder)[1:] == [["msg_002"], ["msg_003"]]

def test_the_size_limit_is_inclusive(world):
    bus, coder, _, _ = world([READS[:2]], limit=60_000)
    bus.step()
    coder.batch_chars = sum(len(m.body) for m in bus.history[1:])
    bus.run()
    assert ids(coder)[1] == ["msg_002", "msg_003"]

@pytest.mark.parametrize("limit", [0, -1, None, "9", True, 1.5])
def test_a_wrong_limit_means_no_batches(world, limit):
    bus, coder, _, _ = world([READS[:2]], limit=limit)
    bus.run()
    assert ids(coder) == [["msg_001"], ["msg_002"], ["msg_003"]]

def test_a_batch_is_one_step(world):
    bus, coder, _, _ = world([READS])
    assert bus.step() == 1 and bus.pending == 3
    assert bus.step() == 1 and bus.pending == 0

@pytest.mark.parametrize("hops", [(5, 2), (2, 5)])
def test_answers_to_a_batch_take_the_highest_hop(world, hops):
    # Hai kết quả có hop khác nhau: kết quả muộn mang hop thấp hơn không được làm câu trả lời nới giới hạn.
    bus, coder, lead, _ = world([[], [say("lead_1")]])
    bus.step()
    for number, hop in zip((2, 3), hops):
        bus._accept(Message(id=f"msg_{number:03d}", from_=HARNESS_ID, to="coder_1", type=MessageType.RESULT, trust=TrustLevel.AGENT,
                            body="{}", refs=(), task_id="task_1", hop=hop))
    bus.run()
    assert ids(coder)[1] == ["msg_002", "msg_003"] and lead.batches[0][0].hop == 6

def test_a_paused_agent_gets_the_whole_batch_after_resume(world):
    bus, coder, _, _ = world([READS])
    bus.step()
    bus.pause("coder_1")
    bus.run()
    assert len(coder.batches) == 1
    bus.resume("coder_1")
    bus.run()
    assert ids(coder)[1] == ["msg_002", "msg_003", "msg_004"]

@pytest.mark.parametrize("stop", [lambda bus: bus.kill("coder_1"), lambda bus: bus.kill_task("task_1")])
def test_a_kill_drops_the_waiting_results(world, stop):
    bus, coder, _, _ = world([READS])
    bus.step()
    stop(bus)
    bus.run()
    assert len(coder.batches) == 1 and bus.pending == 0

def test_a_batch_with_an_untrusted_result_is_a_tainted_turn(world):
    bus, coder, _, _ = world([READS[:2]], results=[executed(), tainting()])
    bus.run()
    assert [m.trust for m in coder.batches[1]] == [TrustLevel.AGENT, TrustLevel.UNTRUSTED_DATA]
    assert coder.contexts[1].tainted is True

def test_an_adapter_error_on_a_batch_is_one_alert(world, alerts):
    bus, coder, _, _ = world([READS, RuntimeError("x")])
    bus.run()
    assert len(alerts("adapter_error")) == 1 and bus.pending == 0

def test_a_log_error_of_the_gateway_puts_the_whole_batch_back_in_order(world):
    bus, coder, _, gateway = world([READS, [act("fs.read", path="d.py")]])
    bus.step()
    gateway.results = [GatewayError("log_failed", "x")]
    with pytest.raises(GatewayError):
        bus.step()
    assert [m.id for m in bus._queue] == ["msg_002", "msg_003", "msg_004"]

@pytest.mark.parametrize("change", [lambda messages: messages.clear(), lambda messages: messages.reverse()])
def test_an_adapter_that_changes_its_list_cannot_lose_or_reorder_messages(world, change):
    class Careless(BatchAgent):
        def receive_many(self, messages, context):
            outputs = self._answer(messages, context)
            change(messages)
            return outputs

    bus, _, _, gateway = world([], coder=Careless([READS, [act("fs.read", path="d.py")]]))
    bus.step()
    gateway.results = [GatewayError("log_failed", "x")]
    with pytest.raises(GatewayError):
        bus.step()
    assert [m.id for m in bus._queue] == ["msg_002", "msg_003", "msg_004"]

# ---------- adapter model thật ----------

def result(number, body="{}", trust=TrustLevel.AGENT):
    return Message(id=f"msg_{number:03d}", from_=HARNESS_ID, to="coder_1", type=MessageType.RESULT, trust=trust, body=body,
                   refs=(), task_id="task_1", hop=1)

CTX = AgentContext(agent_id="coder_1", role=Role.CODER, task_id="task_1")

def test_the_model_adapter_takes_batches_up_to_the_history_limit(log):
    assert FakeLlm(log=log).batch_chars == DEFAULT_HISTORY_CHARS == 60_000

def test_a_batch_is_one_model_call_with_every_header(log, events):
    adapter = FakeLlm([output_text(schema_message("lead_1", "report", "ok"))], log=log, max_calls=1)
    outputs = adapter.receive_many([result(2), result(3)], CTX)
    assert len(outputs) == 1 and len(calls(events)) == 1
    text = adapter.seen[0]["messages"][-1]["content"]
    assert text.index("[message id=msg_002 ") < text.index("[message id=msg_003 ")

def test_each_untrusted_result_keeps_its_own_markers(log):
    adapter = FakeLlm(log=log)
    adapter.receive_many([result(2, "one", TrustLevel.UNTRUSTED_DATA), result(3, "two", TrustLevel.UNTRUSTED_DATA)], CTX)
    lines = adapter.seen[0]["messages"][-1]["content"].splitlines()
    begins = [line.removeprefix("BEGIN-") for line in lines if line.startswith("BEGIN-UNTRUSTED-")]
    ends = [line.removeprefix("END-") for line in lines if line.startswith("END-UNTRUSTED-")]
    assert begins == ends and len(set(begins)) == 2
    assert lines.index("one") < lines.index("END-" + begins[0]) < lines.index("BEGIN-" + begins[1]) < lines.index("two")

def test_the_history_keeps_the_whole_batch(log):
    adapter = FakeLlm(log=log)
    adapter.receive_many([result(2, "one"), result(3, "two")], CTX)
    adapter.receive(result(4, "three"), CTX)
    earlier = adapter.seen[1]["messages"][0]["content"]
    assert "one" in earlier and "two" in earlier

def test_a_batch_needs_budget_like_any_call(log):
    adapter = FakeLlm(log=log, max_calls=1)
    adapter.receive(result(2), CTX)
    with pytest.raises(AdapterError) as caught:
        adapter.receive_many([result(3), result(4)], CTX)
    assert caught.value.code == "budget_exhausted"

def test_a_real_adapter_on_the_bus_reads_two_files_with_two_calls(world, log, events):
    adapter = FakeLlm([output_text(schema_action("fs.read", path="a.py"), schema_action("fs.read", path="b.py"))], log=log)
    bus, _, _, _ = world([], coder=adapter)
    bus.run()
    assert len(calls(events)) == 2
