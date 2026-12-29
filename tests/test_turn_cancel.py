import threading
import time
import pytest
from fakes import claude_ok, codex_ok, output_text, schema_message
from harness.adapter import AgentContext
from harness.claude_cli import ClaudeCliAdapter
from harness.codex_cli import CodexCliAdapter
from harness.llm import AdapterError, LlmAdapter
from harness.ollama import OllamaAdapter
from harness.roles import Role
from harness.schema import Message, MessageType, TrustLevel

# Bước D (hủy từng lượt): `AgentContext.cancel` là Event của một lượt do Bus tạo (hết giờ, #3). Khác với `cancel()` của
# adapter (cờ dính của `kill` và `quit`): đặt nó chỉ hủy lượt đó, adapter dùng lại được cho lượt sau.

ACTIONS = ("fs.read", "fs.write", "msg.send")

def message(task_id="task_1"):
    return Message(id="msg_001", from_="human", to="coder_1", type=MessageType.TASK, trust=TrustLevel.HUMAN,
                   body="hello", refs=(), task_id=task_id, hop=0)

def ctx(cancel=None, task="task_1"):
    return AgentContext(agent_id="coder_1", role=Role.CODER, task_id=task, tainted=False, cancel=cancel)

def code_of(adapter, context):
    with pytest.raises(AdapterError) as info:
        adapter.receive(message(context.task_id), context)
    return info.value.code

class Rig:
    """Một loại adapter thật với chương trình hoặc máy chủ giả: `slow()` xếp phản hồi rất chậm, `fast()` xếp phản hồi ngay."""
    def __init__(self, kind, log, fake):
        self.kind, self.log, self.fake = kind, log, fake

    def adapter(self, **kwargs):
        options = {"agent_id": "coder_1", "role": Role.CODER, "actions": ACTIONS, "log": self.log, "timeout": 60}
        if self.kind == "ollama":
            options.update(model="qwen2.5:7b", port=self.fake.port)
            return OllamaAdapter(**{**options, **kwargs})
        options.update(model="m1", effort="medium", executable=self.fake.path)
        cls = ClaudeCliAdapter if self.kind == "claude" else CodexCliAdapter
        return cls(**{**options, **kwargs})

    def slow(self):
        if self.kind == "ollama":
            self.fake.queue(delay=10)
        elif self.kind == "claude":
            self.fake.queue(claude_ok(), sleep=30)
        else:
            self.fake.queue(codex_ok(), sleep=30)

    def fast(self):
        if self.kind == "ollama":
            self.fake.queue()
        elif self.kind == "claude":
            self.fake.queue(claude_ok())
        else:
            self.fake.queue(codex_ok())

    def started(self):
        return len(self.fake.chats() if self.kind == "ollama" else self.fake.calls())

def cancel_once_started(rig, event):
    """Đặt `event` khi chương trình giả đã ghi nhận lần gọi. Hủy sớm hơn thì lượt sau sẽ lấy nhầm phản hồi chậm."""
    def wait():
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            try:
                if rig.started():
                    break
            except ValueError:
                pass  # dòng ghi nhận mới được ghi một phần
            time.sleep(0.02)
        event.set()
    thread = threading.Thread(target=wait, daemon=True)
    thread.start()
    return thread

@pytest.fixture(params=["ollama", "claude", "codex"])
def rig(request, log):
    fake = request.getfixturevalue({"ollama": "fake_ollama", "claude": "fake_claude", "codex": "fake_codex"}[request.param])
    return Rig(request.param, log, fake)

def test_a_context_has_no_turn_cancel_by_default():
    assert AgentContext(agent_id="coder_1", role=Role.CODER, task_id="task_1").cancel is None

def test_a_context_keeps_the_turn_cancel_it_is_given():
    event = threading.Event()
    assert ctx(event).cancel is event

def test_a_call_without_a_turn_cancel_works_as_before(rig):
    rig.fast()
    adapter = rig.adapter()
    assert adapter.receive(message(), ctx()) == []
    assert rig.started() == 1

def test_a_call_with_an_unset_turn_cancel_works(rig):
    rig.fast()
    adapter = rig.adapter()
    assert adapter.receive(message(), ctx(threading.Event())) == []

def test_a_turn_cancel_set_before_the_call_starts_nothing(rig):
    event = threading.Event()
    event.set()
    adapter = rig.adapter()
    assert code_of(adapter, ctx(event)) == "cancelled"
    assert rig.started() == 0

def test_a_turn_cancel_set_before_the_call_is_logged_as_not_called(rig, events):
    event = threading.Event()
    event.set()
    code_of(rig.adapter(), ctx(event))
    (entry,) = [e["data"] for e in events("adapter_call")]
    assert (entry["called"], entry["ok"], entry["error_code"]) == (False, False, "cancelled")

def test_a_turn_cancel_set_before_the_call_does_not_spend_a_call(rig):
    event = threading.Event()
    event.set()
    adapter = rig.adapter(max_calls=1)
    code_of(adapter, ctx(event))
    rig.fast()
    assert adapter.receive(message(), ctx()) == []

def test_a_turn_cancel_stops_a_running_call(rig):
    rig.slow()
    event = threading.Event()
    adapter = rig.adapter()
    timer = threading.Timer(0.5, event.set)
    timer.start()
    started = time.monotonic()
    try:
        assert code_of(adapter, ctx(event)) == "cancelled"
    finally:
        timer.cancel()
    assert time.monotonic() - started < 10

def test_a_turn_cancel_while_running_is_logged_as_cancelled(rig, events):
    rig.slow()
    event = threading.Event()
    adapter = rig.adapter()
    timer = threading.Timer(0.5, event.set)
    timer.start()
    try:
        code_of(adapter, ctx(event))
    finally:
        timer.cancel()
    (entry,) = [e["data"] for e in events("adapter_call")]
    assert (entry["called"], entry["ok"], entry["error_code"]) == (True, False, "cancelled")

def test_a_turn_cancel_does_not_set_the_sticky_flag(rig):
    rig.slow()
    event = threading.Event()
    adapter = rig.adapter()
    timer = threading.Timer(0.5, event.set)
    timer.start()
    try:
        code_of(adapter, ctx(event))
    finally:
        timer.cancel()
    assert not adapter.cancel_event.is_set()

def test_the_adapter_can_be_used_again_after_a_turn_was_cancelled(rig):
    rig.slow()
    event = threading.Event()
    adapter = rig.adapter(timeout=30)
    canceller = cancel_once_started(rig, event)
    code_of(adapter, ctx(event))
    canceller.join()
    rig.fast()
    assert adapter.receive(message(), ctx(threading.Event(), task="task_2")) == []

def test_a_turn_cancelled_by_one_event_does_not_cancel_the_next_turn_with_a_new_event(rig):
    first = threading.Event()
    first.set()
    adapter = rig.adapter()
    assert code_of(adapter, ctx(first)) == "cancelled"
    rig.fast()
    assert adapter.receive(message(), ctx(threading.Event())) == []
    assert rig.started() == 1

def test_a_turn_cancel_does_not_count_towards_the_circuit_breaker(rig):
    adapter = rig.adapter(max_failures=2)
    for _ in range(3):
        event = threading.Event()
        event.set()
        assert code_of(adapter, ctx(event)) == "cancelled"
    rig.fast()
    assert adapter.receive(message(), ctx()) == []

def test_a_running_turn_cancel_does_not_count_towards_the_circuit_breaker(rig):
    adapter = rig.adapter(max_failures=1, timeout=30)
    rig.slow()
    event = threading.Event()
    canceller = cancel_once_started(rig, event)
    assert code_of(adapter, ctx(event)) == "cancelled"
    canceller.join()
    rig.fast()
    assert adapter.describe()["circuit"] == "closed"
    assert adapter.receive(message(), ctx()) == []

def test_the_sticky_cancel_still_wins_over_a_turn_cancel_that_is_not_set(rig):
    adapter = rig.adapter()
    adapter.cancel()
    assert code_of(adapter, ctx(threading.Event())) == "cancelled"
    assert code_of(adapter, ctx()) == "cancelled"
    assert rig.started() == 0

def test_the_sticky_cancel_stops_a_running_call_that_has_a_turn_cancel(rig):
    rig.slow()
    adapter = rig.adapter()
    timer = threading.Timer(0.5, adapter.cancel)
    timer.start()
    started = time.monotonic()
    try:
        assert code_of(adapter, ctx(threading.Event())) == "cancelled"
    finally:
        timer.cancel()
    assert time.monotonic() - started < 10
    assert adapter.cancel_event.is_set()

@pytest.mark.parametrize("bad", ["event", 1, True, object(), ["x"]])
def test_a_turn_cancel_that_is_not_an_event_is_refused_without_a_call(rig, bad):
    adapter = rig.adapter()
    assert code_of(adapter, ctx(bad)) == "bad_config"
    assert rig.started() == 0

def test_a_cancelled_turn_leaves_no_trace_in_the_history_of_the_task(rig):
    first = threading.Event()
    first.set()
    adapter = rig.adapter()
    code_of(adapter, ctx(first))
    rig.fast()
    adapter.receive(message(), ctx(threading.Event()))
    assert rig.started() == 1

# `_watch_turn` chỉ được hủy khi lần gọi của nó còn chạy: sau khi xong, một lần gọi sau có thể đã gắn kết nối mới.

class Aborts(OllamaAdapter):
    def __init__(self, log, port=1):
        super().__init__(agent_id="coder_1", role=Role.CODER, model="m", actions=ACTIONS, log=log, port=port)
        self.aborts = 0

    def _abort(self):
        self.aborts += 1

def test_the_watcher_aborts_the_call_it_belongs_to_when_the_turn_is_cancelled(log):
    adapter = Aborts(log)
    turn, finished = threading.Event(), threading.Event()
    turn.set()
    adapter._watch_turn(turn, finished)
    assert adapter.aborts == 1

def test_the_watcher_does_not_abort_after_its_call_has_finished(log):
    adapter = Aborts(log)
    turn, finished = threading.Event(), threading.Event()
    turn.set()
    finished.set()
    adapter._watch_turn(turn, finished)
    assert adapter.aborts == 0

def test_the_watcher_stops_when_the_call_finishes_without_a_cancel(log):
    adapter = Aborts(log)
    turn, finished = threading.Event(), threading.Event()
    thread = threading.Thread(target=adapter._watch_turn, args=(turn, finished))
    thread.start()
    finished.set()
    thread.join(5)
    assert not thread.is_alive()
    assert adapter.aborts == 0

def test_a_finished_call_waits_for_a_watcher_that_is_aborting(log):
    entered, release = threading.Event(), threading.Event()

    class Slow(Aborts):
        def _abort(self):
            entered.set()
            release.wait(5)
            super()._abort()

    adapter = Slow(log)
    turn, finished = threading.Event(), threading.Event()
    turn.set()
    thread = threading.Thread(target=adapter._watch_turn, args=(turn, finished))
    thread.start()
    assert entered.wait(5)
    marker = threading.Thread(target=adapter._finish_call, args=(finished,))
    marker.start()
    marker.join(0.3)
    assert marker.is_alive()
    release.set()
    marker.join(5)
    thread.join(5)
    assert finished.is_set() and adapter.aborts == 1

def test_a_watcher_that_wakes_after_the_call_finished_does_not_abort(log):
    adapter = Aborts(log)
    turn, finished = threading.Event(), threading.Event()
    turn.set()
    adapter._turn_lock.acquire()
    thread = threading.Thread(target=adapter._watch_turn, args=(turn, finished))
    thread.start()
    time.sleep(0.2)
    finished.set()
    adapter._turn_lock.release()
    thread.join(5)
    assert adapter.aborts == 0

def test_a_watcher_survives_an_abort_that_fails(log):
    class Broken(Aborts):
        def _abort(self):
            raise RuntimeError("boom")

    adapter = Broken(log)
    turn = threading.Event()
    turn.set()
    adapter._watch_turn(turn, threading.Event())

def test_after_a_call_the_event_for_subclasses_is_the_sticky_flag_again(log):
    adapter = Aborts(log)
    adapter._call_cancel = threading.Event()
    adapter._finish_call(threading.Event())
    assert adapter.call_cancel is adapter._cancel

# Lượt bị hủy trong lúc `_complete` vẫn trả được kết quả: bỏ cả lượt, không ghi thành công, không thêm lịch sử.

class Finishing(LlmAdapter):
    """Adapter giả: `_complete` đặt Event của lượt (hoặc cờ dính) rồi vẫn trả một câu trả lời hợp lệ."""
    def __init__(self, log, how, **kwargs):
        super().__init__(agent_id="coder_1", role=Role.CODER, kind="fake", model="m", effort="medium",
                         actions=ACTIONS, log=log, **kwargs)
        self.how = how
        self.seen = []
        self.event = None

    def _complete(self, system, messages, model, effort, timeout):
        self.seen.append([m["content"] for m in messages])
        if self.how == "turn":
            self.event.set()
        return output_text()

def test_a_turn_cancelled_during_the_call_is_dropped_even_if_the_model_answered(log, events):
    adapter = Finishing(log, "turn")
    adapter.event = threading.Event()
    assert code_of(adapter, ctx(adapter.event)) == "cancelled"
    (entry,) = [e["data"] for e in events("adapter_call")]
    assert (entry["called"], entry["ok"], entry["error_code"]) == (True, False, "cancelled")

def test_a_dropped_turn_leaves_no_history_for_the_next_call_of_the_task(log):
    adapter = Finishing(log, "turn")
    adapter.event = threading.Event()
    code_of(adapter, ctx(adapter.event))
    adapter.how = "none"
    adapter.receive(message(), ctx(threading.Event()))
    assert len(adapter.seen[1]) == 1

def test_a_dropped_turn_does_not_count_towards_the_circuit_breaker(log):
    adapter = Finishing(log, "turn", max_failures=1)
    for _ in range(3):
        adapter.event = threading.Event()
        assert code_of(adapter, ctx(adapter.event)) == "cancelled"
    assert adapter.describe()["circuit"] == "closed"

def test_a_call_that_finishes_without_a_cancel_is_recorded_as_before(log):
    adapter = Finishing(log, "none")
    assert adapter.receive(message(), ctx(threading.Event())) == []
    assert len(adapter._history.messages("task_1")) == 2
