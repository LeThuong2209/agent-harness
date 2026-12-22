import io
import threading
import pytest
from fakes import output_text
from harness.console import EOF, Console, start_reader
from harness.llm import LlmAdapter
from harness.roles import Role

# Bước D1: luồng đọc stdin (`Console.urgent`) hủy lượt đang chạy (lần gọi model và `shell.run`) qua bộ đăng ký Event của
# từng lượt (`turns`, an toàn đa luồng, do Bus tạo): `cancel_task(task_id)`, `cancel_agent(agent_id)`, `cancel_all()`.

class CancelTurns:
    """Bộ đăng ký lượt giả: chỉ ghi lại các lệnh hủy. Mỗi hàm có thể được cấu hình để ném lỗi."""
    def __init__(self, fail=()):
        self.calls = []
        self.settled_calls = []
        self.threads = []
        self.fail = set(fail)

    def _record(self, name, *args):
        self.calls.append((name, *args))
        self.threads.append(threading.current_thread())
        if name in self.fail:
            raise RuntimeError(name)
        return 1

    def cancel_task(self, task_id):
        return self._record("cancel_task", task_id)

    def cancel_agent(self, agent_id):
        return self._record("cancel_agent", agent_id)

    def cancel_all(self):
        return self._record("cancel_all")

    def settled(self, name, target=None):
        self.settled_calls.append((name, target))
        if "settled" in self.fail:
            raise RuntimeError("settled")

class SpyBus:
    def __init__(self):
        self.touched = []

    def __getattr__(self, name):
        self.touched.append(name)
        raise AssertionError(f"urgent touched the bus: {name}")

class SpyLog:
    def __init__(self):
        self.entries = []

    def append(self, type_, data):
        self.entries.append((type_, data))

class FakeLlm(LlmAdapter):
    def __init__(self, agent_id="coder_1"):
        super().__init__(agent_id=agent_id, role=Role.CODER, kind="fake", model="m1", effort="medium",
                         actions=("fs.read",), log=SpyLog())

    def _complete(self, system, messages, model, effort, timeout):
        return output_text()

def make(turns, adapters=None):
    bus, log, out = SpyBus(), SpyLog(), io.StringIO()
    return Console(bus, object(), log, out, adapters, turns=turns), bus, log, out

def test_urgent_killtask_cancels_that_task_in_the_turns():
    turns = CancelTurns()
    console, *_ = make(turns)
    console.urgent("killtask task_1")
    assert turns.calls == [("cancel_task", "task_1")]

def test_urgent_kill_cancels_that_agents_shell_runs_in_the_turns():
    turns = CancelTurns()
    console, *_ = make(turns)
    console.urgent("kill coder_1")
    assert turns.calls == [("cancel_agent", "coder_1")]

def test_urgent_quit_cancels_every_shell_run_in_the_turns():
    turns = CancelTurns()
    console, *_ = make(turns)
    console.urgent("quit")
    assert turns.calls == [("cancel_all",)]

def test_urgent_kill_cancels_both_the_model_call_and_the_shell_run():
    turns, coder = CancelTurns(), FakeLlm()
    console, *_ = make(turns, {"coder_1": coder})
    console.urgent("kill coder_1")
    assert coder.cancel_event.is_set()
    assert turns.calls == [("cancel_agent", "coder_1")]

def test_urgent_quit_cancels_both_the_model_calls_and_the_shell_runs():
    turns, coder, lead = CancelTurns(), FakeLlm(), FakeLlm("lead_1")
    console, *_ = make(turns, {"coder_1": coder, "lead_1": lead})
    console.urgent("quit")
    assert coder.cancel_event.is_set() and lead.cancel_event.is_set()
    assert turns.calls == [("cancel_all",)]

def test_urgent_killtask_does_not_cancel_any_model_call():
    turns, coder = CancelTurns(), FakeLlm()
    console, *_ = make(turns, {"coder_1": coder})
    console.urgent("killtask task_1")
    assert not coder.cancel_event.is_set()

def test_urgent_kill_of_an_agent_without_a_model_adapter_still_cancels_its_shell_runs():
    turns = CancelTurns()
    console, *_ = make(turns, {"coder_1": FakeLlm()})
    console.urgent("kill mock_1")
    assert turns.calls == [("cancel_agent", "mock_1")]

def test_urgent_accepts_extra_whitespace_for_the_turns_commands():
    turns = CancelTurns()
    console, *_ = make(turns)
    console.urgent("  killtask   task_1 \t")
    console.urgent(" kill\tcoder_1  ")
    assert turns.calls == [("cancel_task", "task_1"), ("cancel_agent", "coder_1")]

def test_urgent_repeated_commands_are_each_forwarded():
    turns = CancelTurns()
    console, *_ = make(turns)
    console.urgent("killtask task_1")
    console.urgent("killtask task_1")
    assert turns.calls == [("cancel_task", "task_1")] * 2

@pytest.mark.parametrize("line", [
    "killtask", "killtask task_1 extra", "killtask bad!id", "killtask task_1\x00", "KILLTASK task_1", "kill-task task_1",
    "kill", "kill coder_1 extra", "kill bad!id", "kill coder_1\x00", "KILL coder_1", "quit now", "quitt",
    "kill\ncoder_1", "killtask\ntask_1", "killtask " + "x" * 500, "kill " + "x" * 500,
    "pause coder_1", "pause all", "resume all", "approve gw_1", "deny gw_1", "pending", "state task_1", "help",
    "task coder_1 task_1 kill coder_1", "say coder_1 task_1 quit", "bogus", "", "   ", "x" * 500,
])
def test_urgent_forwards_nothing_for_other_or_malformed_lines(line):
    turns = CancelTurns()
    console, *_ = make(turns)
    console.urgent(line)
    assert turns.calls == []

@pytest.mark.parametrize("line", ["killtask task_1", "kill coder_1", "quit"])
def test_urgent_does_not_touch_the_bus_write_the_log_or_print(line):
    console, bus, log, out = make(CancelTurns(), {"coder_1": FakeLlm()})
    console.urgent(line)
    assert bus.touched == []
    assert log.entries == []
    assert out.getvalue() == ""

@pytest.mark.parametrize("line, name", [("killtask task_1", "cancel_task"), ("kill coder_1", "cancel_agent"), ("quit", "cancel_all")])
def test_urgent_survives_a_turns_whose_cancel_fails(line, name):
    turns = CancelTurns(fail=[name])
    console, *_ = make(turns)
    console.urgent(line)
    assert [call[0] for call in turns.calls] == [name]

@pytest.mark.parametrize("line", ["kill coder_1", "quit"])
def test_a_failing_turns_does_not_stop_the_model_call_from_being_cancelled(line):
    turns, coder = CancelTurns(fail=["cancel_agent", "cancel_all"]), FakeLlm()
    console, *_ = make(turns, {"coder_1": coder})
    console.urgent(line)
    assert coder.cancel_event.is_set()
    assert turns.calls

@pytest.mark.parametrize("line", ["kill coder_1", "quit"])
def test_a_failing_model_cancel_does_not_stop_the_shell_run_from_being_cancelled(line):
    class Broken(FakeLlm):
        def cancel(self):
            raise RuntimeError("boom")

    turns = CancelTurns()
    console, *_ = make(turns, {"coder_1": Broken()})
    console.urgent(line)
    assert len(turns.calls) == 1

@pytest.mark.parametrize("line", ["killtask task_1", "kill coder_1", "quit"])
def test_urgent_without_a_turn_registry_still_cancels_the_model_calls(line):
    coder = FakeLlm()
    console, *_ = make(None, {"coder_1": coder})
    console.urgent(line)
    assert coder.cancel_event.is_set() == (line != "killtask task_1")

def test_the_reader_thread_forwards_killtask_and_still_queues_the_line():
    turns = CancelTurns()
    console, *_ = make(turns)
    lines = start_reader(io.StringIO("killtask task_1\nquit\n"), console.urgent)
    items = [lines.get(timeout=5) for _ in range(3)]
    assert items == ["killtask task_1", "quit", EOF]
    assert turns.calls == [("cancel_task", "task_1"), ("cancel_all",)]
    assert turns.threads and all(thread is not threading.current_thread() for thread in turns.threads)

class OkBus:
    """Bus giả nhận mọi lệnh hủy; `error` (nếu có) được ném ở `kill` và `kill_task`."""
    def __init__(self, error=None):
        self.error = error
        self.calls = []

    def kill(self, agent_id):
        self.calls.append(("kill", agent_id))
        if self.error:
            raise self.error

    def kill_task(self, task_id):
        self.calls.append(("kill_task", task_id))
        if self.error:
            raise self.error

def handled(line, turns, bus=None):
    console = Console(OkBus() if bus is None else bus, object(), SpyLog(), io.StringIO(), None, turns=turns)
    return console.handle(line)

# Khe giữa `get_nowait` và `begin`: lệnh hủy mà `urgent` thấy nhưng chưa có lượt sống được `TurnCancels` nhớ tạm (cùng khóa
# với `begin`); luồng chính báo `settled` khi đã xử lý chính lệnh đó, kể cả khi lệnh lỗi, nên dấu không bao giờ vĩnh viễn.

@pytest.mark.parametrize("line, expected", [
    ("killtask task_1", ("killtask", "task_1")), ("kill coder_1", ("kill", "coder_1")),
])
def test_handling_a_cancel_command_settles_its_pending_mark(line, expected):
    turns = CancelTurns()
    handled(line, turns)
    assert turns.settled_calls == [expected]

def test_handling_quit_settles_its_pending_mark():
    turns = CancelTurns()
    assert handled("quit", turns) is False
    assert turns.settled_calls == [("quit", None)]

@pytest.mark.parametrize("error_line", ["killtask task_1", "kill coder_1"])
def test_a_cancel_command_that_fails_still_settles_its_pending_mark(error_line):
    turns = CancelTurns()
    handled(error_line, turns, OkBus(error=ValueError("boom")))
    assert len(turns.settled_calls) == 1

@pytest.mark.parametrize("line, result", [("killtask task_1", True), ("kill coder_1", True), ("quit", False)])
def test_a_registry_that_fails_to_settle_does_not_break_the_command(line, result):
    turns = CancelTurns(fail=("settled",))
    assert handled(line, turns) is result
    assert len(turns.settled_calls) == 1

@pytest.mark.parametrize("line", ["pause coder_1", "pause all", "resume all", "approve gw_1", "state task_1", "help", "bogus",
                                  "killtask", "kill", "killtask bad!id", "quit now", ""])
def test_handling_other_or_malformed_lines_settles_nothing(line):
    turns = CancelTurns()
    handled(line, turns)
    assert turns.settled_calls == []

def test_handling_a_cancel_command_without_a_turn_registry_works():
    assert handled("killtask task_1", None) is True
    assert handled("quit", None) is False

def test_urgent_never_settles_a_pending_mark():
    turns = CancelTurns()
    console, *_ = make(turns)
    console.urgent("killtask task_1")
    console.urgent("quit")
    assert turns.settled_calls == []
