import io
from types import SimpleNamespace
import pytest
from harness.approvals import ApprovalError
from harness.bus import BusError
from harness.console import Console
from harness.gateway import GatewayError
from harness.tui import TuiConsole
from test_console import FakeBus, FakeGateway, FakeLog

# 3.95: `approve`, `deny` không kèm mã, hoặc kèm mã không còn chờ, thì nói đang có gì chờ.

NAMES = ["approve", "approve-rest", "deny", "deny-pause"]
NOTHING = "nothing is waiting for approval"

def request(path="a.py"):
    return SimpleNamespace(agent_id="coder_1", task_id="task_1", action="fs.delete", args_hash="a" * 64, args={"path": path})

def typed(line, *waiting, error=None):
    bus, out = FakeBus(), io.StringIO()
    bus.waiting = list(waiting)
    if error is not None:
        bus.errors[line.split()[0].replace("deny-pause", "deny_and_pause").replace("-", "_")] = error
    Console(bus, FakeGateway({name: request() for name in waiting}), FakeLog(), out).handle(line)
    return out.getvalue().splitlines(), [call[0] for call in bus.calls if call[0] != "pending_approvals"]

@pytest.mark.parametrize("name", NAMES)
def test_without_an_id_and_with_nothing_waiting_it_says_so(name):
    assert typed(name) == ([NOTHING], [])

@pytest.mark.parametrize("name", NAMES)
def test_without_an_id_the_only_request_is_shown_and_never_decided(name):
    lines, calls = typed(name, "act_001")
    assert len(lines) == 2 and lines[0].startswith("act_001 agent=coder_1 task=task_1 action=fs.delete")
    assert lines[1] == "next: approve act_001 or deny act_001" and calls == []

@pytest.mark.parametrize("letter", ["a", "d"])
def test_the_short_names_answer_the_same_way(letter):
    assert typed(letter)[0] == [NOTHING]

def test_every_waiting_request_gets_its_own_next_line():
    lines, _ = typed("approve", "act_001", "act_002")
    assert lines[1::2] == ["next: approve act_001 or deny act_001", "next: approve act_002 or deny act_002"]

@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("error", [ApprovalError("unknown_request", "x"), BusError("unknown_request", "x"), ApprovalError("expired", "x"), BusError("bad_state", "x")])
def test_an_id_that_does_not_wait_is_named_and_the_waiting_ones_follow(name, error):
    lines, _ = typed(f"{name} act_009", "act_001", error=error)
    assert lines[:2] == [f"error {error.code}", "act_009 is not waiting for approval"] and lines[3] == "next: approve act_001 or deny act_001"

def test_an_id_that_does_not_wait_when_nothing_does():
    assert typed("approve act_009", error=BusError("unknown_request", "x"))[0] == ["error unknown_request", "act_009 is not waiting for approval", NOTHING]

def test_a_refusal_for_another_reason_does_not_say_that_the_request_is_gone():
    assert typed("approve-rest act_001", "act_001", error=ApprovalError("task_tainted", "x"))[0] == ["error task_tainted"]

def test_a_log_failure_is_still_fatal():
    with pytest.raises(GatewayError):
        typed("approve act_001", "act_001", error=GatewayError("log_failed", "x"))

@pytest.mark.parametrize("line", ["approve <id>", "approve a b", "deny bad/id"])
def test_a_malformed_id_is_refused_and_followed_by_what_waits(line):
    lines, calls = typed(line, "act_001")
    assert lines[0] == "error bad_arguments" and lines[2] == "next: approve act_001 or deny act_001" and calls == []

def test_other_commands_keep_the_short_error():
    assert typed("pause", "act_001")[0] == ["error bad_arguments"]

def test_the_split_screen_shows_the_commands_with_their_slash():
    events, bus = [], FakeBus()
    bus.waiting = ["act_001"]
    gateway = FakeGateway({"act_001": request()})
    gateway.unapplied = lambda: []
    bus.history = ()
    TuiConsole(bus, gateway, FakeLog(), post=lambda *event: events.append(event)).handle("approve")
    assert ("result", "next: /approve act_001 or /deny act_001", None) in events
