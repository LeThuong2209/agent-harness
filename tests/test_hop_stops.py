import pytest
from harness.bus import Bus
from harness.mock import MockAgent
from harness.roles import Role
from test_task_calls import chatty, console_for
from test_threat_model import say

# Sau 4E: task dừng vì hop phải hiện trên console kèm cách chạy tiếp, như khi hết số lần gọi (4B).

LINE = "task {} stopped: hop {} is over the limit {}; resume-task {} <n> continues it\n"

@pytest.fixture
def stopped(log):
    """Task_1 dừng ở hop 3 vì trần là 2."""
    bus = Bus(log, max_hop=2)
    bus.chatters = chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    bus.run()
    return bus

def test_the_stop_is_handed_out_once(stopped):
    assert stopped.task_state("task_1") == "paused_budget"
    assert stopped.take_hop_stops() == [("task_1", 3, 2)]
    assert stopped.take_hop_stops() == []

def test_a_quiet_task_has_no_stop(log):
    bus = Bus(log, max_hop=1000)
    chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    bus.step()
    assert bus.take_hop_stops() == []

def test_a_task_that_goes_over_again_is_reported_with_the_new_limit(stopped):
    stopped.take_hop_stops()
    stopped.resume_task("task_1", 2)
    stopped.run()
    assert stopped.take_hop_stops() == [("task_1", 5, 4)]

def test_every_task_is_reported_in_the_order_it_stopped(stopped):
    stopped.post_human("lead_1", "go", "task_2")
    stopped.run()
    assert stopped.take_hop_stops() == [("task_1", 3, 2), ("task_2", 3, 2)]

def test_several_messages_over_the_limit_are_one_stop(log):
    bus = Bus(log, max_hop=0)
    bus.register("lead_1", Role.LEAD, MockAgent([[say("coder_1"), say("coder_1")]]))
    bus.register("coder_1", Role.CODER, MockAgent([]))
    bus.post_human("lead_1", "go", "task_1")
    bus.run()
    assert bus.held == 2 and bus.take_hop_stops() == [("task_1", 1, 0)]

def test_a_task_out_of_calls_is_not_reported_as_out_of_hops(log):
    bus = Bus(log, max_hop=1000)
    chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    bus.set_task_call_limit("task_1", 2)
    bus.run()
    assert bus.take_hop_stops() == [] and bus.take_call_stops() == [("task_1", 2, 2)]

def test_the_log_still_has_one_alert(stopped, alerts):
    assert alerts("hop_limit_exceeded") == [{"reason": "hop_limit_exceeded", "task_id": "task_1", "hop": 3, "max_hop": 2}]

def test_the_console_says_that_the_task_stopped_and_how_to_go_on(log):
    bus = Bus(log, max_hop=2)
    chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    code, text = console_for(bus, log)
    assert code == 0 and text.count(LINE.format("task_1", 3, 2, "task_1")) == 1

def test_the_command_in_the_notice_works(stopped, log):
    _, text = console_for(stopped, log, "resume-task task_1 2")
    assert "ok resume-task task_1 2\n" in text and LINE.format("task_1", 5, 4, "task_1") in text
