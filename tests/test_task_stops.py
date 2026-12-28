import pytest
from harness.bus import HUMAN_ID
from harness.gateway import Status
from harness.policy import parse_policy
from harness.roles import Role
from test_bus_turns import expired
from test_console import FILE, act, fake_console, start, world
from test_gateway import ctx, make, make_policy, read, ws
from test_task_calls import console_for

# Task dừng vì hết giờ hoặc hết ngân sách tool phải hiện trên console kèm cách chạy tiếp, như khi hết hop hoặc hết số lần gọi.

TIME = "task {} stopped: time limit of {}s reached; extend {} <seconds> continues it\n"
TOOL = "task {} stopped: {} used {}/{} tool calls; raise-budget {} {} <n> continues it\n"

def reads(n):
    return [act("fs.read", path=FILE) for _ in range(n)]

# ---------- hết giờ ----------

def overdue(log):
    """Task_1 đã dùng 30 giây trên trần 10."""
    bus, clock = expired(log)
    bus._time_used["task_1"] = 30.0
    return bus, clock

def test_a_time_stop_is_handed_out_once(log):
    bus, _ = expired(log)
    assert bus.take_time_stops() == [("task_1", 10)]
    assert bus.take_time_stops() == []

def test_every_task_out_of_time_is_reported_in_order(log):
    bus, _ = expired(log)
    bus.post_human("coder_1", "go", "task_0")
    bus.run()
    assert bus.take_time_stops() == [("task_1", 10), ("task_0", 10)]

def test_a_running_task_has_no_time_stop(log):
    bus, _ = expired(log)
    bus.take_time_stops()
    bus.post_human("coder_1", "go", "task_2")
    bus.set_task_time_limit("task_2", 100)
    bus.run()
    assert bus.take_time_stops() == []

def test_a_task_that_runs_out_again_is_reported_with_the_new_limit(log):
    bus, _ = expired(log)
    bus.take_time_stops()
    bus.extend_task("task_1", 5, HUMAN_ID)
    bus.post_human("coder_1", "more", "task_1")
    bus.run()
    assert bus.take_time_stops() == [("task_1", 15)]

def test_an_extension_that_is_too_short_is_reported_again(log):
    bus, _ = overdue(log)
    bus.take_time_stops()
    bus.extend_task("task_1", 5, HUMAN_ID)
    assert bus.task_state("task_1") == "paused_time"
    assert bus.take_time_stops() == [("task_1", 15)]

def test_an_extension_that_is_enough_is_not_reported(log):
    bus, _ = overdue(log)
    bus.take_time_stops()
    bus.extend_task("task_1", 100, HUMAN_ID)
    assert bus.take_time_stops() == []

def test_a_stop_that_was_lifted_before_it_was_shown_is_not_reported(log):
    bus, _ = expired(log)
    bus.extend_task("task_1", 100, HUMAN_ID)
    assert bus.take_time_stops() == []

def test_a_killed_task_has_no_time_stop(log):
    bus, _ = expired(log)
    bus.kill_task("task_1")
    assert bus.take_time_stops() == []

def test_the_console_says_that_time_ran_out_and_how_to_go_on(log):
    bus, _ = expired(log)
    bus.take_time_stops()
    bus.post_human("coder_1", "go", "task_2")
    code, text = console_for(bus, log)
    assert code == 0 and text.count(TIME.format("task_2", 10, "task_2")) == 1 and "task_1" not in text

def test_the_extend_command_of_the_notice_works(log):
    bus, _ = expired(log)
    _, text = console_for(bus, log, "extend task_1 100")
    assert "ok extend task_1 total=110\n" in text and bus.task_state("task_1") == "running"

# ---------- hết ngân sách tool ----------

def test_a_paused_result_says_how_much_was_used(make):
    gw = make(policy=make_policy(max_calls=1))
    assert gw.execute(ctx(), read(FILE)).budget is None
    result = gw.execute(ctx(), read(FILE))
    assert (result.status, result.budget) == (Status.PAUSED, (1, 1))

def test_the_budget_of_a_paused_result_counts_what_the_owner_added(make):
    gw = make(policy=make_policy(max_calls=1))
    gw.execute(ctx(), read(FILE))
    gw.raise_budget(Role.CODER, "task_1", 2, "owner")
    gw.execute(ctx(), read(FILE))
    gw.execute(ctx(), read(FILE))
    assert gw.execute(ctx(), read(FILE)).budget == (3, 3)

def test_a_tool_stop_is_handed_out_once(world):
    w = world(coder=[reads(3)], max_calls=1)
    start(w)
    assert w.bus.task_state("task_1") == "paused_budget"
    assert w.bus.take_tool_stops() == [("task_1", "coder", 1, 1)]
    assert w.bus.take_tool_stops() == []

def test_a_task_within_its_budget_has_no_tool_stop(world):
    w = world(coder=[reads(1)], max_calls=1)
    start(w)
    assert w.bus.take_tool_stops() == []

def test_a_tool_stop_is_not_another_kind_of_stop(world):
    w = world(coder=[reads(2)], max_calls=1)
    start(w)
    assert (w.bus.take_time_stops(), w.bus.take_hop_stops(), w.bus.take_call_stops()) == ([], [], [])

def test_a_tool_stop_that_was_lifted_before_it_was_shown_is_not_reported(world):
    w = world(coder=[reads(2)], max_calls=1)
    start(w)
    w.bus.raise_tool_budget(Role.CODER, "task_1", 1, HUMAN_ID)
    assert w.bus.take_tool_stops() == []

def test_a_killed_task_has_no_tool_stop(world):
    w = world(coder=[reads(2)], max_calls=1)
    start(w)
    w.bus.kill_task("task_1")
    assert w.bus.take_tool_stops() == []

def test_the_console_says_that_the_tool_budget_is_spent_and_how_to_go_on(world, log):
    w = world(coder=[reads(2)], max_calls=1)
    w.bus.post_human("coder_1", "go", "task_1")
    code, text = console_for(w.bus, log)
    assert code == 0 and text.count(TOOL.format("task_1", "coder", 1, 1, "coder", "task_1")) == 1

def test_the_raise_budget_command_of_the_notice_works(world, log):
    w = world(coder=[reads(3), reads(2)], max_calls=1)
    start(w)
    _, text = console_for(w.bus, log, "raise-budget coder task_1 1")
    assert "ok raise-budget coder task_1 total=1\n" in text
    assert text.count(TOOL.format("task_1", "coder", 2, 2, "coder", "task_1")) == 1

def test_the_notice_is_printed_once(world):
    w = world(coder=[reads(2)], max_calls=1)
    w.bus.post_human("coder_1", "go", "task_1")
    for _ in range(3):
        w.console._step()
    assert w.out.getvalue().count(TOOL.format("task_1", "coder", 1, 1, "coder", "task_1")) == 1

# ---------- cách in ----------

@pytest.mark.parametrize("take, stop, line", [
    ("take_time_stops", ("t\x1b", 10), TIME.format("t\\x1b", 10, "t\\x1b")),
    ("take_tool_stops", ("t\x1b", "coder", 7, 5), TOOL.format("t\\x1b", "coder", 7, 5, "coder", "t\\x1b")),
])
def test_a_notice_escapes_the_task_and_keeps_the_numbers_in_order(monkeypatch, take, stop, line):
    bus, out, console = fake_console()
    monkeypatch.setattr(bus, take, lambda: [stop])
    console._step()
    assert out.getvalue() == line

# ---------- task đã báo cáo ----------

def finished(world):
    """Lead hết ngân sách tool rồi báo cáo ngay trong cùng một lượt."""
    w = world(lead=[[*reads(2), act("task.report", body="done")]], policy=lead_policy())
    start(w, to="lead_1")
    return w

def lead_policy():
    return parse_policy({
        "version": 1, "forbidden_paths": [".harness/**"],
        "roles": {"lead": {"actions": ["task.report", "fs.read"], "fs_read": ["workspace/**"], "max_tool_calls": 1}},
    })

def test_a_reported_task_is_not_called_stopped_until_it_is_reopened(world):
    w = finished(world)
    assert w.bus.task_state("task_1") == "awaiting_merge" and w.bus.take_tool_stops() == []
    w.bus.post_human("lead_1", "one more thing", "task_1")
    assert w.bus.take_tool_stops() == [("task_1", "lead", 1, 1)]
    assert w.bus.take_tool_stops() == []
