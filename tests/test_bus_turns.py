import io
import threading
import time
from types import SimpleNamespace
import pytest
import harness.bus as bus_module
from harness.approvals import RequestState
from harness.bus import HUMAN_ID, Bus, BusError
from harness.console import Console
from harness.gateway import Rule, Status, ToolResult
from harness.mock import MockAgent
from harness.roles import Role

# Bước D2: `TurnCancels` (Event cho từng lượt), trần thời gian theo task (#3), `extend_task` và lệnh `extend`.
# Các ca tích hợp với Gateway thật và Event giữa các lượt nằm ở `test_threat_model.py` (khối #D).

MAX_LIMIT = 86400

# Nhập theo mô-đun để pytest vẫn thu thập được khi `TurnCancels` chưa có: mỗi test đỏ riêng thay vì lỗi thu thập.

def TurnCancels():
    return bus_module.TurnCancels()

class Clock:
    def __init__(self, now=100.0):
        self.now = now

    def __call__(self):
        return self.now

class CancelGateway:
    """Gateway giả nhận `cancel=`: ghi lại từng lời gọi `execute`."""
    def __init__(self, on_execute=None):
        self.calls = []
        self.on_execute = on_execute

    def execute(self, context, action, cancel=None):
        self.calls.append((context, action, cancel))
        if self.on_execute is not None:
            self.on_execute(len(self.calls), cancel)
        return ToolResult(Status.EXECUTED, Rule.ALLOWED, f"gw_{len(self.calls):04d}")

    def task_tainted(self, task_id):
        return 0

    def agent_killed(self, agent_id):
        return {"cancelled": 0, "grants": 0}

    def task_killed(self, task_id):
        return {"cancelled": 0, "grants": 0}

class OldGateway(CancelGateway):
    """Gateway cũ không có tham số `cancel`: bus không đặt `turns` thì không được truyền `cancel=`."""
    def execute(self, context, action):
        self.calls.append((context, action, None))
        return ToolResult(Status.EXECUTED, Rule.ALLOWED, f"gw_{len(self.calls):04d}")

def act(name="fs.read", **args):
    return {"kind": "action", "action": name, "args": args or {"path": "workspace/a.py"}}

def say(to, body="hi"):
    return {"kind": "message", "to": to, "type": "task", "body": body}

def add(bus, agent_id, role, script=None):
    agent = MockAgent([] if script is None else script)
    bus.register(agent_id, role, agent)
    return agent

def code_of(call, *args, **kwargs):
    with pytest.raises(BusError) as info:
        call(*args, **kwargs)
    return info.value.code

def expired(log, limit=10, **options):
    """Bus có một task đã hết giờ: lượt đầu tốn đúng `limit` giây."""
    clock = Clock()

    def coder(message, context):
        clock.now += limit
        return []

    bus = Bus(log, task_time_limit=limit, clock=clock, **options)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert bus.task_state("task_1") == "paused_time"
    return bus, clock

# ---------- TurnCancels ----------

def test_begin_returns_a_new_unset_event_each_time():
    turns = TurnCancels()
    first, second = turns.begin("coder_1", "task_1"), turns.begin("coder_1", "task_1")
    assert isinstance(first, threading.Event) and isinstance(second, threading.Event)
    assert first is not second
    assert not first.is_set() and not second.is_set()

def test_cancel_task_sets_only_the_live_turns_of_that_task():
    turns = TurnCancels()
    mine, other = turns.begin("coder_1", "task_1"), turns.begin("coder_1", "task_2")
    assert turns.cancel_task("task_1") == 1
    assert mine.is_set() and not other.is_set()

def test_cancel_agent_sets_only_the_live_turns_of_that_agent():
    turns = TurnCancels()
    mine, other = turns.begin("coder_1", "task_1"), turns.begin("lead_1", "task_1")
    assert turns.cancel_agent("coder_1") == 1
    assert mine.is_set() and not other.is_set()

def test_cancel_all_sets_every_live_turn():
    turns = TurnCancels()
    events = [turns.begin("coder_1", "task_1"), turns.begin("lead_1", "task_2")]
    assert turns.cancel_all() == 2
    assert all(event.is_set() for event in events)

@pytest.mark.parametrize("call", [
    lambda t: t.cancel_task("task_1"), lambda t: t.cancel_agent("coder_1"), lambda t: t.cancel_all(),
])
def test_cancel_with_no_live_turn_returns_zero(call):
    assert call(TurnCancels()) == 0

def test_a_turn_that_ended_is_not_cancelled_or_counted():
    turns = TurnCancels()
    event = turns.begin("coder_1", "task_1")
    turns.end(event)
    assert turns.cancel_agent("coder_1") == 0
    assert turns.cancel_task("task_1") == 0
    assert turns.cancel_all() == 0
    assert not event.is_set()

def test_cancelling_twice_counts_a_turn_only_once():
    turns = TurnCancels()
    turns.begin("coder_1", "task_1")
    assert turns.cancel_agent("coder_1") == 1
    assert turns.cancel_agent("coder_1") == 0

def test_ending_a_turn_twice_or_an_unknown_event_is_harmless():
    turns = TurnCancels()
    event = turns.begin("coder_1", "task_1")
    turns.end(event)
    turns.end(event)
    turns.end(threading.Event())

def test_several_turns_of_one_agent_are_all_cancelled():
    turns = TurnCancels()
    events = [turns.begin("coder_1", "task_1"), turns.begin("coder_1", "task_2")]
    assert turns.cancel_agent("coder_1") == 2
    assert all(event.is_set() for event in events)

# Dấu chờ: lệnh hủy `urgent` thấy trước khi lượt kế tiếp bắt đầu (khe giữa `get_nowait` và `begin`).

@pytest.mark.parametrize("cancel, agent, task", [
    (lambda t: t.cancel_agent("coder_1"), "coder_1", "task_1"),
    (lambda t: t.cancel_task("task_1"), "coder_1", "task_1"),
    (lambda t: t.cancel_all(), "coder_1", "task_1"),
    (lambda t: t.cancel_agent("coder_1"), "coder_1", "task_9"),
    (lambda t: t.cancel_task("task_1"), "lead_1", "task_1"),
])
def test_a_cancel_with_no_live_turn_leaves_a_mark_that_the_next_matching_turn_finds_already_set(cancel, agent, task):
    turns = TurnCancels()
    cancel(turns)
    assert turns.begin(agent, task).is_set()

@pytest.mark.parametrize("cancel", [
    lambda t: t.cancel_agent("coder_1"), lambda t: t.cancel_task("task_1"),
])
def test_a_mark_does_not_touch_turns_of_other_agents_or_tasks(cancel):
    turns = TurnCancels()
    cancel(turns)
    assert not turns.begin("lead_1", "task_2").is_set()

@pytest.mark.parametrize("name, target, cancel", [
    ("kill", "coder_1", lambda t: t.cancel_agent("coder_1")),
    ("killtask", "task_1", lambda t: t.cancel_task("task_1")),
    ("quit", None, lambda t: t.cancel_all()),
])
def test_settled_removes_the_mark(name, target, cancel):
    turns = TurnCancels()
    cancel(turns)
    turns.settled(name, target)
    assert not turns.begin("coder_1", "task_1").is_set()

def test_a_mark_stays_until_it_is_settled():
    turns = TurnCancels()
    turns.cancel_agent("coder_1")
    assert turns.begin("coder_1", "task_1").is_set()
    assert turns.begin("coder_1", "task_2").is_set()

def test_repeated_cancels_need_the_same_number_of_settles():
    turns = TurnCancels()
    turns.cancel_agent("coder_1")
    turns.cancel_agent("coder_1")
    turns.settled("kill", "coder_1")
    assert turns.begin("coder_1", "task_1").is_set()
    turns.settled("kill", "coder_1")
    assert not turns.begin("coder_1", "task_1").is_set()

def test_settling_a_mark_that_does_not_exist_is_harmless_and_does_not_go_negative():
    turns = TurnCancels()
    turns.settled("kill", "coder_1")
    turns.settled("quit", None)
    turns.cancel_agent("coder_1")
    assert turns.begin("coder_1", "task_1").is_set()

def test_settling_one_kind_does_not_remove_another():
    turns = TurnCancels()
    turns.cancel_agent("coder_1")
    turns.cancel_task("task_1")
    turns.settled("kill", "coder_1")
    assert turns.begin("lead_1", "task_1").is_set()
    turns.settled("killtask", "task_1")
    assert not turns.begin("lead_1", "task_1").is_set()

def test_a_cancel_that_hit_a_live_turn_still_leaves_a_mark_for_the_next_one():
    turns = TurnCancels()
    live = turns.begin("coder_1", "task_1")
    assert turns.cancel_agent("coder_1") == 1
    turns.end(live)
    assert turns.begin("coder_1", "task_1").is_set()

def test_a_mark_made_by_cancel_for_an_unknown_task_does_not_poison_after_it_is_settled():
    turns = TurnCancels()
    turns.cancel_task("task_unknown")
    turns.settled("killtask", "task_unknown")
    assert not turns.begin("coder_1", "task_unknown").is_set()

def test_turn_cancels_survives_many_threads():
    turns = TurnCancels()
    errors = []

    def worker(index):
        try:
            for _ in range(200):
                event = turns.begin(f"agent_{index % 3}", f"task_{index % 2}")
                turns.cancel_task("task_0")
                turns.cancel_agent("agent_1")
                turns.settled("killtask", "task_0")
                turns.settled("kill", "agent_1")
                turns.end(event)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert errors == []
    assert turns.cancel_all() == 0

# ---------- cấu hình Bus ----------

@pytest.mark.parametrize("bad", [0, -1, True, False, 1.5, "10", MAX_LIMIT + 1, 10 ** 400, float("nan")])
def test_a_bad_task_time_limit_is_rejected(log, bad):
    assert code_of(Bus, log, task_time_limit=bad) == "bad_config"

@pytest.mark.parametrize("good", [None, 1, 10, MAX_LIMIT])
def test_a_good_task_time_limit_is_accepted(log, good):
    Bus(log, task_time_limit=good)

@pytest.mark.parametrize("bad", [None, "now", 1, object()])
def test_a_clock_that_is_not_callable_is_rejected(log, bad):
    assert code_of(Bus, log, clock=bad) == "bad_config"

@pytest.mark.parametrize("bad", ["turns", 1, object(), {"begin": 1}])
def test_a_turn_registry_that_is_not_a_turn_cancels_is_rejected(log, bad):
    assert code_of(Bus, log, turns=bad) == "bad_config"

def test_the_default_bus_has_no_time_limit(log):
    clock = Clock()

    def coder(message, context):
        clock.now += 10 ** 6
        return []

    bus = Bus(log, clock=clock)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    bus.post_human("coder_1", "again", "task_1")
    bus.run()
    assert bus.task_state("task_1") == "running"

# ---------- trần theo task ----------

def test_a_task_under_the_limit_keeps_running(log):
    clock = Clock()

    def coder(message, context):
        clock.now += 9
        return []

    bus = Bus(log, task_time_limit=10, clock=clock)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert bus.task_state("task_1") == "running"

def test_a_task_that_reaches_the_limit_is_paused_for_time(log):
    bus, _ = expired(log)
    assert bus.task_state("task_1") == "paused_time"

def test_a_message_held_by_the_time_limit_is_not_delivered(log):
    bus, _ = expired(log)
    coder = bus._agents["coder_1"].adapter
    bus.post_human("coder_1", "more", "task_1")
    assert bus.run() == 0
    assert len(coder.received) == 1
    assert bus.held == 1

def test_the_time_limit_alert_is_logged_once_without_content(log, alerts):
    bus, _ = expired(log)
    bus.post_human("coder_1", "MARKER-SECRET", "task_1")
    bus.run()
    found = alerts("time_limit_exceeded")
    assert len(found) == 1
    assert (found[0]["task_id"], found[0]["limit"]) == ("task_1", 10)
    assert "MARKER-SECRET" not in str(found)

def test_another_task_of_the_same_agent_is_not_paused(log):
    bus, _ = expired(log)
    bus.post_human("coder_1", "fresh", "task_2")
    bus.set_task_time_limit("task_2", 100)
    bus.run()
    assert bus.task_state("task_2") == "running"
    assert len(bus._agents["coder_1"].adapter.received) == 2

def test_set_task_time_limit_overrides_the_default_for_that_task_only(log):
    clock = Clock()

    def coder(message, context):
        clock.now += 6
        return []

    bus = Bus(log, task_time_limit=100, clock=clock)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.post_human("coder_1", "go", "task_2")
    bus.set_task_time_limit("task_1", 5)
    bus.run()
    assert bus.task_state("task_1") == "paused_time"
    assert bus.task_state("task_2") == "running"

def test_set_task_time_limit_works_on_a_bus_without_a_default(log):
    clock = Clock()

    def coder(message, context):
        clock.now += 6
        return []

    bus = Bus(log, clock=clock)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.set_task_time_limit("task_1", 5)
    bus.run()
    assert bus.task_state("task_1") == "paused_time"

def test_set_task_time_limit_for_an_unknown_task_is_refused(log):
    assert code_of(Bus(log).set_task_time_limit, "task_9", 5) == "unknown_task"

def test_set_task_time_limit_for_a_killed_task_is_refused(log):
    bus = Bus(log)
    add(bus, "coder_1", Role.CODER)
    bus.post_human("coder_1", "go", "task_1")
    bus.kill_task("task_1")
    assert code_of(bus.set_task_time_limit, "task_1", 5) == "task_killed"

@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "5", None, MAX_LIMIT + 1])
def test_set_task_time_limit_refuses_a_bad_value(log, bad):
    bus = Bus(log)
    add(bus, "coder_1", Role.CODER)
    bus.post_human("coder_1", "go", "task_1")
    assert code_of(bus.set_task_time_limit, "task_1", bad) == "bad_config"

def test_the_time_limit_is_logged_once_in_the_control_log_when_set(log, events):
    bus = Bus(log)
    add(bus, "coder_1", Role.CODER)
    bus.post_human("coder_1", "go", "task_1")
    bus.set_task_time_limit("task_1", 5)
    record, = [e["data"] for e in events("control") if e["data"].get("command") == "set_task_time_limit"]
    assert (record["task_id"], record["seconds"]) == ("task_1", 5)

# ---------- lượt có Event ----------

def test_a_bus_with_turns_gives_the_adapter_an_event_and_the_gateway_the_same_one(log):
    seen = []
    gateway = CancelGateway()

    def coder(message, context):
        seen.append(context.cancel)
        return [act()]

    bus = Bus(log, gateway=gateway, turns=TurnCancels())
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert isinstance(seen[0], threading.Event)
    assert gateway.calls[0][2] is seen[0]

def test_a_bus_without_turns_or_limit_passes_no_event_and_no_cancel_argument(log):
    seen = []
    gateway = OldGateway()

    def coder(message, context):
        seen.append(context.cancel)
        return [act()] if message.from_ == HUMAN_ID else []

    bus = Bus(log, gateway=gateway)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert seen and set(seen) == {None}
    assert len(gateway.calls) == 1

def test_each_turn_gets_its_own_event(log):
    seen = []

    def coder(message, context):
        seen.append(context.cancel)
        return []

    bus = Bus(log, turns=TurnCancels())
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "one", "task_1")
    bus.post_human("coder_1", "two", "task_1")
    bus.run()
    assert len(seen) == 2 and seen[0] is not seen[1]

def test_the_turn_is_live_for_cancel_while_the_adapter_runs_and_over_afterwards(log):
    turns = TurnCancels()
    hits = []

    def coder(message, context):
        hits.append(turns.cancel_agent("coder_1"))
        return []

    bus = Bus(log, turns=turns)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert hits == [1]
    assert turns.cancel_agent("coder_1") == 0

def test_the_turn_ends_even_when_the_adapter_raises(log):
    turns = TurnCancels()

    def coder(message, context):
        raise RuntimeError("boom")

    bus = Bus(log, turns=turns)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert turns.cancel_all() == 0

def test_a_turn_cancelled_while_the_adapter_ran_drops_its_actions_and_messages(log, alerts):
    turns = TurnCancels()
    gateway = CancelGateway()

    def coder(message, context):
        turns.cancel_agent("coder_1")
        return [act(), say("lead_1")]

    bus = Bus(log, gateway=gateway, turns=turns)
    add(bus, "coder_1", Role.CODER, coder)
    lead = add(bus, "lead_1", Role.LEAD)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert gateway.calls == []
    assert lead.received == []
    assert len(alerts("turn_cancelled")) == 1

def test_a_cancel_mark_made_before_the_turn_starts_drops_the_whole_turn(log, alerts):
    turns = TurnCancels()
    gateway = CancelGateway()
    bus = Bus(log, gateway=gateway, turns=turns)
    add(bus, "coder_1", Role.CODER, lambda m, c: [act()])
    bus.post_human("coder_1", "go", "task_1")
    turns.cancel_agent("coder_1")
    bus.run()
    assert gateway.calls == []
    assert len(alerts("turn_cancelled")) == 1

def test_the_turn_cancelled_alert_has_no_content(log, alerts):
    turns = TurnCancels()
    bus = Bus(log, gateway=CancelGateway(), turns=turns)
    add(bus, "coder_1", Role.CODER, lambda m, c: [act()])
    bus.post_human("coder_1", "MARKER-SECRET", "task_1")
    turns.cancel_agent("coder_1")
    bus.run()
    found = alerts("turn_cancelled")
    assert (found[0]["agent"], found[0]["task_id"]) == ("coder_1", "task_1")
    assert "MARKER-SECRET" not in str(found)

def test_a_cancel_between_two_actions_stops_only_the_second(log):
    gateway = CancelGateway(on_execute=lambda n, cancel: cancel.set() if n == 1 else None)
    bus = Bus(log, gateway=gateway, turns=TurnCancels())
    add(bus, "coder_1", Role.CODER, lambda m, c: [act(), act()] if m.from_ == HUMAN_ID else [])
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert len(gateway.calls) == 1

def test_a_cancel_of_one_turn_does_not_cancel_the_next_turn_of_the_same_agent(log):
    turns = TurnCancels()
    gateway = CancelGateway()

    def coder(message, context):
        if message.body == "one":
            turns.cancel_agent("coder_1")
        return [act()] if message.from_ == HUMAN_ID else []

    bus = Bus(log, gateway=gateway, turns=turns)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "one", "task_1")
    bus.run()
    assert gateway.calls == []
    turns.settled("kill", "coder_1")
    bus.post_human("coder_1", "two", "task_1")
    bus.run()
    assert len(gateway.calls) == 1

def test_a_turn_over_the_time_limit_while_running_is_cancelled_by_the_timer(log):
    seen = []

    def coder(message, context):
        seen.append(context.cancel)
        context.cancel.wait(10)
        return [act()]

    gateway = CancelGateway()
    bus = Bus(log, gateway=gateway, task_time_limit=1)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    started = time.monotonic()
    bus.run()
    assert time.monotonic() - started < 8
    assert seen[0].is_set()
    assert gateway.calls == []
    assert bus.task_state("task_1") == "paused_time"

def test_the_timer_of_a_turn_that_finished_in_time_does_not_cancel_anything_later(log):
    seen = []

    def coder(message, context):
        seen.append(context.cancel)
        return []

    bus = Bus(log, task_time_limit=1)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    time.sleep(1.4)
    assert not seen[0].is_set()
    assert bus.task_state("task_1") == "running"

# ---------- extend_task ----------

def test_extend_task_adds_seconds_resumes_the_task_and_returns_the_total(log):
    bus, _ = expired(log)
    assert bus.extend_task("task_1", 5, HUMAN_ID) == 15
    assert bus.task_state("task_1") == "running"

def test_extend_task_releases_held_messages(log):
    bus, _ = expired(log)
    bus.post_human("coder_1", "more", "task_1")
    bus.run()
    assert bus.held == 1
    bus.extend_task("task_1", 5, HUMAN_ID)
    assert bus.held == 0 and bus.pending == 1

def test_extending_twice_adds_up(log):
    bus, clock = expired(log)
    assert bus.extend_task("task_1", 5, HUMAN_ID) == 15
    bus.post_human("coder_1", "again", "task_1")
    bus.run()
    assert bus.task_state("task_1") == "paused_time"
    assert bus.extend_task("task_1", 1, HUMAN_ID) == 16

def test_extend_task_is_logged_with_who_and_how_much(log, events):
    bus, _ = expired(log)
    bus.extend_task("task_1", 5, HUMAN_ID)
    record, = [e["data"] for e in events("control") if e["data"].get("command") == "extend"]
    assert record == {"command": "extend", "task_id": "task_1", "seconds": 5, "total": 15, "by": HUMAN_ID}

def test_extend_task_leaves_other_pause_reasons_alone(log):
    bus, _ = expired(log, max_hop=0)
    bus.post_human("coder_1", "more", "task_1")
    bus.extend_task("task_1", 5, HUMAN_ID)
    bus.pause("coder_1")
    bus.run()
    assert bus.held == 1

@pytest.mark.parametrize("actor", ["coder_1", "lead_1", "harness", "all", "", None, 1, True])
def test_extend_task_refuses_anyone_but_the_project_owner(log, events, actor):
    bus, _ = expired(log)
    assert code_of(bus.extend_task, "task_1", 5, actor) == "bad_approver"
    assert bus.task_state("task_1") == "paused_time"
    assert not any(e["data"].get("command") == "extend" for e in events("control"))

@pytest.mark.parametrize("bad", [0, -1, True, False, 1.5, "5", None])
def test_extend_task_refuses_a_bad_amount(log, bad):
    bus, _ = expired(log)
    assert code_of(bus.extend_task, "task_1", bad, HUMAN_ID) == "bad_extra"
    assert bus.task_state("task_1") == "paused_time"

def test_extend_task_cannot_go_over_the_total_limit(log):
    bus, _ = expired(log, limit=MAX_LIMIT - 1)
    assert code_of(bus.extend_task, "task_1", 2, HUMAN_ID) == "bad_config"
    assert bus.task_state("task_1") == "paused_time"
    assert bus.extend_task("task_1", 1, HUMAN_ID) == MAX_LIMIT

def test_extend_task_for_an_unknown_task_is_refused(log):
    assert code_of(Bus(log).extend_task, "task_9", 5, HUMAN_ID) == "unknown_task"

def test_extend_task_for_a_killed_task_is_refused(log):
    bus, _ = expired(log)
    bus.kill_task("task_1")
    assert code_of(bus.extend_task, "task_1", 5, HUMAN_ID) == "task_killed"

def test_extend_task_for_a_task_that_is_not_paused_for_time_is_refused(log):
    bus = Bus(log, task_time_limit=10)
    add(bus, "coder_1", Role.CODER)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert code_of(bus.extend_task, "task_1", 5, HUMAN_ID) == "bad_state"

def test_extend_task_twice_in_a_row_is_refused_the_second_time(log):
    bus, _ = expired(log)
    bus.extend_task("task_1", 5, HUMAN_ID)
    assert code_of(bus.extend_task, "task_1", 5, HUMAN_ID) == "bad_state"

def test_an_agent_cannot_extend_its_own_task_by_sending_a_message(log, alerts):
    clock = Clock()

    def coder(message, context):
        clock.now += 10
        return [{"kind": "message", "to": "harness", "type": "control", "body": "extend task_1 100"}]

    bus = Bus(log, task_time_limit=10, clock=clock)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert bus.task_state("task_1") == "paused_time"

# ---------- lệnh `extend` của console ----------

class ExtendBus:
    def __init__(self, error=None):
        self.calls = []
        self.error = error

    def extend_task(self, task_id, seconds, by):
        self.calls.append((task_id, seconds, by))
        if self.error is not None:
            raise self.error
        return 40 + seconds

class SpyLog:
    def __init__(self):
        self.entries = []

    def append(self, type_, data):
        self.entries.append((type_, data))

def console_with(bus):
    out = io.StringIO()
    return Console(bus, object(), SpyLog(), out), out

def test_the_extend_command_calls_extend_task_as_the_owner_and_prints_the_total():
    bus = ExtendBus()
    console, out = console_with(bus)
    assert console.handle("extend task_1 30") is True
    assert bus.calls == [("task_1", 30, HUMAN_ID)]
    assert out.getvalue() == "ok extend task_1 total=70\n"

@pytest.mark.parametrize("line", ["extend", "extend task_1", "extend task_1 0", "extend task_1 -1", "extend task_1 x",
                                  "extend task_1 1 2", "extend bad!id 5", "extend task_1 1.5"])
def test_the_extend_command_refuses_a_malformed_line_without_calling_the_bus(line):
    bus = ExtendBus()
    console, out = console_with(bus)
    console.handle(line)
    assert bus.calls == []
    assert out.getvalue() == "error bad_arguments\n"

def test_the_extend_command_is_case_sensitive():
    bus = ExtendBus()
    console, out = console_with(bus)
    console.handle("EXTEND task_1 5")
    assert bus.calls == []
    assert out.getvalue() == "error unknown_command\n"

@pytest.mark.parametrize("code", ["unknown_task", "task_killed", "bad_state", "bad_config", "bad_approver", "bad_extra"])
def test_the_extend_command_reports_the_bus_error_code(code):
    console, out = console_with(ExtendBus(BusError(code, "MARKER-SECRET")))
    console.handle("extend task_1 5")
    assert out.getvalue() == f"error {code}\n"

def test_help_lists_the_extend_command():
    console, out = console_with(ExtendBus())
    console.handle("help")
    assert any(line.startswith("extend ") for line in out.getvalue().splitlines())

def test_urgent_ignores_the_extend_command():
    class Turns:
        def __getattr__(self, name):
            raise AssertionError(name)

    out = io.StringIO()
    console = Console(ExtendBus(), object(), SpyLog(), out, None, turns=Turns())
    console.urgent("extend task_1 5")
    assert out.getvalue() == ""

def overrun(log, spent=25, limit=10):
    clock = Clock()

    def coder(message, context):
        clock.now += spent
        return []

    bus = Bus(log, task_time_limit=limit, clock=clock)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    return bus

def test_extending_less_than_the_overrun_leaves_the_task_paused_for_time(log):
    bus = overrun(log)
    assert bus.extend_task("task_1", 5, HUMAN_ID) == 15
    assert bus.task_state("task_1") == "paused_time"
    bus.post_human("coder_1", "more", "task_1")
    assert bus.run() == 0
    assert len(bus._agents["coder_1"].adapter.received) == 1

def test_extending_in_two_steps_past_the_overrun_resumes_the_task(log):
    bus = overrun(log)
    bus.extend_task("task_1", 5, HUMAN_ID)
    assert bus.extend_task("task_1", 20, HUMAN_ID) == 35
    assert bus.task_state("task_1") == "running"

def test_extending_to_exactly_the_time_already_used_leaves_the_task_paused(log):
    bus = overrun(log, spent=25, limit=10)
    bus.extend_task("task_1", 15, HUMAN_ID)
    assert bus.task_state("task_1") == "paused_time"

def test_extending_by_one_second_more_than_the_time_used_resumes_the_task(log):
    bus = overrun(log, spent=25, limit=10)
    bus.extend_task("task_1", 16, HUMAN_ID)
    assert bus.task_state("task_1") == "running"

def test_an_extension_that_leaves_the_task_paused_is_logged_and_releases_nothing(log, events):
    bus = overrun(log)
    bus.post_human("coder_1", "more", "task_1")
    bus.run()
    bus.extend_task("task_1", 5, HUMAN_ID)
    assert bus.held == 1
    record, = [e["data"] for e in events("control") if e["data"].get("command") == "extend"]
    assert record["total"] == 15

# ---------- bổ sung sau lượt phá cố ý bus.py (D) ----------

class ApprovalGateway(CancelGateway):
    """Gateway giả: lần `execute` đầu chờ duyệt; `resume` ghi lại `cancel=` nhận được."""
    def __init__(self):
        super().__init__()
        self.resumed = []

    def execute(self, context, action, cancel=None):
        self.calls.append((context, action, cancel))
        return ToolResult(Status.PENDING, Rule.NEEDS_APPROVAL, "act_001")

    def approve(self, action_id, by):
        pass

    def resume(self, action_id, context, action, cancel=None):
        self.resumed.append(cancel)
        return ToolResult(Status.EXECUTED, Rule.ALLOWED, action_id)

    def request(self, action_id):
        return SimpleNamespace(state=RequestState.PENDING)

def waiting_bus(log):
    turns = TurnCancels()
    gateway = ApprovalGateway()
    bus = Bus(log, gateway=gateway, turns=turns)
    add(bus, "coder_1", Role.CODER, lambda m, c: [act("fs.delete", path="a.py")] if m.from_ == HUMAN_ID else [])
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    return bus, turns, gateway

def test_lowering_the_limit_below_the_time_already_used_pauses_the_task_at_once(log):
    clock = Clock()

    def coder(message, context):
        clock.now += 25
        return []

    bus = Bus(log, task_time_limit=100, clock=clock)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert bus.task_state("task_1") == "running"
    bus.set_task_time_limit("task_1", 10)
    assert bus.task_state("task_1") == "paused_time"

def test_the_timer_of_a_later_turn_fires_after_the_time_that_is_left_not_the_whole_limit(log):
    waited = []

    def coder(message, context):
        if message.body == "one":
            time.sleep(0.6)
            return []
        started = time.monotonic()
        context.cancel.wait(5)
        waited.append(time.monotonic() - started)
        return []

    bus = Bus(log, task_time_limit=1)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "one", "task_1")
    bus.run()
    assert bus.task_state("task_1") == "running"
    bus.post_human("coder_1", "two", "task_1")
    bus.run()
    assert waited[0] < 0.85

def test_a_cancel_mark_made_before_the_turn_starts_does_not_call_the_adapter_at_all(log):
    turns = TurnCancels()
    bus = Bus(log, turns=turns)
    agent = add(bus, "coder_1", Role.CODER, lambda m, c: [])
    bus.post_human("coder_1", "go", "task_1")
    turns.cancel_agent("coder_1")
    bus.run()
    assert agent.received == []

def test_an_adapter_that_raises_after_a_cancel_is_reported_as_cancelled_not_as_an_error(log, alerts):
    turns = TurnCancels()

    def coder(message, context):
        turns.cancel_agent("coder_1")
        raise RuntimeError("boom")

    bus = Bus(log, turns=turns)
    add(bus, "coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert len(alerts("turn_cancelled")) == 1
    assert alerts("adapter_error") == []

def test_a_cancel_after_the_last_action_is_still_reported_once(log, alerts):
    gateway = CancelGateway(on_execute=lambda n, cancel: cancel.set())
    bus = Bus(log, gateway=gateway, turns=TurnCancels())
    add(bus, "coder_1", Role.CODER, lambda m, c: [act()] if m.from_ == HUMAN_ID else [])
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert len(gateway.calls) == 1
    assert len(alerts("turn_cancelled")) == 1

def test_approve_resumes_with_the_event_of_its_own_turn(log):
    bus, turns, gateway = waiting_bus(log)
    bus.approve("act_001", HUMAN_ID)
    assert len(gateway.resumed) == 1
    assert isinstance(gateway.resumed[0], threading.Event)

def test_the_turn_of_an_approval_ends_when_the_approval_is_done(log):
    bus, turns, gateway = waiting_bus(log)
    bus.approve("act_001", HUMAN_ID)
    assert turns.cancel_all() == 0
