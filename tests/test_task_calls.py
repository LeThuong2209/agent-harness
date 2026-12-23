import io
import queue
import stat
import pytest
from harness.adapter import AgentAdapter
from harness.bus import HUMAN_ID, Bus, BusError
from harness.console import EOF, Console, ScenarioError, load_scenario
from harness.gateway import Status, ToolResult
from harness.mock import MockAgent
from harness.policy_engine import Rule
from harness.roles import Role
from test_cli_time_limit import env, events as cli_events, run_cli
from test_threat_model import by_body, drive, make_world, say

# Bước 4B: trần số lần gọi agent cho cả task (`tasks[].max_calls`), lệnh `raise-calls`.

MAX_CALLS = 100_000
RESULTS = [ToolResult(Status.EXECUTED, Rule.ALLOWED, name) for name in ("act_1", "act_2")]

def chatty(bus):
    """Hai agent trả lời nhau mãi."""
    lead = MockAgent(lambda m, c: [say("coder_1")])
    coder = MockAgent(lambda m, c: [say("lead_1")])
    bus.register("lead_1", Role.LEAD, lead)
    bus.register("coder_1", Role.CODER, coder)
    return lead, coder

@pytest.fixture
def stopped(log):
    """Task_1 có trần 3 lần gọi và đã dừng vì còn tin."""
    bus = Bus(log, max_hop=1000)
    bus.chatters = chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    bus.set_task_call_limit("task_1", 3)
    bus.run()
    return bus

def code_of(call, *args):
    with pytest.raises(BusError) as caught:
        call(*args)
    return caught.value.code

def controls(events, command):
    return [e["data"] for e in events("control") if e["data"]["command"] == command]

# ---------- đếm và dừng ----------

def test_the_limit_counts_the_calls_of_all_agents_together(stopped):
    lead, coder = stopped.chatters
    assert (len(lead.received), len(coder.received)) == (2, 1)
    assert stopped.task_calls() == [("task_1", 3, 3)]

def test_a_task_out_of_calls_pauses_and_keeps_its_message(stopped, alerts):
    assert stopped.task_state("task_1") == "paused_budget" and (stopped.pending, stopped.held) == (0, 1)
    assert alerts("call_limit_exceeded") == [{"reason": "call_limit_exceeded", "task_id": "task_1", "used": 3, "limit": 3}]

def test_the_stop_is_handed_out_once(stopped):
    assert stopped.take_call_stops() == [("task_1", 3, 3)]
    assert stopped.take_call_stops() == []

def test_the_last_allowed_call_does_not_stop_a_quiet_task(log, alerts):
    bus = Bus(log)
    bus.register("lead_1", Role.LEAD, MockAgent([[]]))
    bus.post_human("lead_1", "go", "task_1")
    bus.set_task_call_limit("task_1", 1)
    bus.run()
    assert bus.task_state("task_1") == "running" and alerts("call_limit_exceeded") == [] and bus.take_call_stops() == []

def test_an_owner_message_does_not_get_around_the_limit(stopped):
    lead, _ = stopped.chatters
    stopped.post_human("lead_1", "more", "task_1")
    stopped.run()
    assert len(lead.received) == 2 and stopped.held == 2

def test_another_task_keeps_running(stopped):
    lead, _ = stopped.chatters
    before = len(lead.received)
    stopped.post_human("lead_1", "go", "task_2")
    stopped.step()
    assert len(lead.received) == before + 1 and stopped.task_calls() == [("task_1", 3, 3), ("task_2", 1, None)]

def test_each_task_has_its_own_count(stopped):
    stopped.post_human("lead_1", "go", "task_2")
    stopped.set_task_call_limit("task_2", 2)
    stopped.run()
    assert stopped.task_calls() == [("task_1", 3, 3), ("task_2", 2, 2)]

def test_several_waiting_messages_report_one_stop(stopped, alerts):
    stopped.post_human("lead_1", "more", "task_1")
    stopped.post_human("coder_1", "more", "task_1")
    stopped.run()
    assert stopped.held == 3 and len(alerts("call_limit_exceeded")) == 1

def test_a_request_made_by_the_last_call_can_still_be_approved(make_world):
    delete = {"kind": "action", "action": "fs.delete", "args": {"path": "workspace/src/b.py"}}
    world = make_world(agents={"coder_1": (Role.CODER, by_body({"go": [delete]}))})
    world.bus.post_human("coder_1", "go", "task_1")
    world.bus.set_task_call_limit("task_1", 1)
    world.bus.run()
    world.bus.approve(world.bus.pending_approvals()[0], HUMAN_ID)
    world.bus.run()
    assert not (world.root / "workspace/src/b.py").exists()
    assert world.bus.task_state("task_1") == "paused_budget" and len(world.agents["coder_1"].received) == 1

def test_without_a_limit_calls_are_counted_but_never_stop(log):
    bus = Bus(log, max_hop=20)
    chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    bus.run()
    assert bus.task_calls() == [("task_1", 21, None)]

def test_a_batch_of_results_is_one_call(log):
    class Batching(MockAgent):
        batch_chars = 1000
        def receive_many(self, messages, context):
            return self.receive(messages[-1], context)
    bus = Bus(log)
    bus.register("lead_1", Role.LEAD, Batching([]))
    bus.post_human("lead_1", "go", "task_1")
    bus.run()
    parent = bus.history[0]
    for result in RESULTS:
        bus._send_result("lead_1", parent, result)
    assert bus.pending == 2
    bus.run()
    assert bus.task_calls() == [("task_1", 2, None)]

def test_a_failing_agent_still_uses_a_call(log):
    class Broken(AgentAdapter):
        def receive(self, message, context):
            raise RuntimeError("boom")
    bus = Bus(log)
    bus.register("lead_1", Role.LEAD, Broken())
    bus.post_human("lead_1", "a", "task_1")
    bus.post_human("lead_1", "b", "task_1")
    bus.set_task_call_limit("task_1", 1)
    bus.run()
    assert bus.task_calls() == [("task_1", 1, 1)] and bus.held == 1

def test_a_new_task_has_used_no_calls(log):
    bus = Bus(log)
    chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    assert bus.task_calls() == [("task_1", 0, None)]

# ---------- đặt trần ----------

@pytest.mark.parametrize("bad", [0, -1, True, 1.0, "3", None, MAX_CALLS + 1])
def test_a_bad_limit_is_refused(stopped, bad):
    stopped.raise_task_calls("task_1", 1, HUMAN_ID)
    assert code_of(stopped.set_task_call_limit, "task_1", bad) == "bad_config"
    assert stopped.task_calls() == [("task_1", 3, 4)]

def test_the_limit_of_a_stopped_task_is_only_raised_never_set_again(stopped):
    assert code_of(stopped.set_task_call_limit, "task_1", 50) == "bad_state"
    assert stopped.task_calls() == [("task_1", 3, 3)] and stopped.raise_task_calls("task_1", 1, HUMAN_ID) == 4

def test_setting_a_limit_is_logged(stopped, events):
    assert controls(events, "set_task_call_limit") == [{"command": "set_task_call_limit", "task_id": "task_1", "calls": 3}]

def test_a_limit_needs_a_known_living_task(stopped):
    assert code_of(stopped.set_task_call_limit, "task_9", 3) == "unknown_task"
    stopped.kill_task("task_1")
    assert code_of(stopped.set_task_call_limit, "task_1", 3) == "task_killed"

# ---------- nới trần ----------

def test_raising_the_limit_continues_with_the_kept_message(stopped, events):
    lead, coder = stopped.chatters
    assert stopped.raise_task_calls("task_1", 2, HUMAN_ID) == 5
    assert stopped.task_state("task_1") == "running"
    stopped.run()
    assert (len(lead.received), len(coder.received)) == (3, 2) and stopped.task_calls() == [("task_1", 5, 5)]
    assert controls(events, "raise_calls") == [{"command": "raise_calls", "task_id": "task_1", "extra": 2, "total": 5, "by": HUMAN_ID}]

def test_a_task_that_runs_out_again_is_reported_again(stopped, alerts):
    stopped.raise_task_calls("task_1", 1, HUMAN_ID)
    stopped.run()
    assert stopped.take_call_stops() == [("task_1", 3, 3), ("task_1", 4, 4)] and len(alerts("call_limit_exceeded")) == 2

@pytest.mark.parametrize("actor", ["lead_1", "harness", "", None])
def test_only_the_owner_raises_the_limit(stopped, actor):
    assert code_of(stopped.raise_task_calls, "task_1", 1, actor) == "bad_approver"
    assert stopped.task_calls() == [("task_1", 3, 3)]

@pytest.mark.parametrize("bad", [0, -1, True, 1.0, "3", None])
def test_a_bad_raise_is_refused(stopped, bad):
    assert code_of(stopped.raise_task_calls, "task_1", bad, HUMAN_ID) == "bad_extra"

def test_the_total_has_a_ceiling(stopped):
    assert code_of(stopped.raise_task_calls, "task_1", MAX_CALLS - 2, HUMAN_ID) == "bad_config"
    assert stopped.raise_task_calls("task_1", MAX_CALLS - 3, HUMAN_ID) == MAX_CALLS

def test_raising_needs_a_task_stopped_for_calls(stopped):
    assert code_of(stopped.raise_task_calls, "task_9", 1, HUMAN_ID) == "unknown_task"
    stopped.raise_task_calls("task_1", 1, HUMAN_ID)
    assert code_of(stopped.raise_task_calls, "task_1", 1, HUMAN_ID) == "bad_state"
    stopped.kill_task("task_1")
    assert code_of(stopped.raise_task_calls, "task_1", 1, HUMAN_ID) == "task_killed"

def test_raising_hops_does_not_lift_the_call_limit(stopped):
    assert code_of(stopped.resume_task, "task_1", 5) == "bad_state"
    assert stopped.task_state("task_1") == "paused_budget"

def test_raising_calls_leaves_another_reason_in_place(log):
    bus = Bus(log, max_hop=1000)
    chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    bus.set_task_call_limit("task_1", 1)
    bus.run()
    bus._pause_task("task_1", "hop")
    bus.raise_task_calls("task_1", 5, HUMAN_ID)
    assert bus.task_state("task_1") == "paused_budget" and bus.held == 1

# ---------- cùng việc kết thúc task (4A) ----------

def test_a_lead_can_end_the_task_with_the_last_call(make_world):
    end = {"kind": "action", "action": "task.report", "args": {"body": "done"}}
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [end]}))})
    world.bus.post_human("lead_1", "go", "task_1")
    world.bus.set_task_call_limit("task_1", 1)
    world.bus.run()
    assert world.bus.task_state("task_1") == "awaiting_merge"
    drive(world, "lead_1", body="again")
    assert world.bus.task_state("task_1") == "paused_budget"

# ---------- console ----------

def console_for(bus, log, *lines):
    out, source = io.StringIO(), queue.Queue()
    for line in (*lines, EOF):
        source.put(line)
    code = Console(bus, None, log, out).serve(source, idle=0.01)
    return code, out.getvalue()

def test_the_console_says_that_the_task_stopped_and_how_to_go_on(log):
    bus = Bus(log, max_hop=1000)
    chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    bus.set_task_call_limit("task_1", 3)
    code, text = console_for(bus, log)
    assert code == 0
    assert text.count("task task_1 stopped: 3/3 calls used; raise-calls task_1 <n> continues it\n") == 1

def test_the_raise_calls_command(stopped, log):
    _, text = console_for(stopped, log, "raise-calls task_1 2")
    assert "ok raise-calls task_1 total=5\n" in text and stopped.task_calls() == [("task_1", 5, 5)]

@pytest.mark.parametrize("line", ["raise-calls", "raise-calls task_1", "raise-calls task_1 0", "raise-calls task_1 -1", "raise-calls task_1 x", "raise-calls task_1 1 2"])
def test_a_malformed_raise_calls_changes_nothing(stopped, log, line):
    _, text = console_for(stopped, log, line)
    assert "error bad_arguments" in text and stopped.task_calls() == [("task_1", 3, 3)]

def test_usage_shows_the_calls_of_each_task(stopped, log):
    stopped.kill("coder_1")
    stopped.post_human("lead_1", "go", "task_2")
    _, text = console_for(stopped, log, "usage")
    assert "task task_1 calls=3/3\n" in text and "task task_2 calls=0/-\n" in text

# ---------- scenario và dòng lệnh ----------

def scenario(path, *limits):
    tasks = "".join(f"  - {{to: lead_1, task_id: task_1, body: go{'' if limit is None else f', max_calls: {limit}'}}}\n" for limit in limits)
    path.write_text(f"""version: 1
agents:
  - id: lead_1
    role: lead
    kind: mock
    script:
      - - {{kind: message, to: coder_1, type: task, body: a}}
        - {{kind: message, to: coder_1, type: task, body: b}}
  - id: coder_1
    role: coder
    kind: mock
tasks:
{tasks}""", encoding="utf-8")
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    return path

@pytest.mark.parametrize("limit", [None, 1, MAX_CALLS])
def test_a_scenario_task_may_have_a_call_limit(tmp_path, limit):
    assert load_scenario(scenario(tmp_path / "s.yaml", limit)).tasks[0].max_calls == limit

@pytest.mark.parametrize("limits", [(0,), (-1,), ("true",), ("1.0",), ('"3"',), ("null",), (MAX_CALLS + 1,), (3, 4), (3, None)])
def test_a_bad_call_limit_makes_the_scenario_invalid(tmp_path, limits):
    text = scenario(tmp_path / "s.yaml", *limits)
    with pytest.raises(ScenarioError) as caught:
        load_scenario(text)
    assert caught.value.code == "scenario_invalid"

def test_the_limit_of_a_scenario_stops_a_real_session(env):
    scenario(env["scenario"], 2)
    result = run_cli(env)
    assert result.returncode == 0, result.stderr
    assert "task task_1 stopped: 2/2 calls used" in result.stdout
    assert [a["limit"] for a in cli_events(env, "alert") if a["reason"] == "call_limit_exceeded"] == [2]
