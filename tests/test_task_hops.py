import stat
import pytest
from harness.bus import Bus
from harness.console import ScenarioError, load_scenario
from test_cli_time_limit import env, events as cli_events, run_cli
from test_task_calls import chatty, code_of, console_for, controls

# Trần hop riêng cho từng task (`tasks[].max_hop`): nhiều agent cần nhiều lượt hơn trần chung 10.

MAX_HOPS = 100

def started(log, limit=None, max_hop=10):
    bus = Bus(log, max_hop=max_hop)
    bus.chatters = chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    if limit is not None:
        bus.set_task_hop_limit("task_1", limit)
    return bus

def calls(bus):
    return sum(len(agent.received) for agent in bus.chatters)

# ---------- đặt trần ----------

@pytest.mark.parametrize("limit", [1, 3, 20])
def test_a_task_stops_at_its_own_hop_limit(log, limit):
    bus = started(log, limit)
    bus.run()
    # Tin của chủ dự án là hop 0, nên trần n cho n + 1 lượt.
    assert calls(bus) == limit + 1 and bus.take_hop_stops() == [("task_1", limit + 1, limit)]

def test_the_alert_names_the_limit_of_the_task(log, alerts):
    started(log, 3).run()
    assert alerts("hop_limit_exceeded") == [{"reason": "hop_limit_exceeded", "task_id": "task_1", "hop": 4, "max_hop": 3}]

def test_a_task_without_its_own_limit_keeps_the_common_one(log):
    bus = started(log, 3)
    bus.post_human("lead_1", "go", "task_2")
    bus.run()
    assert sorted(bus.take_hop_stops()) == [("task_1", 4, 3), ("task_2", 11, 10)]

def test_the_owner_adds_hops_on_top_of_the_limit_of_the_task(log):
    bus = started(log, 3)
    bus.run()
    bus.take_hop_stops()
    bus.resume_task("task_1", 2)
    bus.run()
    assert bus.take_hop_stops() == [("task_1", 6, 5)]

@pytest.mark.parametrize("bad", [0, -1, True, 1.0, "3", None, MAX_HOPS + 1])
def test_a_bad_hop_limit_is_refused(log, bad):
    bus = started(log, 2)
    assert code_of(bus.set_task_hop_limit, "task_1", bad) == "bad_config"
    bus.run()
    assert bus.take_hop_stops() == [("task_1", 3, 2)]

def test_the_highest_hop_limit_is_accepted(log):
    bus = started(log, MAX_HOPS)
    bus.run()
    assert bus.take_hop_stops() == [("task_1", MAX_HOPS + 1, MAX_HOPS)]

def test_the_hop_limit_of_a_stopped_task_is_only_raised_never_set_again(log):
    bus = started(log, 2)
    bus.run()
    assert code_of(bus.set_task_hop_limit, "task_1", 50) == "bad_state"
    bus.take_hop_stops()
    bus.resume_task("task_1", 1)
    bus.run()
    assert bus.take_hop_stops() == [("task_1", 4, 3)]

def test_setting_a_hop_limit_is_logged(log, events):
    started(log, 3)
    assert controls(events, "set_task_hop_limit") == [{"command": "set_task_hop_limit", "task_id": "task_1", "hops": 3}]

def test_a_hop_limit_needs_a_known_living_task(log):
    bus = started(log)
    assert code_of(bus.set_task_hop_limit, "task_9", 3) == "unknown_task"
    bus.kill_task("task_1")
    assert code_of(bus.set_task_hop_limit, "task_1", 3) == "task_killed"

def test_the_console_names_the_limit_of_the_task(log):
    _, text = console_for(started(log, 3), log)
    assert "task task_1 stopped: hop 4 is over the limit 3; resume-task task_1 <n> continues it\n" in text

# ---------- scenario và dòng lệnh ----------

def scenario(path, *limits):
    tasks = "".join(f"  - {{to: lead_1, task_id: task_1, body: go{'' if limit is None else f', max_hop: {limit}'}}}\n" for limit in limits)
    path.write_text(f"""version: 1
agents:
  - id: lead_1
    role: lead
    kind: mock
    script:
      - - {{kind: message, to: coder_1, type: task, body: a}}
  - id: coder_1
    role: coder
    kind: mock
    script:
      - - {{kind: message, to: lead_1, type: report, body: b}}
tasks:
{tasks}""", encoding="utf-8")
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    return path

@pytest.mark.parametrize("limit", [None, 1, MAX_HOPS])
def test_a_scenario_task_may_have_a_hop_limit(tmp_path, limit):
    assert load_scenario(scenario(tmp_path / "s.yaml", limit)).tasks[0].max_hop == limit

@pytest.mark.parametrize("limits", [(0,), (-1,), ("true",), ("1.0",), ('"3"',), ("null",), (MAX_HOPS + 1,), (3, 4), (3, None)])
def test_a_bad_hop_limit_makes_the_scenario_invalid(tmp_path, limits):
    path = scenario(tmp_path / "s.yaml", *limits)
    with pytest.raises(ScenarioError) as caught:
        load_scenario(path)
    assert caught.value.code == "scenario_invalid" and "max_hop" in str(caught.value)

def test_the_hop_limit_of_a_scenario_stops_a_real_session(env):
    scenario(env["scenario"], 1)
    result = run_cli(env)
    assert result.returncode == 0, result.stderr
    assert "task task_1 stopped: hop 2 is over the limit 1" in result.stdout
    assert [a["max_hop"] for a in cli_events(env, "alert") if a["reason"] == "hop_limit_exceeded"] == [1]
