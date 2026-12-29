import io
import queue
import stat
import pytest
from fakes import output_text, schema_message
from harness.adapter import AgentAdapter
from harness.bus import HUMAN_ID, Bus, BusError
from harness.console import EOF, Console, ScenarioError, load_scenario
from harness.llm import AdapterError, Completion
from harness.mock import MockAgent
from harness.roles import Role
from test_cli_time_limit import env, events as cli_events, run_cli, write_scenario
from test_llm import FakeLlm
from test_threat_model import act, by_body, make_world, say

# Bước 3.60: trần token cho cả task (`tasks[].max_tokens`), lệnh `raise-tokens`.

MAX_TOKENS = 100_000_000
WAY_ON = "raise-tokens task_1 <n> continues it"

class Costly(MockAgent):
    """Agent giả tốn `cost` token mỗi lần gọi."""
    def __init__(self, script, cost):
        super().__init__(script)
        self.cost = cost

    def take_tokens(self):
        return self.cost

def chatty(bus, lead_cost=100, coder_cost=30):
    """Hai agent trả lời nhau mãi."""
    lead = Costly(lambda m, c: [say("coder_1")], lead_cost)
    coder = Costly(lambda m, c: [say("lead_1")], coder_cost)
    bus.register("lead_1", Role.LEAD, lead)
    bus.register("coder_1", Role.CODER, coder)
    return lead, coder

@pytest.fixture
def stopped(log):
    """Task_1 có trần 200 token: lead 100, coder 30, lead 100 là 230, rồi dừng vì còn tin."""
    bus = Bus(log, max_hop=1000)
    bus.chatters = chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    bus.set_task_token_limit("task_1", 200)
    bus.run()
    return bus

def code_of(call, *args):
    with pytest.raises(BusError) as caught:
        call(*args)
    return caught.value.code

def controls(events, command):
    return [e["data"] for e in events("control") if e["data"]["command"] == command]

# ---------- đếm và dừng ----------

def test_the_limit_counts_the_tokens_of_all_agents_together(stopped):
    lead, coder = stopped.chatters
    assert (len(lead.received), len(coder.received)) == (2, 1)
    assert stopped.task_tokens() == [("task_1", 230, 200)]

def test_a_task_out_of_tokens_pauses_and_keeps_its_message(stopped, alerts):
    assert stopped.task_state("task_1") == "paused_budget" and (stopped.pending, stopped.held) == (0, 1)
    assert alerts("token_limit_exceeded") == [{"reason": "token_limit_exceeded", "task_id": "task_1", "used": 230, "limit": 200}]

def test_reaching_the_limit_exactly_stops_the_task(log):
    bus = Bus(log, max_hop=1000)
    lead, coder = chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    bus.set_task_token_limit("task_1", 100)
    bus.run()
    assert (len(lead.received), len(coder.received)) == (1, 0) and bus.task_state("task_1") == "paused_budget"

def test_the_stop_is_handed_out_once(stopped):
    assert stopped.take_token_stops() == [("task_1", 230, 200)]
    assert stopped.take_token_stops() == []

def test_a_quiet_task_over_the_limit_does_not_stop(log, alerts):
    bus = Bus(log)
    bus.register("lead_1", Role.LEAD, Costly([[]], 500))
    bus.post_human("lead_1", "go", "task_1")
    bus.set_task_token_limit("task_1", 1)
    bus.run()
    assert bus.task_state("task_1") == "running" and alerts("token_limit_exceeded") == [] and bus.take_token_stops() == []

def test_what_the_last_call_asked_for_is_still_done(make_world):
    world = make_world(agents={"coder_1": (Role.CODER, by_body({"go": [act("fs.write", path="workspace/src/new.py", content="x")]}))})
    world.agents["coder_1"].take_tokens = lambda: 500
    world.bus.post_human("coder_1", "go", "task_1")
    world.bus.set_task_token_limit("task_1", 1)
    world.bus.run()
    assert (world.root / "workspace/src/new.py").read_text(encoding="utf-8") == "x"
    assert world.bus.task_state("task_1") == "paused_budget" and len(world.agents["coder_1"].received) == 1

def test_a_lead_can_end_the_task_with_the_call_that_goes_over(make_world):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [act("task.report", body="done")]}))})
    world.agents["lead_1"].take_tokens = lambda: 500
    world.bus.post_human("lead_1", "go", "task_1")
    world.bus.set_task_token_limit("task_1", 1)
    world.bus.run()
    assert world.bus.task_state("task_1") == "awaiting_merge"

def test_an_owner_message_does_not_get_around_the_limit(stopped):
    lead, _ = stopped.chatters
    stopped.post_human("lead_1", "more", "task_1")
    stopped.run()
    assert len(lead.received) == 2 and stopped.held == 2

def test_each_task_has_its_own_count(stopped):
    stopped.post_human("lead_1", "go", "task_2")
    stopped.set_task_token_limit("task_2", 120)
    stopped.run()
    assert stopped.task_tokens() == [("task_1", 230, 200), ("task_2", 130, 120)]

def test_several_waiting_messages_report_one_stop(stopped, alerts):
    stopped.post_human("lead_1", "more", "task_1")
    stopped.post_human("coder_1", "more", "task_1")
    stopped.run()
    assert stopped.held == 3 and len(alerts("token_limit_exceeded")) == 1

def test_without_a_limit_tokens_are_counted_but_never_stop(log):
    bus = Bus(log, max_hop=3)
    chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    bus.run()
    assert bus.task_tokens() == [("task_1", 260, None)]

def test_a_new_task_has_used_no_tokens(log):
    bus = Bus(log)
    chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    assert bus.task_tokens() == [("task_1", 0, None)]

def test_a_plain_agent_uses_no_tokens(log):
    bus = Bus(log)
    bus.register("lead_1", Role.LEAD, MockAgent([]))
    bus.post_human("lead_1", "go", "task_1")
    bus.run()
    assert bus.task_tokens() == [("task_1", 0, None)]

def test_a_failing_agent_still_pays(log):
    class Broken(AgentAdapter):
        def receive(self, message, context):
            raise RuntimeError("boom")

        def take_tokens(self):
            return 70
    bus = Bus(log)
    bus.register("lead_1", Role.LEAD, Broken())
    bus.post_human("lead_1", "a", "task_1")
    bus.post_human("lead_1", "b", "task_1")
    bus.set_task_token_limit("task_1", 50)
    bus.run()
    assert bus.task_tokens() == [("task_1", 70, 50)] and bus.held == 1

@pytest.mark.parametrize("bad", [-1, True, 1.5, "7", None])
def test_a_count_that_is_not_a_number_is_reported_and_not_added(log, alerts, bad):
    bus = Bus(log)
    bus.register("lead_1", Role.LEAD, Costly([], bad))
    bus.post_human("lead_1", "go", "task_1")
    bus.run()
    assert bus.task_tokens() == [("task_1", 0, None)]
    assert [(a["agent"], a["task_id"], a["error_type"]) for a in alerts("adapter_error")] == [("lead_1", "task_1", "ValueError")]

# ---------- đặt trần ----------

@pytest.mark.parametrize("bad", [0, -1, True, 1.0, "3", None, MAX_TOKENS + 1])
def test_a_bad_limit_is_refused(log, bad):
    bus = Bus(log)
    chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    assert code_of(bus.set_task_token_limit, "task_1", bad) == "bad_config"
    assert bus.task_tokens() == [("task_1", 0, None)]

def test_the_limit_of_a_stopped_task_is_only_raised_never_set_again(stopped):
    assert code_of(stopped.set_task_token_limit, "task_1", 5000) == "bad_state"
    assert stopped.task_tokens() == [("task_1", 230, 200)]

def test_setting_a_limit_is_logged(stopped, events):
    assert controls(events, "set_task_token_limit") == [{"command": "set_task_token_limit", "task_id": "task_1", "limit": 200}]

def test_a_limit_needs_a_known_living_task(stopped):
    assert code_of(stopped.set_task_token_limit, "task_9", 3) == "unknown_task"
    stopped.kill_task("task_1")
    assert code_of(stopped.set_task_token_limit, "task_1", 3) == "task_killed"

# ---------- nới trần ----------

def test_raising_counts_from_what_was_used_and_continues_with_the_kept_message(stopped, events):
    lead, coder = stopped.chatters
    assert stopped.raise_task_tokens("task_1", 50, HUMAN_ID) == 280
    assert stopped.task_state("task_1") == "running"
    stopped.run()
    assert (len(lead.received), len(coder.received)) == (3, 2) and stopped.task_tokens() == [("task_1", 360, 280)]
    assert controls(events, "raise_tokens") == [{"command": "raise_tokens", "task_id": "task_1", "extra": 50, "total": 280, "by": HUMAN_ID}]

def test_even_the_smallest_raise_allows_one_more_call(stopped):
    assert stopped.raise_task_tokens("task_1", 1, HUMAN_ID) == 231
    stopped.run()
    assert len(stopped.chatters[1].received) == 2

def test_a_task_that_runs_out_again_is_reported_again(stopped, alerts):
    stopped.take_token_stops()
    stopped.raise_task_tokens("task_1", 1, HUMAN_ID)
    stopped.run()
    assert stopped.take_token_stops() == [("task_1", 260, 231)] and len(alerts("token_limit_exceeded")) == 2

@pytest.mark.parametrize("actor", ["lead_1", "harness", "", None])
def test_only_the_owner_raises_the_limit(stopped, actor):
    assert code_of(stopped.raise_task_tokens, "task_1", 1, actor) == "bad_approver"
    assert stopped.task_tokens() == [("task_1", 230, 200)]

@pytest.mark.parametrize("bad", [0, -1, True, 1.0, "3", None])
def test_a_bad_raise_is_refused(stopped, bad):
    assert code_of(stopped.raise_task_tokens, "task_1", bad, HUMAN_ID) == "bad_extra"

def test_the_total_has_a_ceiling(stopped):
    assert code_of(stopped.raise_task_tokens, "task_1", MAX_TOKENS - 229, HUMAN_ID) == "bad_config"
    assert stopped.raise_task_tokens("task_1", MAX_TOKENS - 230, HUMAN_ID) == MAX_TOKENS

def test_raising_needs_a_task_stopped_for_tokens(stopped):
    assert code_of(stopped.raise_task_tokens, "task_9", 1, HUMAN_ID) == "unknown_task"
    stopped.raise_task_tokens("task_1", 1, HUMAN_ID)
    assert code_of(stopped.raise_task_tokens, "task_1", 1, HUMAN_ID) == "bad_state"
    stopped.kill_task("task_1")
    assert code_of(stopped.raise_task_tokens, "task_1", 1, HUMAN_ID) == "task_killed"

def test_raising_calls_or_hops_does_not_lift_the_token_limit(stopped):
    assert code_of(stopped.raise_task_calls, "task_1", 5, HUMAN_ID) == "bad_state"
    assert code_of(stopped.resume_task, "task_1", 5) == "bad_state"
    assert stopped.task_state("task_1") == "paused_budget"

def test_a_task_out_of_calls_and_tokens_needs_both_raised(log):
    bus = Bus(log, max_hop=1000)
    lead, coder = chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    bus.set_task_call_limit("task_1", 1)
    bus.set_task_token_limit("task_1", 100)
    bus.run()
    bus.raise_task_calls("task_1", 5, HUMAN_ID)
    bus.run()
    assert len(coder.received) == 0 and bus.task_state("task_1") == "paused_budget"
    bus.raise_task_tokens("task_1", 1, HUMAN_ID)
    bus.run()
    assert len(coder.received) == 1

def test_an_agent_cannot_raise_the_limit(log, events, alerts):
    command = "raise-tokens task_1 100"
    bus = Bus(log)
    bus.register("coder_1", Role.CODER, Costly([[say("lead_1", type="control", body=command), say("lead_1", body=command)]], 50))
    bus.register("lead_1", Role.LEAD, Costly([], 50))
    bus.post_human("coder_1", "go", "task_1")
    bus.set_task_token_limit("task_1", 10)
    bus.run()
    assert bus.task_tokens() == [("task_1", 50, 10)] and bus.held == 1
    assert alerts("control_from_agent") and controls(events, "raise_tokens") == []

# ---------- adapter model báo số token ----------

def spend(log, reply, **options):
    """Một lần gọi model giả qua Bus; trả về số token đã tính cho task."""
    bus = Bus(log)
    # Câu trả lời bị bỏ thì agent được gọi lại một lần (3.61): lượt đó tốn 0 token.
    adapter = FakeLlm([reply, Completion(output_text(), 0, 0)], log=log, agent_id="lead_1", role=Role.LEAD, **options)
    bus.register("lead_1", Role.LEAD, adapter)
    bus.post_human("lead_1", "go", "task_1")
    bus.run()
    return bus.task_tokens()[0][1]

def the_call(events):
    (entry,) = events("adapter_call")
    return entry["data"]

def test_a_model_call_costs_its_input_and_output_tokens(log):
    assert spend(log, Completion(output_text(), 120, 7)) == 127

def test_zero_tokens_are_not_replaced_by_a_guess(log):
    assert spend(log, Completion(output_text(), 0, 0)) == 0

def test_a_reply_without_counts_costs_one_token_per_character(log, events):
    used = spend(log, output_text())
    call = the_call(events)
    assert used == call["prompt_chars"] + len(output_text()) and call["input_tokens"] is None

def test_only_the_missing_count_is_guessed(log, events):
    assert spend(log, Completion(output_text(), 120, None)) == 120 + len(output_text())

def test_a_missing_input_count_is_guessed_from_the_prompt(log, events):
    assert spend(log, Completion(output_text(), None, 7)) == the_call(events)["prompt_chars"] + 7

@pytest.mark.parametrize("error", [AdapterError("timeout", "late"), RuntimeError("boom")])
def test_a_failed_call_costs_its_prompt(log, events, error):
    used = spend(log, error)
    assert used == the_call(events)["prompt_chars"] > 0

def test_a_reply_that_cannot_be_read_costs_its_tokens(log):
    assert spend(log, Completion("not json", 120, 7)) == 127

def test_a_call_the_adapter_refuses_costs_nothing(log):
    bus = Bus(log)
    bus.register("lead_1", Role.LEAD, FakeLlm([Completion(output_text(), 120, 7)], log=log, agent_id="lead_1", role=Role.LEAD, max_calls=1))
    for _ in range(3):
        bus.post_human("lead_1", "go", "task_1")
    bus.run()
    assert bus.task_tokens() == [("task_1", 127, None)]

def test_the_tokens_of_a_call_are_taken_once(log):
    adapter = FakeLlm([Completion(output_text(), 120, 7)], log=log, agent_id="lead_1", role=Role.LEAD)
    bus = Bus(log)
    bus.register("lead_1", Role.LEAD, adapter)
    assert adapter.take_tokens() == 0
    bus.post_human("lead_1", "go", "task_1")
    bus.run()
    assert adapter.take_tokens() == 0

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
    bus.set_task_token_limit("task_1", 200)
    code, text = console_for(bus, log)
    assert code == 0
    assert text.count(f"task task_1 stopped: 230/200 tokens used; {WAY_ON}\n") == 1

def test_the_raise_tokens_command(stopped, log):
    _, text = console_for(stopped, log, "raise-tokens task_1 50")
    assert "ok raise-tokens task_1 total=280\n" in text and stopped.task_tokens() == [("task_1", 360, 280)]

@pytest.mark.parametrize("line", ["raise-tokens", "raise-tokens task_1", "raise-tokens task_1 0", "raise-tokens task_1 x", "raise-tokens task_1 1 2"])
def test_a_malformed_raise_tokens_changes_nothing(stopped, log, line):
    _, text = console_for(stopped, log, line)
    assert "error bad_arguments" in text and stopped.task_tokens() == [("task_1", 230, 200)]

def test_usage_shows_the_tokens_of_each_task(stopped, log):
    stopped.kill("coder_1")
    stopped.post_human("lead_1", "go", "task_2")
    _, text = console_for(stopped, log, "usage")
    assert "task task_1 tokens=230/200\n" in text and "task task_2 tokens=0/-\n" in text

# ---------- scenario và dòng lệnh ----------

def scenario(path, *limits):
    tasks = "".join(f"  - {{to: lead_1, task_id: task_1, body: go{'' if limit is None else f', max_tokens: {limit}'}}}\n" for limit in limits)
    path.write_text(f"version: 1\nagents:\n  - {{id: lead_1, role: lead, kind: mock}}\ntasks:\n{tasks}", encoding="utf-8")
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    return path

@pytest.mark.parametrize("limit", [None, 1, MAX_TOKENS])
def test_a_scenario_task_may_have_a_token_limit(tmp_path, limit):
    assert load_scenario(scenario(tmp_path / "s.yaml", limit)).tasks[0].max_tokens == limit

@pytest.mark.parametrize("limits, said", [
    *(((bad,), "max_tokens") for bad in (0, -1, "true", "1.0", '"3"', "null", MAX_TOKENS + 1)),
    ((3, 4), "same max_tokens"), ((3, None), "same max_tokens"),
])
def test_a_bad_token_limit_makes_the_scenario_invalid(tmp_path, limits, said):
    path = scenario(tmp_path / "s.yaml", *limits)
    with pytest.raises(ScenarioError) as caught:
        load_scenario(path)
    assert caught.value.code == "scenario_invalid" and said in str(caught.value) and "unknown" not in str(caught.value)

def test_the_limit_of_a_scenario_stops_a_real_session(env, fake_ollama):
    fake_ollama.queue(output_text(schema_message("lead_1", "report", "done")))
    write_scenario(env, fake_ollama.port, None)
    with env["scenario"].open("a", encoding="utf-8") as f:
        f.write("    max_tokens: 10\n")
    result = run_cli(env)
    assert result.returncode == 0, result.stderr
    (alert,) = [a for a in cli_events(env, "alert") if a["reason"] == "token_limit_exceeded"]
    assert alert["limit"] == 10 and alert["used"] > 10
    assert f"task task_1 stopped: {alert['used']}/10 tokens used; {WAY_ON}\n" in result.stdout
