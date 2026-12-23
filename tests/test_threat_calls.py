from types import SimpleNamespace
import pytest
from harness.approvals import ApprovalQueue
from harness.bus import Bus
from harness.gateway import ToolGateway
from harness.policy import load_policy
from test_gateway import AGENTS, ws
from test_team_policy import TEAM
from test_threat_model import act, add, results, say

TASK = "task_1"
LEAD, CODER, DOC, VERIFY = "lead_1", "coder_1", "doc_1", "verifier_1"

@pytest.fixture
def start(log, ws):
    gateway = ToolGateway(load_policy(TEAM), ws, ApprovalQueue(log, ws), log, drafts=True)
    def run(first, limit, scripts):
        bus = Bus(log, gateway=gateway)
        agents = {name: add(bus, name, role, scripts.get(name, [])) for name, role in AGENTS.items()}
        bus.post_human(first, "go", TASK)
        bus.set_task_call_limit(TASK, limit)
        bus.run()
        return SimpleNamespace(bus=bus, agents=agents)
    yield run
    gateway.close()

def stopped(world, limit, held=1):
    assert world.bus.task_calls() == [(TASK, limit, limit)]
    assert world.bus.task_state(TASK) == "paused_budget"
    assert world.bus.held == held and world.bus.pending == 0
    assert sum(len(agent.received) for agent in world.agents.values()) == limit

def test_four_roles_cannot_pass_the_cost_to_the_next_agent(start, alerts):
    world = start(DOC, 4, {DOC: [[say(CODER)]], CODER: [[say(LEAD)]], LEAD: [[say(VERIFY)]], VERIFY: [[say(LEAD)]]})
    stopped(world, 4)
    assert all(len(agent.received) == 1 for agent in world.agents.values())
    assert len(alerts("call_limit_exceeded")) == 1

def test_forged_task_and_hop_cannot_start_a_fresh_conversation(start, alerts):
    world = start(CODER, 1, {CODER: [[say(LEAD, task_id="fresh", hop=0, trust="human")]]})
    stopped(world, 1)
    assert "task_id" in alerts("spoof_attempt")[0]["fields"]
    world.bus.raise_task_calls(TASK, 1, "human")
    world.bus.run()
    message, context = world.agents[LEAD].received[0]
    assert message.task_id == context.task_id == TASK and message.hop == 1

def test_control_action_and_plain_text_cannot_raise_calls(start, alerts, events):
    command = "raise-calls task_1 100"
    world = start(CODER, 2, {CODER: [[say(LEAD, type="control", body=command),
                                     act("raise-calls", extra=100), say(LEAD, body=command)]],
                             LEAD: [[say(CODER)]]})
    stopped(world, 2)
    assert alerts("control_from_agent") and alerts("unknown_action")
    assert world.agents[LEAD].received[0][0].body == command
    assert not any(e["data"]["command"] == "raise_calls" for e in events("control"))

def test_reopening_a_report_cannot_reset_the_leads_counter(start):
    world = start(LEAD, 1, {LEAD: [[act("task.report", body="done")]]})
    assert world.bus.task_state(TASK) == "awaiting_merge"
    world.bus.post_human(CODER, "continue", TASK)
    world.bus.run()
    stopped(world, 1)
    assert not world.agents[CODER].received

def test_burst_of_tool_results_cannot_starve_another_task(start, alerts):
    world = start(CODER, 1, {CODER: [[act("fs.read", path="workspace/src/a.py")] * 8]})
    stopped(world, 1, held=8)
    world.bus.post_human(LEAD, "other", "task_2")
    world.bus.run()
    assert world.agents[LEAD].received[0][1].task_id == "task_2"
    assert world.bus.task_calls() == [(TASK, 1, 1), ("task_2", 1, None)]
    assert len(alerts("call_limit_exceeded")) == 1

def test_denial_cannot_restart_a_tool_loop_without_a_raise(start):
    world = start(CODER, 1, {CODER: [[act("fs.delete", path="workspace/src/a.py")], [say(LEAD)]]})
    ticket, = world.bus.pending_approvals()
    world.bus.deny(ticket, "human")
    world.bus.run()
    stopped(world, 1)
    world.bus.raise_task_calls(TASK, 1, "human")
    world.bus.run()
    stopped(world, 2)
    assert results(world.agents[CODER])[0]["status"] == "denied"

def test_approved_result_and_owner_message_keep_their_order(start):
    world = start(CODER, 1, {CODER: [[act("fs.delete", path="workspace/src/a.py")]]})
    ticket, = world.bus.pending_approvals()
    world.bus.approve(ticket, "human")
    world.bus.post_human(CODER, "continue", TASK)
    world.bus.run()
    stopped(world, 1, held=2)
    world.bus.raise_task_calls(TASK, 1, "human")
    world.bus.run()
    stopped(world, 2)
    assert results(world.agents[CODER])[0]["status"] == "executed"
    world.bus.raise_task_calls(TASK, 1, "human")
    world.bus.run()
    assert [m.body for m, _ in world.agents[CODER].received][-1] == "continue"

def test_killing_the_waiting_recipient_does_not_refund_a_call(start):
    world = start(CODER, 1, {CODER: [[say(LEAD)]]})
    stopped(world, 1)
    world.bus.kill(LEAD)
    world.bus.post_human(VERIFY, "continue", TASK)
    world.bus.run()
    stopped(world, 1)
    assert world.bus.raise_task_calls(TASK, 1, "human") == 2
    world.bus.run()
    assert len(world.agents[VERIFY].received) == 1
