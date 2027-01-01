import json
from types import SimpleNamespace
import pytest
from harness.approvals import ApprovalError, ApprovalQueue, RequestState
from harness.bus import Bus, BusError
from harness.gateway import GatewayError, Status, ToolGateway, ToolResult
from harness.mock import MockAgent
from harness.policy import parse_policy
from harness.policy_engine import AgentStatus, Rule
from harness.roles import Role

class FakeGateway:
    """Gateway giả: ghi lại thứ tự các lệnh bus gọi; không có `queue`, nên bus không tự duyệt được."""
    def __init__(self, results=None, resume_results=None):
        self.results = list(results or [])
        self.resume_results = list(resume_results or [])
        self.calls = []
        self.resumed = []
        self.commands = []
        self.states = {}
        self.errors = {}
        self.tainted = []
        self.killed = []
        self.killed_tasks = []

    def _fail(self, name):
        if name in self.errors:
            raise self.errors[name]

    def execute(self, context, action):
        self.calls.append((context, action))
        item = self.results.pop(0) if self.results else ToolResult(Status.EXECUTED, Rule.ALLOWED, f"gw_{len(self.calls):04d}")
        if isinstance(item, Exception):
            raise item
        if isinstance(item, ToolResult) and item.status is Status.PENDING and isinstance(item.action_id, str):
            self.states[item.action_id] = RequestState.PENDING
        return item

    def resume(self, action_id, context, action):
        self.commands.append(("resume", action_id))
        self.resumed.append((action_id, context, action))
        self._fail("resume")
        self.states[action_id] = RequestState.USED
        item = self.resume_results.pop(0) if self.resume_results else ToolResult(Status.EXECUTED, Rule.ALLOWED, action_id)
        if isinstance(item, Exception):
            raise item
        return item

    def approve(self, action_id, by):
        self.commands.append(("approve", action_id, by))
        self._fail("approve")
        self.states[action_id] = RequestState.APPROVED

    def approve_rest(self, action_id, by):
        self.commands.append(("approve_rest", action_id, by))
        self._fail("approve_rest")
        self.states[action_id] = RequestState.APPROVED

    def deny(self, action_id, by):
        self.commands.append(("deny", action_id, by))
        self._fail("deny")
        self.states[action_id] = RequestState.DENIED

    def deny_and_pause(self, action_id, by):
        self.commands.append(("deny_and_pause", action_id, by))
        self._fail("deny_and_pause")
        self.states[action_id] = RequestState.DENIED
        return "coder_1"

    def request(self, action_id):
        state = self.states.get(action_id) if isinstance(action_id, str) else None
        return None if state is None else SimpleNamespace(state=state)

    def raise_budget(self, role, task_id, extra, by):
        self.commands.append(("raise_budget", role, task_id, extra, by))
        self._fail("raise_budget")
        return extra

    def task_tainted(self, task_id):
        self.tainted.append(task_id)
        return 0

    def question_over(self, agent_id, task_id, question):
        pass

    def agent_killed(self, agent_id):
        self.killed.append(agent_id)
        return {"cancelled": 0, "grants": 0}

    def task_killed(self, task_id):
        self.killed_tasks.append(task_id)
        return {"cancelled": 0, "grants": 0}

def act(name, **args):
    return {"kind": "action", "action": name, "args": args}

def say(to, **extra):
    raw = {"kind": "message", "to": to, "type": "task", "body": "hi"}
    raw.update(extra)
    return raw

def pending_result(action_id="act_001"):
    return ToolResult(Status.PENDING, Rule.NEEDS_APPROVAL, action_id)

def paused_result(action_id="gw_paused"):
    return ToolResult(Status.PAUSED, Rule.BUDGET, action_id)

def executed_result(action_id="gw_ok"):
    return ToolResult(Status.EXECUTED, Rule.ALLOWED, action_id)

def delete_turn():
    return [act("fs.delete", path="a.py")]

@pytest.fixture
def build(log):
    def make(gateway, turns=None, max_hop=10, max_queue=1000):
        bus = Bus(log, max_queue=max_queue, max_hop=max_hop, gateway=gateway)
        coder = MockAgent([] if turns is None else turns)
        lead = MockAgent([])
        bus.register("coder_1", Role.CODER, coder)
        bus.register("lead_1", Role.LEAD, lead)
        bus.post_human("coder_1", "do it", "task_1")
        bus.run()
        return bus, coder, lead
    return make

def body_of(coder, index):
    return json.loads(coder.received[index][0].body)

@pytest.fixture
def waiting(build):
    """Một yêu cầu `act_001` đang chờ duyệt của coder_1 trong task_1."""
    gateway = FakeGateway([pending_result()])
    bus, coder, lead = build(gateway, [delete_turn()])
    return bus, coder, lead, gateway

# ---------- yêu cầu đang chờ ----------

def test_pending_action_makes_the_task_wait_for_approval(waiting):
    bus, coder, lead, gateway = waiting
    assert bus.task_state("task_1") == "waiting_approval"

def test_pending_approvals_lists_the_waiting_ids_sorted(build):
    gateway = FakeGateway([pending_result("act_002"), pending_result("act_001")])
    bus, coder, lead = build(gateway, [[act("fs.delete", path="a.py"), act("fs.delete", path="b.py")]])
    assert bus.pending_approvals() == ["act_001", "act_002"]

def test_waiting_does_not_block_other_messages(build):
    gateway = FakeGateway([pending_result()])
    bus, coder, lead = build(gateway, [delete_turn(), [say("lead_1")]])
    bus.post_human("coder_1", "more", "task_1")
    bus.run()
    assert len(coder.received) == 2
    assert len(lead.received) == 1

def test_other_tasks_are_not_waiting(waiting):
    bus, coder, lead, gateway = waiting
    bus.post_human("lead_1", "x", "task_2")
    assert bus.task_state("task_2") == "running"

@pytest.mark.parametrize("bad", [None, 5, ""])
def test_pending_without_a_usable_id_is_an_alert(build, alerts, bad):
    gateway = FakeGateway([ToolResult(Status.PENDING, Rule.NEEDS_APPROVAL, bad)])
    bus, coder, lead = build(gateway, [delete_turn()])
    assert alerts("gateway_error") == [{"reason": "gateway_error", "agent": "coder_1", "task_id": "task_1", "code": "bad_result"}]
    assert bus.pending_approvals() == []
    assert bus.task_state("task_1") == "running"

def test_request_that_expired_but_was_not_swept_does_not_count_as_waiting(waiting):
    bus, coder, lead, gateway = waiting
    gateway.states["act_001"] = RequestState.EXPIRED
    assert bus.task_state("task_1") == "running"
    assert bus.pending_approvals() == []

def test_budget_pause_wins_over_waiting_and_waiting_returns_after_the_raise(build):
    gateway = FakeGateway([pending_result(), paused_result()])
    bus, coder, lead = build(gateway, [[act("fs.delete", path="a.py"), act("fs.read", path="b.py")]])
    assert bus.task_state("task_1") == "paused_budget"
    bus.raise_tool_budget(Role.CODER, "task_1", 1, "owner")
    assert bus.task_state("task_1") == "waiting_approval"

# ---------- approve ----------

def test_approve_asks_the_queue_then_resumes(waiting):
    bus, coder, lead, gateway = waiting
    bus.approve("act_001", "owner")
    assert gateway.commands == [("approve", "act_001", "owner"), ("resume", "act_001")]

def test_approve_returns_the_tool_result(waiting):
    bus, coder, lead, gateway = waiting
    result = bus.approve("act_001", "owner")
    assert (result.status, result.action_id) == (Status.EXECUTED, "act_001")

def test_resume_gets_a_fresh_context_and_the_original_action(waiting):
    bus, coder, lead, gateway = waiting
    bus._tainted_tasks.add("task_1")
    bus.approve("act_001", "owner")
    action_id, context, action = gateway.resumed[0]
    assert (context.agent_id, context.role, context.task_id) == ("coder_1", Role.CODER, "task_1")
    assert (context.tainted, context.status) == (True, AgentStatus.ACTIVE)
    assert (action.action, action.args) == ("fs.delete", {"path": "a.py"})

def test_late_result_reaches_the_agent(waiting):
    bus, coder, lead, gateway = waiting
    bus.approve("act_001", "owner")
    bus.run()
    message = coder.received[1][0]
    assert (message.from_, message.to, message.task_id) == ("harness", "coder_1", "task_1")
    assert body_of(coder, 1)["status"] == "executed"
    assert body_of(coder, 1)["action_id"] == "act_001"

def test_late_result_carries_the_hop_of_the_original_message_plus_one(log):
    gateway = FakeGateway([pending_result()])
    bus = Bus(log, gateway=gateway)
    lead = MockAgent(lambda message, context: [say("coder_1")] if message.from_ == "human" else [])
    coder = MockAgent(lambda message, context: delete_turn() if message.from_ == "lead_1" else [])
    bus.register("lead_1", Role.LEAD, lead)
    bus.register("coder_1", Role.CODER, coder)
    bus.post_human("lead_1", "go", "task_1")
    bus.run()
    bus.approve("act_001", "owner")
    bus.run()
    assert coder.received[0][0].hop == 1
    assert coder.received[1][0].hop == 2

def test_approved_request_leaves_the_map(waiting):
    bus, coder, lead, gateway = waiting
    bus.approve("act_001", "owner")
    assert bus.pending_approvals() == []
    assert bus.task_state("task_1") == "running"
    with pytest.raises(BusError) as info:
        bus.approve("act_001", "owner")
    assert info.value.code == "unknown_request"

@pytest.mark.parametrize("action_id", ["act_999", None, 5, ["act_001"]])
def test_approve_of_an_unknown_id_is_rejected_without_touching_the_gateway(waiting, action_id):
    bus, coder, lead, gateway = waiting
    with pytest.raises(BusError) as info:
        bus.approve(action_id, "owner")
    assert info.value.code == "unknown_request"
    assert gateway.commands == []

def test_approve_while_the_agent_is_paused_is_a_bad_state(waiting):
    bus, coder, lead, gateway = waiting
    bus.pause("coder_1")
    with pytest.raises(BusError) as info:
        bus.approve("act_001", "owner")
    assert info.value.code == "bad_state"
    assert gateway.commands == []
    assert bus.pending_approvals() == ["act_001"]

def test_approve_while_the_task_is_paused_for_hops_is_a_bad_state(build):
    gateway = FakeGateway([pending_result(), executed_result()])
    bus, coder, lead = build(gateway, [[act("fs.delete", path="a.py"), act("fs.read", path="b.py")]], max_hop=0)
    assert bus.task_state("task_1") == "paused_budget"
    with pytest.raises(BusError) as info:
        bus.approve("act_001", "owner")
    assert info.value.code == "bad_state"
    assert gateway.commands == []

def test_approve_while_the_task_is_paused_for_tools_is_a_bad_state(build):
    gateway = FakeGateway([pending_result(), paused_result()])
    bus, coder, lead = build(gateway, [[act("fs.delete", path="a.py"), act("fs.read", path="b.py")]])
    with pytest.raises(BusError) as info:
        bus.approve("act_001", "owner")
    assert info.value.code == "bad_state"
    assert gateway.commands == []

def test_killed_agent_loses_its_waiting_requests(waiting):
    bus, coder, lead, gateway = waiting
    bus.kill("coder_1")
    assert bus.pending_approvals() == []
    assert bus.task_state("task_1") == "running"
    with pytest.raises(BusError) as info:
        bus.approve("act_001", "owner")
    assert info.value.code == "unknown_request"

@pytest.mark.parametrize("code", ["expired", "bad_state", "bad_approver"])
def test_queue_errors_reach_the_owner_and_keep_the_request(waiting, code):
    bus, coder, lead, gateway = waiting
    gateway.errors["approve"] = ApprovalError(code, "detail")
    with pytest.raises(ApprovalError) as info:
        bus.approve("act_001", "owner")
    assert info.value.code == code
    assert ("resume", "act_001") not in gateway.commands
    assert bus.pending_approvals() == ["act_001"]

@pytest.mark.parametrize("code", ["log_failed", "effect_unlogged", "approval_failed", "halted"])
def test_resume_errors_reach_the_owner_and_keep_the_request(waiting, code):
    bus, coder, lead, gateway = waiting
    gateway.errors["resume"] = GatewayError(code, "detail")
    with pytest.raises(GatewayError) as info:
        bus.approve("act_001", "owner")
    assert info.value.code == code
    bus.run()
    assert len(coder.received) == 1

@pytest.mark.parametrize("bad", [None, "executed", {}])
def test_resume_that_is_not_a_tool_result_is_a_bus_error(waiting, bad):
    bus, coder, lead, gateway = waiting
    gateway.resume_results.append(bad)
    with pytest.raises(BusError) as info:
        bus.approve("act_001", "owner")
    assert info.value.code == "bad_result"

def test_resume_that_runs_out_of_budget_pauses_the_task(waiting, alerts):
    bus, coder, lead, gateway = waiting
    gateway.resume_results.append(paused_result("act_001"))
    bus.approve("act_001", "owner")
    assert bus.task_state("task_1") == "paused_budget"
    assert len(alerts("tool_budget_exceeded")) == 1

def test_approve_rest_uses_its_own_queue_command_then_resumes(waiting):
    bus, coder, lead, gateway = waiting
    result = bus.approve_rest("act_001", "owner")
    assert gateway.commands == [("approve_rest", "act_001", "owner"), ("resume", "act_001")]
    assert result.status is Status.EXECUTED

def test_approve_rest_has_the_same_guards_as_approve(waiting):
    bus, coder, lead, gateway = waiting
    bus.pause("coder_1")
    with pytest.raises(BusError) as info:
        bus.approve_rest("act_001", "owner")
    assert info.value.code == "bad_state"
    with pytest.raises(BusError) as info:
        bus.approve_rest("act_999", "owner")
    assert info.value.code == "unknown_request"
    assert gateway.commands == []

def test_two_waiting_requests_are_independent(build):
    gateway = FakeGateway([pending_result("act_001"), pending_result("act_002")])
    bus, coder, lead = build(gateway, [[act("fs.delete", path="a.py"), act("fs.delete", path="b.py")]])
    bus.approve("act_002", "owner")
    assert bus.pending_approvals() == ["act_001"]
    assert bus.task_state("task_1") == "waiting_approval"

# ---------- deny ----------

def test_deny_tells_the_agent_without_resuming(waiting):
    bus, coder, lead, gateway = waiting
    assert bus.deny("act_001", "owner") is None
    bus.run()
    assert gateway.commands == [("deny", "act_001", "owner")]
    body = body_of(coder, 1)
    assert (body["status"], body["error"], body["rule"], body["action_id"]) == ("denied", "denied", None, "act_001")
    assert bus.pending_approvals() == []
    assert bus.task_state("task_1") == "running"

def test_denied_request_cannot_be_denied_again(waiting):
    bus, coder, lead, gateway = waiting
    bus.deny("act_001", "owner")
    with pytest.raises(BusError) as info:
        bus.deny("act_001", "owner")
    assert info.value.code == "unknown_request"
    assert gateway.commands == [("deny", "act_001", "owner")]

def test_denied_request_cannot_be_approved_afterwards(waiting):
    bus, coder, lead, gateway = waiting
    bus.deny("act_001", "owner")
    with pytest.raises(BusError) as info:
        bus.approve("act_001", "owner")
    assert info.value.code == "unknown_request"

def test_deny_works_even_when_the_task_is_paused(build):
    gateway = FakeGateway([pending_result(), paused_result()])
    bus, coder, lead = build(gateway, [[act("fs.delete", path="a.py"), act("fs.read", path="b.py")]])
    bus.deny("act_001", "owner")
    assert gateway.commands == [("deny", "act_001", "owner")]
    assert bus.pending_approvals() == []

def test_deny_works_even_when_the_agent_is_paused(waiting):
    bus, coder, lead, gateway = waiting
    bus.pause("coder_1")
    bus.deny("act_001", "owner")
    bus.resume("coder_1")
    bus.run()
    assert body_of(coder, 1)["status"] == "denied"

def test_denied_result_carries_the_original_hop_plus_one(waiting):
    bus, coder, lead, gateway = waiting
    bus.deny("act_001", "owner")
    bus.run()
    assert coder.received[1][0].hop == 1

@pytest.mark.parametrize("action_id", ["act_999", None, 5])
def test_deny_of_an_unknown_id_is_rejected(waiting, action_id):
    bus, coder, lead, gateway = waiting
    with pytest.raises(BusError) as info:
        bus.deny(action_id, "owner")
    assert info.value.code == "unknown_request"
    assert gateway.commands == []

def test_deny_error_from_the_queue_keeps_the_request(waiting):
    bus, coder, lead, gateway = waiting
    gateway.errors["deny"] = ApprovalError("bad_state", "detail")
    with pytest.raises(ApprovalError):
        bus.deny("act_001", "owner")
    assert bus.pending_approvals() == ["act_001"]
    bus.run()
    assert len(coder.received) == 1

def test_deny_and_pause_pauses_the_agent_and_holds_the_notice(waiting):
    bus, coder, lead, gateway = waiting
    bus.deny_and_pause("act_001", "owner")
    bus.run()
    assert gateway.commands == [("deny_and_pause", "act_001", "owner")]
    assert len(coder.received) == 1
    assert bus.held == 1
    bus.resume("coder_1")
    bus.run()
    assert body_of(coder, 1)["status"] == "denied"

def test_deny_and_pause_on_an_already_paused_agent_still_denies(waiting):
    bus, coder, lead, gateway = waiting
    bus.pause("coder_1")
    bus.deny_and_pause("act_001", "owner")
    assert bus.pending_approvals() == []
    bus.resume("coder_1")
    bus.run()
    assert body_of(coder, 1)["status"] == "denied"

def test_failed_deny_and_pause_does_not_pause_the_agent(waiting):
    bus, coder, lead, gateway = waiting
    gateway.errors["deny_and_pause"] = ApprovalError("bad_state", "detail")
    with pytest.raises(ApprovalError):
        bus.deny_and_pause("act_001", "owner")
    bus.pause("coder_1")

# ---------- yêu cầu hết hạn ----------

def test_expired_request_is_reported_to_the_agent_when_the_run_starts(waiting):
    bus, coder, lead, gateway = waiting
    gateway.states["act_001"] = RequestState.EXPIRED
    bus.run()
    body = body_of(coder, 1)
    assert (body["status"], body["error"], body["action_id"]) == ("denied", "expired", "act_001")
    assert coder.received[1][0].hop == 1
    assert bus.pending_approvals() == []

def test_expired_request_is_also_reported_when_a_step_starts(waiting):
    bus, coder, lead, gateway = waiting
    gateway.states["act_001"] = RequestState.EXPIRED
    assert bus.step() == 1
    assert body_of(coder, 1)["error"] == "expired"
    assert bus.pending_approvals() == []

def test_expired_request_cannot_be_approved_afterwards(waiting):
    bus, coder, lead, gateway = waiting
    gateway.states["act_001"] = RequestState.EXPIRED
    bus.run()
    with pytest.raises(BusError) as info:
        bus.approve("act_001", "owner")
    assert info.value.code == "unknown_request"

@pytest.mark.parametrize("state", [RequestState.CANCELLED, RequestState.DENIED, RequestState.USED, None])
def test_request_that_ended_otherwise_is_dropped_silently(waiting, state):
    bus, coder, lead, gateway = waiting
    if state is None:
        del gateway.states["act_001"]
    else:
        gateway.states["act_001"] = state
    bus.run()
    assert len(coder.received) == 1
    assert bus.pending_approvals() == []

@pytest.mark.parametrize("state", [RequestState.PENDING, RequestState.APPROVED])
def test_live_request_stays_in_the_map(waiting, state):
    bus, coder, lead, gateway = waiting
    gateway.states["act_001"] = state
    bus.run()
    assert len(coder.received) == 1
    assert bus.pending_approvals() == ["act_001"]

def test_expiry_is_noticed_even_when_nothing_else_is_queued(waiting):
    bus, coder, lead, gateway = waiting
    assert bus.pending == 0
    gateway.states["act_001"] = RequestState.EXPIRED
    assert bus.run() == 1

def test_expired_notice_is_dropped_with_an_alert_when_the_queue_is_full(build, alerts):
    gateway = FakeGateway([pending_result()])
    bus, coder, lead = build(gateway, [delete_turn()], max_queue=1)
    bus.post_human("lead_1", "fill", "task_2")
    gateway.states["act_001"] = RequestState.EXPIRED
    bus.run()
    assert alerts("result_dropped") == [{"reason": "result_dropped", "agent": "coder_1", "task_id": "task_1"}]
    assert bus.pending_approvals() == []

# ---------- lý do dừng ----------

def test_hop_pause_is_reported_once_even_if_two_results_pass_the_limit(build, alerts):
    gateway = FakeGateway([executed_result("g1"), executed_result("g2")])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py"), act("fs.read", path="b.py")]], max_hop=0)
    assert len(alerts("hop_limit_exceeded")) == 1
    assert bus.task_state("task_1") == "paused_budget"

# ---------- kill ----------

def test_kill_only_drops_the_requests_of_that_agent(log):
    gateway = FakeGateway([pending_result("act_001"), pending_result("act_002")])
    bus = Bus(log, gateway=gateway)
    bus.register("coder_1", Role.CODER, MockAgent([delete_turn()]))
    bus.register("coder_2", Role.CODER, MockAgent([[act("fs.delete", path="b.py")]]))
    bus.post_human("coder_1", "go", "task_1")
    bus.post_human("coder_2", "go", "task_2")
    bus.run()
    assert bus.pending_approvals() == ["act_001", "act_002"]
    bus.kill("coder_1")
    assert bus.pending_approvals() == ["act_002"]

# ---------- ngân sách tool ----------

def test_paused_result_pauses_the_task_once(build, alerts):
    gateway = FakeGateway([paused_result("g1"), paused_result("g2")])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py"), act("fs.read", path="b.py")]])
    assert bus.task_state("task_1") == "paused_budget"
    assert alerts("tool_budget_exceeded") == [{"reason": "tool_budget_exceeded", "agent": "coder_1", "task_id": "task_1"}]

def test_paused_notice_is_held_until_the_budget_is_raised(build):
    gateway = FakeGateway([paused_result()])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")]])
    assert len(coder.received) == 1
    assert bus.held == 1
    bus.raise_tool_budget(Role.CODER, "task_1", 1, "owner")
    bus.run()
    body = body_of(coder, 1)
    assert (body["status"], body["rule"]) == ("paused", "budget")

def test_messages_for_a_tool_paused_task_are_held(build):
    gateway = FakeGateway([paused_result()])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")]])
    bus.post_human("lead_1", "later", "task_1")
    bus.run()
    assert lead.received == []

def test_resume_task_does_not_lift_a_tool_pause(build):
    gateway = FakeGateway([paused_result()])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")]])
    with pytest.raises(BusError) as info:
        bus.resume_task("task_1", 5)
    assert info.value.code == "bad_state"
    assert bus.task_state("task_1") == "paused_budget"

def paused_for_both(build):
    gateway = FakeGateway([executed_result(), paused_result()])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")], [act("fs.read", path="b.py")]], max_hop=1)
    assert bus.task_state("task_1") == "paused_budget"
    return bus, coder, gateway

def test_each_pause_reason_is_lifted_only_by_its_own_command(build):
    bus, coder, gateway = paused_for_both(build)
    bus.resume_task("task_1", 1)
    assert bus.task_state("task_1") == "paused_budget"
    bus.raise_tool_budget(Role.CODER, "task_1", 1, "owner")
    assert bus.task_state("task_1") == "running"

def test_tool_pause_can_be_lifted_before_the_hop_pause(build):
    bus, coder, gateway = paused_for_both(build)
    bus.raise_tool_budget(Role.CODER, "task_1", 1, "owner")
    assert bus.task_state("task_1") == "paused_budget"
    bus.resume_task("task_1", 1)
    assert bus.task_state("task_1") == "running"

def test_raise_tool_budget_passes_its_arguments_and_returns_the_total(build):
    gateway = FakeGateway([paused_result()])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")]])
    assert bus.raise_tool_budget(Role.CODER, "task_1", 3, "owner") == 3
    assert gateway.commands == [("raise_budget", Role.CODER, "task_1", 3, "owner")]

def test_raise_tool_budget_is_logged_as_a_control_event(build, events):
    gateway = FakeGateway([paused_result()])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")]])
    bus.raise_tool_budget(Role.CODER, "task_1", 3, "owner")
    assert events("control")[-1]["data"] == {
        "command": "raise_tool_budget", "task_id": "task_1", "role": "coder", "extra": 3, "by": "owner",
    }

def test_raise_tool_budget_for_an_unknown_task_is_rejected(waiting):
    bus, coder, lead, gateway = waiting
    with pytest.raises(BusError) as info:
        bus.raise_tool_budget(Role.CODER, "nope", 1, "owner")
    assert info.value.code == "unknown_task"
    assert gateway.commands == []

def test_raise_tool_budget_for_a_task_not_paused_for_tools_is_rejected(waiting):
    bus, coder, lead, gateway = waiting
    with pytest.raises(BusError) as info:
        bus.raise_tool_budget(Role.CODER, "task_1", 1, "owner")
    assert info.value.code == "bad_state"
    assert gateway.commands == []

def test_raise_tool_budget_for_a_task_paused_only_for_hops_is_rejected(build):
    gateway = FakeGateway([executed_result(), executed_result()])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")], [act("fs.read", path="b.py")]], max_hop=1)
    assert bus.task_state("task_1") == "paused_budget"
    with pytest.raises(BusError) as info:
        bus.raise_tool_budget(Role.CODER, "task_1", 1, "owner")
    assert info.value.code == "bad_state"

@pytest.mark.parametrize("code", ["bad_extra", "bad_role", "halted"])
def test_gateway_refusal_to_raise_the_budget_keeps_the_pause_and_logs_nothing(build, events, code):
    gateway = FakeGateway([paused_result()])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")]])
    gateway.errors["raise_budget"] = GatewayError(code, "detail")
    with pytest.raises(GatewayError) as info:
        bus.raise_tool_budget(Role.CODER, "task_1", 1, "owner")
    assert info.value.code == code
    assert bus.task_state("task_1") == "paused_budget"
    assert [e for e in events("control") if e["data"]["command"] == "raise_tool_budget"] == []

# ---------- nối với Gateway thật ----------

class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

@pytest.fixture
def clock():
    return Clock()

@pytest.fixture
def ws(tmp_path):
    root = tmp_path / "ws"
    (root / "workspace" / "src").mkdir(parents=True)
    for name in ["a.py", "b.py"]:
        (root / "workspace" / "src" / name).write_text("old", encoding="utf-8")
    return root.resolve()

def real_setup(log, ws, clock, max_calls=50):
    policy = parse_policy({
        "version": 1,
        "forbidden_paths": ["policy/**", ".harness/**"],
        "roles": {
            "coder": {
                "actions": ["msg.send", "task.report", "fs.read", "fs.delete"],
                "fs_read": ["workspace/**"],
                "fs_write": ["workspace/src/**"],
                "needs_approval": ["fs.delete"],
                "max_tool_calls": max_calls,
            },
            "lead": {"actions": ["msg.send", "task.report"], "max_tool_calls": 10},
        },
    })
    queue = ApprovalQueue(log, ws, clock=clock)
    gateway = ToolGateway(policy, ws, queue, log)
    bus = Bus(log, gateway=gateway)

    def script(message, context):
        return {
            "delete a": [act("fs.delete", path="workspace/src/a.py")],
            "delete b": [act("fs.delete", path="workspace/src/b.py")],
            "read three": [act("fs.read", path="workspace/src/a.py")] * 3,
            "read": [act("fs.read", path="workspace/src/a.py")],
        }.get(message.body, [])

    coder = MockAgent(script)
    bus.register("coder_1", Role.CODER, coder)
    bus.register("lead_1", Role.LEAD, MockAgent([]))
    return bus, coder, queue

def post(bus, body):
    bus.post_human("coder_1", body, "task_1")
    bus.run()

def test_real_approval_deletes_the_file_and_tells_the_agent(log, ws, clock):
    bus, coder, queue = real_setup(log, ws, clock)
    post(bus, "delete a")
    assert bus.task_state("task_1") == "waiting_approval"
    assert (ws / "workspace" / "src" / "a.py").exists()
    result = bus.approve(bus.pending_approvals()[0], "owner")
    assert result.status is Status.EXECUTED
    bus.run()
    assert not (ws / "workspace" / "src" / "a.py").exists()
    assert body_of(coder, 1)["status"] == "executed"
    assert bus.task_state("task_1") == "running"

def test_real_denial_keeps_the_file(log, ws, clock):
    bus, coder, queue = real_setup(log, ws, clock)
    post(bus, "delete a")
    bus.deny(bus.pending_approvals()[0], "owner")
    bus.run()
    assert (ws / "workspace" / "src" / "a.py").exists()
    assert body_of(coder, 1)["error"] == "denied"

def test_real_expiry_is_reported_and_the_request_cannot_be_approved(log, ws, clock):
    bus, coder, queue = real_setup(log, ws, clock)
    post(bus, "delete a")
    action_id = bus.pending_approvals()[0]
    clock.now += 601
    bus.run()
    assert body_of(coder, 1)["error"] == "expired"
    assert (ws / "workspace" / "src" / "a.py").exists()
    with pytest.raises(BusError) as info:
        bus.approve(action_id, "owner")
    assert info.value.code == "unknown_request"

def test_real_approve_rest_lets_the_next_delete_run_at_once(log, ws, clock):
    bus, coder, queue = real_setup(log, ws, clock)
    post(bus, "delete a")
    bus.approve_rest(bus.pending_approvals()[0], "owner")
    bus.run()
    post(bus, "delete b")
    assert not (ws / "workspace" / "src" / "b.py").exists()
    assert bus.pending_approvals() == []
    assert body_of(coder, 3)["status"] == "executed"

def test_real_deny_and_pause_pauses_the_agent(log, ws, clock):
    bus, coder, queue = real_setup(log, ws, clock)
    post(bus, "delete a")
    bus.deny_and_pause(bus.pending_approvals()[0], "owner")
    post(bus, "read")
    assert bus.held >= 1
    assert len(coder.received) == 1
    with pytest.raises(BusError) as info:
        bus.pause("coder_1")
    assert info.value.code == "bad_state"

def test_real_kill_cancels_the_waiting_request(log, ws, clock):
    bus, coder, queue = real_setup(log, ws, clock)
    post(bus, "delete a")
    action_id = bus.pending_approvals()[0]
    bus.kill("coder_1")
    assert queue.get(action_id).state is RequestState.CANCELLED
    assert bus.pending_approvals() == []

def test_real_tool_budget_pause_and_raise(log, ws, clock):
    bus, coder, queue = real_setup(log, ws, clock, max_calls=2)
    post(bus, "read three")
    assert bus.task_state("task_1") == "paused_budget"
    assert len(coder.received) == 1
    assert bus.raise_tool_budget(Role.CODER, "task_1", 2, "owner") == 2
    bus.run()
    assert [body_of(coder, i)["status"] for i in (1, 2, 3)] == ["executed", "executed", "paused"]
    assert bus.task_state("task_1") == "running"
    post(bus, "read")
    assert body_of(coder, 5)["status"] == "executed"

# ---------- pause all (quyết định #2) ----------

@pytest.mark.parametrize("method", ["approve", "approve_rest"])
def test_approve_while_everything_is_paused_is_a_bad_state(waiting, method):
    bus, coder, lead, gateway = waiting
    bus.pause("all")
    with pytest.raises(BusError) as info:
        getattr(bus, method)("act_001", "owner")
    assert info.value.code == "bad_state"
    assert gateway.commands == []
    assert bus.pending_approvals() == ["act_001"]

def test_approve_works_again_after_resume_all(waiting):
    bus, coder, lead, gateway = waiting
    bus.pause("all")
    bus.resume("all")
    bus.approve("act_001", "owner")
    assert bus.pending_approvals() == []

def test_deny_works_even_when_everything_is_paused(waiting):
    bus, coder, lead, gateway = waiting
    bus.pause("all")
    bus.deny("act_001", "owner")
    bus.resume("all")
    bus.run()
    assert body_of(coder, 1)["status"] == "denied"

def test_deny_and_pause_while_everything_is_paused_still_pauses_the_agent_on_its_own(waiting):
    bus, coder, lead, gateway = waiting
    bus.pause("all")
    bus.deny_and_pause("act_001", "owner")
    bus.resume("all")
    bus.run()
    assert len(coder.received) == 1
    bus.resume("coder_1")
    bus.run()
    assert [body_of(coder, i).get("status") for i in range(1, len(coder.received))] == ["denied"]

def test_killing_an_agent_while_everything_is_paused_drops_its_waiting_request(waiting):
    bus, coder, lead, gateway = waiting
    bus.pause("all")
    bus.kill("coder_1")
    bus.resume("all")
    bus.run()
    assert bus.pending_approvals() == []
    assert len(coder.received) == 1

def test_real_expiry_while_everything_is_paused_is_reported_once_after_resume_all(log, ws, clock):
    bus, coder, queue = real_setup(log, ws, clock)
    post(bus, "delete a")
    action_id = bus.pending_approvals()[0]
    bus.pause("all")
    clock.now += 601
    bus.run()
    assert len(coder.received) == 1
    with pytest.raises(BusError) as info:
        bus.approve(action_id, "owner")
    assert info.value.code == "unknown_request"
    assert (ws / "workspace" / "src" / "a.py").exists()
    bus.resume("all")
    bus.run()
    assert [body_of(coder, i).get("error") for i in range(1, len(coder.received))] == ["expired"]
    assert (ws / "workspace" / "src" / "a.py").exists()

# ---------- hủy task (quyết định #2 phần 2) ----------

def test_kill_task_drops_its_waiting_requests_and_tells_the_gateway(waiting):
    bus, coder, lead, gateway = waiting
    bus.kill_task("task_1")
    assert bus.pending_approvals() == []
    assert bus.task_state("task_1") == "killed"
    assert gateway.killed_tasks == ["task_1"]
    with pytest.raises(BusError) as info:
        bus.approve("act_001", "human")
    assert info.value.code == "unknown_request"
    assert [c for c in gateway.commands if c[0] == "approve"] == []

def test_kill_task_leaves_the_requests_of_other_tasks(build):
    gateway = FakeGateway([pending_result("act_001"), pending_result("act_002")])
    bus, coder, lead = build(gateway, [delete_turn(), delete_turn()])
    bus.post_human("coder_1", "more", "task_2")
    bus.run()
    assert bus.pending_approvals() == ["act_001", "act_002"]
    bus.kill_task("task_1")
    assert bus.pending_approvals() == ["act_002"]
    assert bus.task_state("task_2") == "waiting_approval"
    assert gateway.killed_tasks == ["task_1"]

def test_a_killed_task_sends_no_result_to_the_agent(waiting):
    bus, coder, lead, gateway = waiting
    bus.kill_task("task_1")
    bus.run()
    assert len(coder.received) == 1

def test_raise_tool_budget_of_a_killed_task_is_rejected(build):
    gateway = FakeGateway([paused_result()])
    bus, coder, lead = build(gateway, [delete_turn()])
    assert bus.task_state("task_1") == "paused_budget"
    bus.kill_task("task_1")
    with pytest.raises(BusError) as info:
        bus.raise_tool_budget(Role.CODER, "task_1", 5, "human")
    assert info.value.code == "task_killed"
    assert [c for c in gateway.commands if c[0] == "raise_budget"] == []
