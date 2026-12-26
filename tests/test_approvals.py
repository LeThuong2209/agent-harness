import copy
import dataclasses
import threading
import pytest
from harness.approvals import (
    ApprovalError,
    ApprovalQueue,
    RequestState,
    Ticket,
    TicketStatus,
    args_hash,
)
from harness.auditlog import AuditLogError, verify
from harness.policy import HARD_DENIED_ACTIONS, parse_policy
from harness.policy_engine import Decision, EngineContext, Rule, Verdict, decide
from harness.roles import Role
from harness.schema import AgentAction

ASK = Decision(verdict=Verdict.ASK_HUMAN, rule=Rule.NEEDS_APPROVAL)
ASK_DOMAIN = Decision(verdict=Verdict.ASK_HUMAN, rule=Rule.UNKNOWN_DOMAIN)
ASK_TAINT = Decision(verdict=Verdict.ASK_HUMAN, rule=Rule.TAINTED_SHELL)
GRANTABLE_FILES = [f"f{i:02d}.py" for i in range(14)]

class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds

class FlakyLog:
    """Bọc AuditLog và làm hỏng việc ghi khi được yêu cầu."""
    def __init__(self, inner):
        self.inner = inner
        self.fail = False

    def append(self, type_, data):
        if self.fail:
            raise AuditLogError("bad_entry", "injected failure")
        return self.inner.append(type_, data)

def ctx(agent="coder_1", task="task_1", tainted=False):
    return EngineContext(agent_id=agent, role=Role.CODER, task_id=task, tainted=tainted)

def delete(path="workspace/src/a.py"):
    return AgentAction(action="fs.delete", args={"path": path})

def fetch(url="https://example.com/a"):
    return AgentAction(action="net.fetch", args={"url": url})

@pytest.fixture
def clock():
    return Clock()

@pytest.fixture
def ws(tmp_path):
    root = tmp_path / "ws"
    (root / "workspace" / "src" / "sub").mkdir(parents=True)
    (root / "workspace" / "tests").mkdir(parents=True)
    for name in ["a.py", "b.py", "c.py", "d.py", "e.py", *GRANTABLE_FILES]:
        (root / "workspace" / "src" / name).write_text("x", encoding="utf-8")
    (root / "workspace" / "src" / "sub" / "d.py").write_text("x", encoding="utf-8")
    (root / "workspace" / "tests" / "t.py").write_text("x", encoding="utf-8")
    return root

@pytest.fixture
def make_queue(log, ws, clock):
    def build(**kwargs):
        return ApprovalQueue(kwargs.pop("log", log), ws, clock=clock, **kwargs)
    return build

@pytest.fixture
def queue(make_queue):
    return make_queue()

def submit(queue, path="workspace/src/a.py", **ctx_kwargs):
    return queue.submit(ctx(**ctx_kwargs), delete(path), ASK)

def approved_ticket(queue, path="workspace/src/a.py", **ctx_kwargs):
    ticket = submit(queue, path, **ctx_kwargs)
    queue.approve(ticket.action_id, "owner")
    return ticket

def refused(ticket, reason):
    assert (ticket.status, ticket.action_id, ticket.reason) == (TicketStatus.REFUSED, None, reason)

# ---------- kiểu và cấu hình ----------

def test_ticket_and_state_values():
    assert {s.value for s in TicketStatus} == {"pending", "approved", "refused"}
    assert {s.value for s in RequestState} == {"pending", "approved", "used", "denied", "expired", "cancelled"}

def test_ticket_is_frozen():
    ticket = Ticket(status=TicketStatus.PENDING, action_id="act_001")
    with pytest.raises(dataclasses.FrozenInstanceError):
        ticket.status = TicketStatus.APPROVED

def test_approval_error_carries_code_and_detail():
    error = ApprovalError("bad_state", "x")
    assert (error.code, error.detail, str(error)) == ("bad_state", "x", "bad_state: x")
    assert isinstance(error, ValueError)

def test_args_hash_is_a_stable_sha256():
    first = args_hash("fs.delete", {"path": "a", "x": 1})
    assert len(first) == 64 and set(first) <= set("0123456789abcdef")
    assert first == args_hash("fs.delete", {"x": 1, "path": "a"})

@pytest.mark.parametrize("other", [
    ("fs.delete", {"path": "b", "x": 1}),
    ("fs.read", {"path": "a", "x": 1}),
    ("fs.delete", {"path": "a", "x": 2}),
    ("fs.delete", {"path": "a"}),
    ("fs.delete", {"path": "a ", "x": 1}),
])
def test_args_hash_changes_with_any_difference(other):
    assert args_hash("fs.delete", {"path": "a", "x": 1}) != args_hash(*other)

def test_args_hash_sees_nested_changes():
    assert args_hash("pkg.install", {"packages": ["a", "b"]}) != args_hash("pkg.install", {"packages": ["a", "c"]})

def test_args_hash_rejects_values_that_are_not_json():
    with pytest.raises(ApprovalError) as info:
        args_hash("fs.delete", {"path": object()})
    assert info.value.code == "bad_action"

@pytest.mark.parametrize("name", ["ttl", "approval_ttl", "grant_ttl"])
@pytest.mark.parametrize("value", [0, -1, None, True, "1", float("nan"), float("inf")])
def test_bad_durations_are_rejected(log, ws, name, value):
    with pytest.raises(ApprovalError) as info:
        ApprovalQueue(log, ws, **{name: value})
    assert info.value.code == "bad_config"

@pytest.mark.parametrize("value", [-1, None, True, "1", float("nan"), float("inf")])
def test_bad_cooldown_is_rejected(log, ws, value):
    with pytest.raises(ApprovalError) as info:
        ApprovalQueue(log, ws, cooldown=value)
    assert info.value.code == "bad_config"

@pytest.mark.parametrize("name", ["max_uses", "max_pending", "max_per_agent"])
@pytest.mark.parametrize("value", [0, -1, None, True, "5", 1.5])
def test_bad_counts_are_rejected(log, ws, name, value):
    with pytest.raises(ApprovalError) as info:
        ApprovalQueue(log, ws, **{name: value})
    assert info.value.code == "bad_config"

def test_queue_works_with_the_default_clock(log, ws):
    queue = ApprovalQueue(log, ws)
    assert queue.submit(ctx(), delete(), ASK).status == TicketStatus.PENDING

# ---------- submit ----------

def test_submit_returns_pending_tickets_with_sequential_ids(queue):
    first, second = submit(queue, "workspace/src/a.py"), submit(queue, "workspace/src/b.py")
    assert (first.status, first.action_id, first.reason) == (TicketStatus.PENDING, "act_001", None)
    assert second.action_id == "act_002"

def test_pending_snapshot_describes_the_request(queue):
    submit(queue)
    [request] = queue.pending()
    assert (request.action_id, request.agent_id, request.task_id) == ("act_001", "coder_1", "task_1")
    assert (request.action, request.args, request.state) == ("fs.delete", {"path": "workspace/src/a.py"}, RequestState.PENDING)
    assert request.args_hash == args_hash("fs.delete", {"path": "workspace/src/a.py"})
    assert request.rule == "needs_approval"
    assert (request.created_at, request.expires_at) == (1000.0, 1600.0)
    assert request.approved_by is None
    assert request.auto_by_grant is False

def test_rule_of_the_question_is_kept(queue):
    queue.submit(ctx(), fetch(), ASK_DOMAIN)
    assert queue.pending()[0].rule == "unknown_domain"

def test_stored_args_are_a_deep_copy_of_what_was_submitted(queue):
    args = {"path": "workspace/src/a.py"}
    queue.submit(ctx(), AgentAction(action="fs.delete", args=args), ASK)
    args["path"] = "policy/default.yaml"
    assert queue.pending()[0].args == {"path": "workspace/src/a.py"}

def test_snapshots_do_not_expose_internal_state(queue):
    submit(queue)
    queue.pending()[0].args["path"] = "policy/default.yaml"
    assert queue.pending()[0].args == {"path": "workspace/src/a.py"}

def test_get_returns_a_snapshot_in_any_state_or_none(queue):
    ticket = submit(queue)
    queue.deny(ticket.action_id, "owner")
    assert queue.get(ticket.action_id).state == RequestState.DENIED
    assert queue.get("act_999") is None

def test_pending_lists_only_pending_requests_in_id_order(queue):
    first, second, third = (submit(queue, f"workspace/src/{n}.py") for n in "abc")
    queue.deny(second.action_id, "owner")
    queue.approve(third.action_id, "owner")
    assert [r.action_id for r in queue.pending()] == [first.action_id]

@pytest.mark.parametrize("decision", [
    Decision(verdict=Verdict.ALLOW, rule=Rule.ALLOWED),
    Decision(verdict=Verdict.DENY, rule=Rule.FORBIDDEN_ZONE, alert=True),
    Decision(verdict=Verdict.DENY, rule=Rule.HARD_DENIED),
    Decision(verdict=Verdict.PAUSED_BUDGET, rule=Rule.BUDGET),
    Decision(verdict=Verdict.ASK_HUMAN, rule=Rule.ALLOWED),
    Decision(verdict=Verdict.ASK_HUMAN, rule=Rule.HARD_DENIED),
    Decision(verdict=Verdict.ALLOW, rule=Rule.NEEDS_APPROVAL),
    Decision(verdict=Verdict.DENY, rule=Rule.UNKNOWN_DOMAIN),
    Decision(verdict=Verdict.PAUSED_BUDGET, rule=Rule.TAINTED_SHELL),
])
def test_only_real_ask_decisions_enter_the_queue(queue, decision):
    with pytest.raises(ApprovalError) as info:
        queue.submit(ctx(), delete(), decision)
    assert info.value.code == "not_askable"
    assert queue.pending() == []

@pytest.mark.parametrize("action", sorted(HARD_DENIED_ACTIONS))
def test_forbidden_actions_never_enter_the_queue_even_with_an_ask_decision(queue, action):
    with pytest.raises(ApprovalError) as info:
        queue.submit(ctx(), AgentAction(action=action, args={}), ASK)
    assert info.value.code == "forbidden_action"
    assert queue.pending() == []

@pytest.mark.parametrize("action", ["rm.everything", "", None, 5, ["fs.delete"]])
def test_unknown_action_names_are_rejected(queue, action):
    with pytest.raises(ApprovalError) as info:
        queue.submit(ctx(), AgentAction(action=action, args={}), ASK)
    assert info.value.code == "bad_action"

@pytest.mark.parametrize("args", [None, [], "x", 5, {"path": object()}, {"a": float("nan")}])
def test_bad_args_are_rejected(queue, args):
    with pytest.raises(ApprovalError) as info:
        queue.submit(ctx(), AgentAction(action="fs.delete", args=args), ASK)
    assert info.value.code == "bad_action"

def test_submit_from_a_killed_agent_is_refused(queue):
    queue.agent_killed("coder_1")
    refused(submit(queue), "agent_killed")

# ---------- trùng lặp ----------

def test_same_pending_request_returns_the_same_id(queue):
    first = submit(queue)
    again = submit(queue)
    assert (again.status, again.action_id) == (TicketStatus.PENDING, first.action_id)
    assert len(queue.pending()) == 1

def test_same_request_with_equal_args_in_a_new_dict_is_a_duplicate(queue):
    first = queue.submit(ctx(), AgentAction(action="fs.delete", args={"path": "workspace/src/a.py"}), ASK)
    again = queue.submit(ctx(), AgentAction(action="fs.delete", args={"path": "workspace/src/a.py"}), ASK)
    assert again.action_id == first.action_id

@pytest.mark.parametrize("other", [
    {"agent": "coder_2"},
    {"task": "task_2"},
])
def test_different_agent_or_task_is_not_a_duplicate(queue, other):
    first = submit(queue)
    assert submit(queue, **other).action_id != first.action_id

def test_different_args_are_not_a_duplicate(queue):
    assert submit(queue, "workspace/src/a.py").action_id != submit(queue, "workspace/src/b.py").action_id

def test_approved_but_unused_request_is_returned_for_a_duplicate(queue):
    first = approved_ticket(queue)
    again = submit(queue)
    assert (again.status, again.action_id) == (TicketStatus.APPROVED, first.action_id)

def test_duplicates_do_not_count_against_the_limits(make_queue):
    queue = make_queue(max_pending=1, max_per_agent=1)
    first = submit(queue)
    assert submit(queue).action_id == first.action_id

def test_used_request_does_not_block_a_new_identical_request(queue):
    first = approved_ticket(queue)
    assert queue.consume(first.action_id, ctx(), delete())
    second = submit(queue)
    assert (second.status, second.action_id) == (TicketStatus.PENDING, "act_002")

# ---------- approve, deny, consume ----------

def test_approve_then_consume_succeeds_exactly_once(queue):
    ticket = approved_ticket(queue)
    assert queue.get(ticket.action_id).state == RequestState.APPROVED
    assert queue.consume(ticket.action_id, ctx(), delete()) is True
    assert queue.consume(ticket.action_id, ctx(), delete()) is False
    assert queue.get(ticket.action_id).state == RequestState.USED

def test_approver_is_recorded(queue):
    ticket = submit(queue)
    queue.approve(ticket.action_id, "owner")
    assert queue.get(ticket.action_id).approved_by == "owner"

@pytest.mark.parametrize("by", ["", "   ", None, 5, ["owner"]])
def test_approver_must_be_a_non_empty_string(queue, by):
    ticket = submit(queue)
    for method in (queue.approve, queue.deny, queue.deny_and_pause, queue.approve_rest):
        with pytest.raises(ApprovalError) as info:
            method(ticket.action_id, by)
        assert info.value.code == "bad_approver"
    assert queue.get(ticket.action_id).state == RequestState.PENDING

@pytest.mark.parametrize("method", ["approve", "deny", "deny_and_pause", "approve_rest"])
def test_commands_on_unknown_requests_are_rejected(queue, method):
    with pytest.raises(ApprovalError) as info:
        getattr(queue, method)("act_999", "owner")
    assert info.value.code == "unknown_request"

@pytest.mark.parametrize("method", ["approve", "deny", "deny_and_pause", "approve_rest"])
def test_commands_need_a_pending_request(queue, method):
    ticket = approved_ticket(queue)
    with pytest.raises(ApprovalError) as info:
        getattr(queue, method)(ticket.action_id, "owner")
    assert info.value.code == "bad_state"

def test_denied_request_cannot_be_approved_or_consumed(queue):
    ticket = submit(queue)
    queue.deny(ticket.action_id, "owner")
    with pytest.raises(ApprovalError):
        queue.approve(ticket.action_id, "owner")
    assert queue.consume(ticket.action_id, ctx(), delete()) is False

def test_deny_marks_the_request_denied(queue):
    ticket = submit(queue)
    queue.deny(ticket.action_id, "owner")
    request = queue.get(ticket.action_id)
    assert (request.state, request.approved_by) == (RequestState.DENIED, None)

def test_deny_and_pause_returns_the_agent_to_pause(queue):
    ticket = submit(queue, agent="coder_2")
    assert queue.deny_and_pause(ticket.action_id, "owner") == "coder_2"
    assert queue.get(ticket.action_id).state == RequestState.DENIED

def test_pending_request_cannot_be_consumed(queue):
    ticket = submit(queue)
    assert queue.consume(ticket.action_id, ctx(), delete()) is False

@pytest.mark.parametrize("action_id", ["act_999", "", None, 5, ["act_001"]])
def test_consume_of_an_unknown_id_is_false(queue, action_id):
    assert queue.consume(action_id, ctx(), delete()) is False

@pytest.mark.parametrize("path", ["workspace/src/b.py", "workspace/src/a.p", "workspace/src/a.py ", "policy/default.yaml", "workspace/src/A.py"])
def test_consume_fails_when_args_changed_by_even_one_character(queue, path):
    ticket = approved_ticket(queue)
    assert queue.consume(ticket.action_id, ctx(), delete(path)) is False
    assert queue.get(ticket.action_id).state == RequestState.APPROVED

def test_consume_fails_for_another_action_name(queue):
    ticket = approved_ticket(queue)
    other = AgentAction(action="fs.read", args={"path": "workspace/src/a.py"})
    assert queue.consume(ticket.action_id, ctx(), other) is False

def test_consume_fails_for_another_agent_or_task(queue):
    ticket = approved_ticket(queue)
    assert queue.consume(ticket.action_id, ctx(agent="coder_2"), delete()) is False
    assert queue.consume(ticket.action_id, ctx(task="task_2"), delete()) is False
    assert queue.consume(ticket.action_id, ctx(), delete()) is True

def test_failed_consume_does_not_burn_the_approval(queue):
    ticket = approved_ticket(queue)
    assert queue.consume(ticket.action_id, ctx(), delete("workspace/src/b.py")) is False
    assert queue.consume(ticket.action_id, ctx(), delete()) is True

def test_changing_args_after_submit_is_caught_at_consume(queue):
    args = {"path": "workspace/src/a.py"}
    ticket = queue.submit(ctx(), AgentAction(action="fs.delete", args=args), ASK)
    queue.approve(ticket.action_id, "owner")
    args["path"] = "policy/default.yaml"
    assert queue.consume(ticket.action_id, ctx(), AgentAction(action="fs.delete", args=args)) is False
    assert queue.consume(ticket.action_id, ctx(), delete()) is True

def test_consume_does_not_modify_the_action(queue):
    ticket = approved_ticket(queue)
    action = delete()
    before = copy.deepcopy(action)
    queue.consume(ticket.action_id, ctx(), action)
    assert action == before

def test_consume_ignores_taint_of_the_context(queue):
    ticket = approved_ticket(queue)
    assert queue.consume(ticket.action_id, ctx(tainted=True), delete()) is True

def test_mismatch_on_an_approved_request_raises_an_alert(queue, alerts):
    ticket = approved_ticket(queue)
    queue.consume(ticket.action_id, ctx(), delete("workspace/src/b.py"))
    found = alerts("approval_mismatch")
    assert len(found) == 1
    assert (found[0]["action_id"], found[0]["agent_id"]) == (ticket.action_id, "coder_1")

def test_unknown_id_does_not_raise_an_alert(queue, alerts):
    queue.consume("act_999", ctx(), delete())
    assert alerts("approval_mismatch") == []

# ---------- ghi log trước, đánh dấu sau ----------

def test_consume_fails_closed_when_the_log_fails(log, make_queue):
    flaky = FlakyLog(log)
    queue = make_queue(log=flaky)
    ticket = approved_ticket(queue)
    flaky.fail = True
    assert queue.consume(ticket.action_id, ctx(), delete()) is False
    assert queue.get(ticket.action_id).state == RequestState.APPROVED
    flaky.fail = False
    assert queue.consume(ticket.action_id, ctx(), delete()) is True

def test_approve_does_not_change_state_when_the_log_fails(log, make_queue):
    flaky = FlakyLog(log)
    queue = make_queue(log=flaky)
    ticket = submit(queue)
    flaky.fail = True
    with pytest.raises(ApprovalError) as info:
        queue.approve(ticket.action_id, "owner")
    assert info.value.code == "log_failed"
    assert queue.get(ticket.action_id).state == RequestState.PENDING

def test_deny_does_not_change_state_when_the_log_fails(log, make_queue):
    flaky = FlakyLog(log)
    queue = make_queue(log=flaky)
    ticket = submit(queue)
    flaky.fail = True
    with pytest.raises(ApprovalError) as info:
        queue.deny(ticket.action_id, "owner")
    assert info.value.code == "log_failed"
    assert queue.get(ticket.action_id).state == RequestState.PENDING

def test_submit_creates_nothing_when_the_log_fails(log, make_queue):
    flaky = FlakyLog(log)
    queue = make_queue(log=flaky)
    flaky.fail = True
    with pytest.raises(ApprovalError) as info:
        submit(queue)
    assert info.value.code == "log_failed"
    flaky.fail = False
    assert queue.pending() == []
    assert submit(queue).action_id == "act_001"

def test_approve_rest_creates_no_grant_when_the_log_fails(log, make_queue):
    flaky = FlakyLog(log)
    queue = make_queue(log=flaky)
    ticket = submit(queue)
    flaky.fail = True
    with pytest.raises(ApprovalError):
        queue.approve_rest(ticket.action_id, "owner")
    flaky.fail = False
    assert queue.get(ticket.action_id).state == RequestState.PENDING
    assert submit(queue, "workspace/src/b.py").status == TicketStatus.PENDING

# ---------- hạn ----------

def test_pending_request_expires_at_the_ttl_boundary(queue, clock):
    ticket = submit(queue)
    clock.advance(599.5)
    assert [r.action_id for r in queue.pending()] == [ticket.action_id]
    clock.advance(0.5)
    assert queue.pending() == []
    assert queue.get(ticket.action_id).state == RequestState.EXPIRED

def test_expired_pending_request_cannot_be_approved(queue, clock):
    ticket = submit(queue)
    clock.advance(600)
    with pytest.raises(ApprovalError) as info:
        queue.approve(ticket.action_id, "owner")
    assert info.value.code == "expired"
    assert queue.get(ticket.action_id).state == RequestState.EXPIRED

@pytest.mark.parametrize("method", ["deny", "deny_and_pause", "approve_rest"])
def test_expired_pending_request_cannot_be_decided(queue, clock, method):
    ticket = submit(queue)
    clock.advance(600)
    with pytest.raises(ApprovalError) as info:
        getattr(queue, method)(ticket.action_id, "owner")
    assert info.value.code == "expired"

def test_approval_expires_ten_minutes_after_the_approval_not_after_the_submit(queue, clock):
    ticket = submit(queue)
    clock.advance(500)
    queue.approve(ticket.action_id, "owner")
    assert queue.get(ticket.action_id).expires_at == 1000 + 500 + 600
    clock.advance(599.5)
    assert queue.consume(ticket.action_id, ctx(), delete()) is True

def test_unused_approval_expires_at_the_boundary(queue, clock):
    ticket = approved_ticket(queue)
    clock.advance(600)
    assert queue.consume(ticket.action_id, ctx(), delete()) is False
    assert queue.get(ticket.action_id).state == RequestState.EXPIRED

def test_just_before_the_boundary_an_approval_is_still_good(queue, clock):
    ticket = approved_ticket(queue)
    clock.advance(599.999)
    assert queue.consume(ticket.action_id, ctx(), delete()) is True

def test_failed_attempts_do_not_extend_an_approval(queue, clock):
    ticket = approved_ticket(queue)
    for _ in range(5):
        clock.advance(100)
        queue.consume(ticket.action_id, ctx(), delete("workspace/src/b.py"))
    clock.advance(100)
    assert queue.consume(ticket.action_id, ctx(), delete()) is False

def test_custom_ttls_are_used(make_queue, clock):
    queue = make_queue(ttl=10, approval_ttl=5)
    first = submit(queue)
    clock.advance(9.9)
    queue.approve(first.action_id, "owner")
    assert queue.get(first.action_id).expires_at == clock.now + 5
    clock.advance(5)
    assert queue.consume(first.action_id, ctx(), delete()) is False

def test_expiry_is_logged(queue, clock, events):
    submit(queue)
    clock.advance(600)
    queue.pending()
    assert [e["data"]["event"] for e in events("approval")] == ["submitted", "expired"]

# ---------- cooldown ----------

def test_denied_request_cannot_be_asked_again_for_five_minutes(queue, clock, alerts):
    ticket = submit(queue)
    queue.deny(ticket.action_id, "owner")
    clock.advance(299.5)
    refused(submit(queue), "cooldown")
    assert len(alerts("approval_cooldown")) == 1
    clock.advance(0.5)
    assert submit(queue).status == TicketStatus.PENDING

def test_cooldown_is_per_agent_task_and_args(queue):
    ticket = submit(queue)
    queue.deny(ticket.action_id, "owner")
    assert submit(queue, agent="coder_2").status == TicketStatus.PENDING
    assert submit(queue, task="task_2").status == TicketStatus.PENDING
    assert submit(queue, "workspace/src/b.py").status == TicketStatus.PENDING

def test_deny_and_pause_also_starts_the_cooldown(queue):
    ticket = submit(queue)
    queue.deny_and_pause(ticket.action_id, "owner")
    refused(submit(queue), "cooldown")

def test_cooldown_after_expiry_counts_from_the_expiry_moment(queue, clock):
    submit(queue)
    clock.advance(700)
    queue.pending()
    clock.advance(199)
    refused(submit(queue), "cooldown")
    clock.advance(1)
    assert submit(queue).status == TicketStatus.PENDING

def test_cooldown_after_an_unused_approval_expires(queue, clock):
    approved_ticket(queue)
    clock.advance(600)
    queue.pending()
    refused(submit(queue), "cooldown")
    clock.advance(300)
    assert submit(queue).status == TicketStatus.PENDING

def test_used_requests_have_no_cooldown(queue):
    ticket = approved_ticket(queue)
    queue.consume(ticket.action_id, ctx(), delete())
    assert submit(queue).status == TicketStatus.PENDING

def test_cooldown_can_be_switched_off(make_queue):
    queue = make_queue(cooldown=0)
    ticket = submit(queue)
    queue.deny(ticket.action_id, "owner")
    assert submit(queue).status == TicketStatus.PENDING

def test_cooldown_does_not_burn_ids(queue):
    ticket = submit(queue)
    queue.deny(ticket.action_id, "owner")
    refused(submit(queue), "cooldown")
    assert submit(queue, "workspace/src/b.py").action_id == "act_002"

# ---------- giới hạn ----------

def test_queue_full_refuses_new_requests_with_an_alert(make_queue, alerts):
    queue = make_queue(max_pending=3)
    for name in "abc":
        assert submit(queue, f"workspace/src/{name}.py", agent=f"agent_{name}").status == TicketStatus.PENDING
    refused(submit(queue, "workspace/src/d.py", agent="agent_d"), "queue_full")
    found = alerts("approval_queue_full")
    assert len(found) == 1
    assert found[0]["agent_id"] == "agent_d"

def test_approved_but_unused_requests_count_toward_the_queue_limit(make_queue):
    queue = make_queue(max_pending=2)
    approved_ticket(queue, "workspace/src/a.py", agent="agent_a")
    submit(queue, "workspace/src/b.py", agent="agent_b")
    refused(submit(queue, "workspace/src/c.py", agent="agent_c"), "queue_full")

def test_denied_request_frees_its_slot(make_queue):
    queue = make_queue(max_pending=1, cooldown=0)
    ticket = submit(queue, agent="agent_a")
    refused(submit(queue, "workspace/src/b.py", agent="agent_b"), "queue_full")
    queue.deny(ticket.action_id, "owner")
    assert submit(queue, "workspace/src/b.py", agent="agent_b").status == TicketStatus.PENDING

def test_consumed_request_frees_its_slot(make_queue):
    queue = make_queue(max_pending=1)
    ticket = approved_ticket(queue, agent="agent_a")
    refused(submit(queue, "workspace/src/b.py", agent="agent_b"), "queue_full")
    assert queue.consume(ticket.action_id, ctx(agent="agent_a"), delete()) is True
    assert submit(queue, "workspace/src/b.py", agent="agent_b").status == TicketStatus.PENDING

def test_expired_request_frees_its_slot(make_queue, clock):
    queue = make_queue(max_pending=1)
    approved_ticket(queue, agent="agent_a")
    refused(submit(queue, "workspace/src/b.py", agent="agent_b"), "queue_full")
    clock.advance(600)
    assert submit(queue, "workspace/src/b.py", agent="agent_b").status == TicketStatus.PENDING

def test_per_agent_limit_refuses_with_an_alert(make_queue, alerts):
    queue = make_queue(max_per_agent=2)
    submit(queue, "workspace/src/a.py")
    submit(queue, "workspace/src/b.py")
    refused(submit(queue, "workspace/src/c.py"), "agent_limit")
    assert len(alerts("approval_agent_limit")) == 1
    assert submit(queue, "workspace/src/c.py", agent="coder_2").status == TicketStatus.PENDING

def test_agent_limit_is_reported_before_queue_full(make_queue):
    queue = make_queue(max_pending=2, max_per_agent=2)
    submit(queue, "workspace/src/a.py")
    submit(queue, "workspace/src/b.py")
    refused(submit(queue, "workspace/src/c.py"), "agent_limit")

def test_refusals_do_not_burn_ids(make_queue):
    queue = make_queue(max_per_agent=1)
    submit(queue, "workspace/src/a.py")
    refused(submit(queue, "workspace/src/b.py"), "agent_limit")
    assert submit(queue, "workspace/src/b.py", agent="coder_2").action_id == "act_002"

def test_default_limits_are_ten_per_agent_and_one_hundred_overall(queue):
    for name in GRANTABLE_FILES[:10]:
        assert submit(queue, f"workspace/src/{name}").status == TicketStatus.PENDING
    refused(submit(queue, "workspace/src/a.py"), "agent_limit")
    for index in range(10):
        for agent in range(9):
            queue.submit(ctx(agent=f"agent_{index}_{agent}"), delete(f"workspace/src/x{index}.py"), ASK)
    assert len(queue.pending()) == 100
    refused(queue.submit(ctx(agent="late"), delete("workspace/src/late.py"), ASK), "queue_full")

# ---------- approve_rest: grant ----------

def test_approve_rest_approves_the_request_and_covers_the_directory(queue, events):
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    assert queue.get(ticket.action_id).state == RequestState.APPROVED
    assert queue.get(ticket.action_id).approved_by == "owner"
    auto = submit(queue, "workspace/src/b.py")
    assert (auto.status, auto.action_id) == (TicketStatus.APPROVED, "act_002")
    request = queue.get(auto.action_id)
    assert (request.state, request.auto_by_grant) == (RequestState.APPROVED, True)
    assert queue.consume(auto.action_id, ctx(), delete("workspace/src/b.py")) is True
    assert queue.consume(auto.action_id, ctx(), delete("workspace/src/b.py")) is False
    assert [e["data"]["event"] for e in events("approval")] == ["submitted", "approved_rest", "auto_approved", "consumed"]

def test_auto_approved_request_still_needs_consume_and_expires(queue, clock):
    queue_ticket = submit(queue)
    queue.approve_rest(queue_ticket.action_id, "owner")
    auto = submit(queue, "workspace/src/b.py")
    assert queue.get(auto.action_id).expires_at == clock.now + 600
    clock.advance(600)
    assert queue.consume(auto.action_id, ctx(), delete("workspace/src/b.py")) is False

def test_auto_approval_uses_the_approval_ttl_not_the_pending_ttl(make_queue, clock):
    queue = make_queue(ttl=100, approval_ttl=50)
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    auto = submit(queue, "workspace/src/b.py")
    assert queue.get(auto.action_id).expires_at == clock.now + 50

def test_auto_approval_log_does_not_contain_the_scope(queue, log_path):
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    submit(queue, "workspace/src/b.py")
    assert "workspace/src" not in log_path.read_text(encoding="utf-8")

def test_auto_approved_request_is_also_bound_to_its_args(queue):
    ticket = submit(queue)
    queue.approve_rest(ticket.action_id, "owner")
    auto = submit(queue, "workspace/src/b.py")
    assert queue.consume(auto.action_id, ctx(), delete("workspace/src/c.py")) is False

@pytest.mark.parametrize("path", ["workspace/src/c.py", "workspace/./src/c.py", "workspace/tests/../src/c.py"])
def test_grant_covers_files_in_the_same_resolved_directory(queue, path):
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    assert submit(queue, path).status == TicketStatus.APPROVED

@pytest.mark.parametrize("path", [
    "workspace/src/sub/d.py",
    "workspace/tests/t.py",
    "workspace/src/sub",
    "workspace/src",
    "workspace/src/missing.py",
    "../x",
    "/etc/passwd",
])
def test_grant_does_not_cover_other_targets(queue, path):
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    assert submit(queue, path).status == TicketStatus.PENDING

@pytest.mark.parametrize("other", [{"agent": "coder_2"}, {"task": "task_2"}])
def test_grant_is_bound_to_the_agent_and_the_task(queue, other):
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    assert submit(queue, "workspace/src/b.py", **other).status == TicketStatus.PENDING

def test_grant_is_bound_to_the_action(queue):
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    assert queue.submit(ctx(), fetch(), ASK_DOMAIN).status == TicketStatus.PENDING

def test_grant_does_not_apply_to_a_tainted_context(queue):
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    assert submit(queue, "workspace/src/b.py", tainted=True).status == TicketStatus.PENDING

def test_grant_uses_are_limited(make_queue):
    queue = make_queue(max_uses=2)
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    assert submit(queue, "workspace/src/b.py").status == TicketStatus.APPROVED
    assert submit(queue, "workspace/src/c.py").status == TicketStatus.APPROVED
    assert submit(queue, "workspace/src/d.py").status == TicketStatus.PENDING

def test_default_grant_allows_ten_uses_not_more(make_queue):
    queue = make_queue(max_per_agent=50, max_pending=50)
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    statuses = [submit(queue, f"workspace/src/{name}").status for name in GRANTABLE_FILES[:12]]
    assert statuses.count(TicketStatus.APPROVED) == 10
    assert statuses[:10] == [TicketStatus.APPROVED] * 10
    assert statuses[10:] == [TicketStatus.PENDING] * 2

def test_grant_expires_thirty_minutes_after_it_was_given_and_does_not_slide(queue, clock):
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    clock.advance(1000)
    first = submit(queue, "workspace/src/b.py")
    assert first.status == TicketStatus.APPROVED
    queue.consume(first.action_id, ctx(), delete("workspace/src/b.py"))
    clock.advance(799.5)
    assert submit(queue, "workspace/src/c.py").status == TicketStatus.APPROVED
    clock.advance(0.5)
    assert submit(queue, "workspace/src/d.py").status == TicketStatus.PENDING

def test_custom_grant_ttl_is_used(make_queue, clock):
    queue = make_queue(grant_ttl=10)
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    clock.advance(10)
    assert submit(queue, "workspace/src/b.py").status == TicketStatus.PENDING

def test_auto_approved_requests_count_toward_the_limits(make_queue):
    queue = make_queue(max_per_agent=2)
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    assert submit(queue, "workspace/src/b.py").status == TicketStatus.APPROVED
    refused(submit(queue, "workspace/src/c.py"), "agent_limit")

def test_a_new_approve_rest_replaces_an_exhausted_grant(make_queue):
    queue = make_queue(max_uses=1)
    first = submit(queue, "workspace/src/a.py")
    queue.approve_rest(first.action_id, "owner")
    assert submit(queue, "workspace/src/b.py").status == TicketStatus.APPROVED
    pending = submit(queue, "workspace/src/c.py")
    assert pending.status == TicketStatus.PENDING
    queue.approve_rest(pending.action_id, "owner")
    assert submit(queue, "workspace/src/d.py").status == TicketStatus.APPROVED

def test_grant_creation_is_logged_without_the_scope_text(queue, events, log_path):
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    data = [e["data"] for e in events("approval") if e["data"]["event"] == "approved_rest"][0]
    assert (data["action"], data["scope_kind"], data["by"]) == ("fs.delete", "directory", "owner")
    assert len(data["scope_hash"]) == 64
    assert "workspace/src" not in log_path.read_text(encoding="utf-8")

# ---------- approve_rest: net.fetch ----------

def test_net_grant_covers_the_same_host_with_any_path_and_query(queue):
    ticket = queue.submit(ctx(), fetch("https://example.com/a?x=1"), ASK_DOMAIN)
    queue.approve_rest(ticket.action_id, "owner")
    for url in ["https://example.com/other/path?q=zzz", "https://EXAMPLE.com/", "https://example.com:443/x", "https://example.com"]:
        assert queue.submit(ctx(), fetch(url), ASK_DOMAIN).status == TicketStatus.APPROVED, url

@pytest.mark.parametrize("url", [
    "https://sub.example.com/", "https://example.org/", "https://evil-example.com/", "https://example.com.evil.com/",
    "http://example.com/", "https://user@example.com/", "https://example.com:8443/", "https://127.0.0.1/",
])
def test_net_grant_does_not_cover_other_hosts_or_bad_urls(queue, url):
    ticket = queue.submit(ctx(), fetch("https://example.com/a"), ASK_DOMAIN)
    queue.approve_rest(ticket.action_id, "owner")
    assert queue.submit(ctx(), fetch(url), ASK_DOMAIN).status == TicketStatus.PENDING

def test_net_grant_is_bound_to_the_agent(queue):
    ticket = queue.submit(ctx(), fetch(), ASK_DOMAIN)
    queue.approve_rest(ticket.action_id, "owner")
    assert queue.submit(ctx(agent="coder_2"), fetch(), ASK_DOMAIN).status == TicketStatus.PENDING

def test_net_grant_log_does_not_contain_the_host(queue, log_path):
    ticket = queue.submit(ctx(), fetch("https://marker-host.example.com/a"), ASK_DOMAIN)
    queue.approve_rest(ticket.action_id, "owner")
    assert "marker-host" not in log_path.read_text(encoding="utf-8")

# ---------- approve_rest: không áp dụng ----------

@pytest.mark.parametrize("action", [
    AgentAction(action="shell.run", args={"command": ["pytest", "-q"]}),
    AgentAction(action="pkg.install", args={"packages": ["requests"]}),
    AgentAction(action="git.commit", args={"message": "fix"}),
])
def test_approve_rest_is_refused_for_actions_with_free_form_args(queue, action):
    ticket = queue.submit(ctx(), action, ASK)
    with pytest.raises(ApprovalError) as info:
        queue.approve_rest(ticket.action_id, "owner")
    assert info.value.code == "not_grantable"
    assert queue.get(ticket.action_id).state == RequestState.PENDING
    queue.approve(ticket.action_id, "owner")
    assert queue.get(ticket.action_id).state == RequestState.APPROVED

@pytest.mark.parametrize("path", ["workspace/src/sub", "workspace/src/missing.py", "../x", "/etc/passwd"])
def test_approve_rest_is_refused_when_the_target_is_not_an_existing_file(queue, path):
    ticket = submit(queue, path)
    with pytest.raises(ApprovalError) as info:
        queue.approve_rest(ticket.action_id, "owner")
    assert info.value.code == "not_grantable"
    assert queue.get(ticket.action_id).state == RequestState.PENDING

def test_approve_rest_is_refused_for_a_bad_net_url(queue):
    ticket = queue.submit(ctx(), AgentAction(action="net.fetch", args={"url": "http://example.com/"}), ASK_DOMAIN)
    with pytest.raises(ApprovalError) as info:
        queue.approve_rest(ticket.action_id, "owner")
    assert info.value.code == "not_grantable"

def test_approve_rest_is_refused_for_a_tainted_task(queue):
    ticket = submit(queue, "workspace/src/a.py")
    queue.task_tainted("task_1")
    with pytest.raises(ApprovalError) as info:
        queue.approve_rest(ticket.action_id, "owner")
    assert info.value.code == "task_tainted"
    assert queue.get(ticket.action_id).state == RequestState.PENDING

def test_approve_rest_is_refused_when_the_request_was_asked_from_a_tainted_context(queue):
    ticket = submit(queue, "workspace/src/a.py", tainted=True)
    with pytest.raises(ApprovalError) as info:
        queue.approve_rest(ticket.action_id, "owner")
    assert info.value.code == "task_tainted"

# ---------- thu hồi ----------

def test_taint_revokes_grants_of_the_task_only(queue, events):
    mine = submit(queue, "workspace/src/a.py")
    queue.approve_rest(mine.action_id, "owner")
    other = submit(queue, "workspace/src/a.py", task="task_2")
    queue.approve_rest(other.action_id, "owner")
    assert queue.task_tainted("task_1") == 1
    assert submit(queue, "workspace/src/b.py").status == TicketStatus.PENDING
    assert submit(queue, "workspace/src/b.py", task="task_2").status == TicketStatus.APPROVED
    revoked = [e["data"] for e in events("approval") if e["data"]["event"] == "grants_revoked"][0]
    assert (revoked["task_id"], revoked["count"]) == ("task_1", 1)

def test_taint_keeps_single_approvals_the_human_gave_for_exact_args(queue):
    ticket = approved_ticket(queue)
    queue.task_tainted("task_1")
    assert queue.consume(ticket.action_id, ctx(tainted=True), delete()) is True

def test_taint_is_idempotent(queue, events):
    ticket = submit(queue, "workspace/src/a.py")
    queue.approve_rest(ticket.action_id, "owner")
    assert queue.task_tainted("task_1") == 1
    assert queue.task_tainted("task_1") == 0
    assert [e["data"]["event"] for e in events("approval")].count("grants_revoked") == 1

def test_kill_revokes_grants_and_cancels_open_requests(queue, events):
    first = submit(queue, "workspace/src/a.py")
    queue.approve_rest(first.action_id, "owner")
    auto = submit(queue, "workspace/src/b.py")
    waiting = submit(queue, "workspace/src/c.py", task="task_2")
    survivor = submit(queue, "workspace/src/d.py", agent="coder_2")
    summary = queue.agent_killed("coder_1")
    assert summary == {"cancelled": 3, "grants": 1}
    for ticket in (first, auto, waiting):
        assert queue.get(ticket.action_id).state == RequestState.CANCELLED
    assert queue.get(survivor.action_id).state == RequestState.PENDING
    assert queue.consume(first.action_id, ctx(), delete("workspace/src/a.py")) is False
    assert queue.consume(auto.action_id, ctx(), delete("workspace/src/b.py")) is False
    killed = [e["data"] for e in events("approval") if e["data"]["event"] == "agent_killed"][0]
    assert (killed["agent_id"], killed["cancelled"], killed["grants"]) == ("coder_1", 3, 1)

def test_kill_frees_the_slots_and_blocks_the_agent(make_queue):
    queue = make_queue(max_pending=1)
    submit(queue)
    queue.agent_killed("coder_1")
    assert submit(queue, agent="coder_2").status == TicketStatus.PENDING
    refused(submit(queue), "agent_killed")

def test_kill_of_an_unknown_agent_is_harmless(queue):
    assert queue.agent_killed("ghost") == {"cancelled": 0, "grants": 0}

# ---------- luồng ----------

def test_concurrent_consume_succeeds_exactly_once(queue):
    ticket = approved_ticket(queue)
    results = []
    barrier = threading.Barrier(20)

    def worker():
        barrier.wait()
        results.append(queue.consume(ticket.action_id, ctx(), delete()))

    threads = [threading.Thread(target=worker) for _ in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count(True) == 1
    assert len(results) == 20

def test_concurrent_submits_respect_the_limit(make_queue):
    queue = make_queue(max_pending=5, max_per_agent=100)
    results = []
    barrier = threading.Barrier(20)

    def worker(index):
        barrier.wait()
        results.append(queue.submit(ctx(), delete(f"workspace/src/n{index}.py"), ASK).status)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count(TicketStatus.PENDING) == 5
    assert results.count(TicketStatus.REFUSED) == 15
    assert len({r.action_id for r in queue.pending()}) == 5

# ---------- log ----------

def test_every_step_is_logged_with_hashes_not_args(queue, events, log_path):
    path = "workspace/src/MARKER-secret.py"
    ticket = submit(queue, path)
    queue.approve(ticket.action_id, "owner")
    queue.consume(ticket.action_id, ctx(), delete(path))
    logged = [e["data"] for e in events("approval")]
    assert [d["event"] for d in logged] == ["submitted", "approved", "consumed"]
    for data in logged:
        assert (data["action_id"], data["agent_id"], data["task_id"], data["action"]) == (ticket.action_id, "coder_1", "task_1", "fs.delete")
        assert data["args_hash"] == args_hash("fs.delete", {"path": path})
    assert logged[1]["by"] == "owner"
    assert "MARKER-secret" not in log_path.read_text(encoding="utf-8")

def test_denied_and_cancelled_events_are_logged(queue, events):
    first = submit(queue, "workspace/src/a.py")
    queue.deny(first.action_id, "owner")
    submit(queue, "workspace/src/b.py")
    queue.agent_killed("coder_1")
    assert [e["data"]["event"] for e in events("approval")] == ["submitted", "denied", "submitted", "agent_killed"]

def test_alerts_do_not_contain_args(queue, log_path):
    ticket = submit(queue, "workspace/src/MARKER-alert.py")
    queue.deny(ticket.action_id, "owner")
    submit(queue, "workspace/src/MARKER-alert.py")
    assert "MARKER-alert" not in log_path.read_text(encoding="utf-8")

def test_audit_chain_stays_valid(queue, log_path):
    ticket = submit(queue)
    queue.approve_rest(ticket.action_id, "owner")
    auto = submit(queue, "workspace/src/b.py")
    queue.consume(auto.action_id, ctx(), delete("workspace/src/b.py"))
    queue.task_tainted("task_1")
    queue.agent_killed("coder_1")
    assert verify(log_path) > 5

# ---------- nối với Policy Engine ----------

def policy_for_integration():
    return parse_policy({
        "version": 1,
        "forbidden_paths": ["policy/**"],
        "roles": {
            "coder": {
                "actions": ["fs.delete", "net.fetch"],
                "fs_write": ["workspace/src/**"],
                "net_domains": ["docs.python.org"],
                "needs_approval": ["fs.delete"],
                "max_tool_calls": 10,
            },
        },
    })

def full_context(**over):
    fields = dict(agent_id="coder_1", role=Role.CODER, task_id="task_1")
    fields.update(over)
    return EngineContext(**fields)

def test_full_flow_for_fs_delete(queue, ws):
    policy = policy_for_integration()
    action = delete()
    first = decide(policy, ws, full_context(), action, resolver=lambda host: ["93.184.216.34"])
    assert (first.verdict, first.rule) == (Verdict.ASK_HUMAN, Rule.NEEDS_APPROVAL)
    ticket = queue.submit(full_context(), action, first)
    queue.approve(ticket.action_id, "owner")
    approved = queue.consume(ticket.action_id, full_context(), action)
    assert approved is True
    final = decide(policy, ws, full_context(), action, approved=approved)
    assert (final.verdict, final.rule) == (Verdict.ALLOW, Rule.ALLOWED)
    assert queue.consume(ticket.action_id, full_context(), action) is False

def test_full_flow_for_an_unknown_host_resolves_dns_only_after_approval(queue, ws):
    policy = policy_for_integration()
    calls = []

    def resolver(host):
        calls.append(host)
        return ["93.184.216.34"]

    action = fetch("https://example.com/a")
    first = decide(policy, ws, full_context(), action, resolver=resolver)
    assert (first.verdict, first.rule) == (Verdict.ASK_HUMAN, Rule.UNKNOWN_DOMAIN)
    assert calls == []
    ticket = queue.submit(full_context(), action, first)
    queue.approve(ticket.action_id, "owner")
    approved = queue.consume(ticket.action_id, full_context(), action)
    final = decide(policy, ws, full_context(), action, resolver=resolver, approved=approved)
    assert (final.verdict, final.addresses) == (Verdict.ALLOW, ("93.184.216.34",))
    assert calls == ["example.com"]

def test_changing_the_action_after_approval_sends_it_back_to_the_human(queue, ws):
    policy = policy_for_integration()
    action = delete("workspace/src/a.py")
    first = decide(policy, ws, full_context(), action)
    ticket = queue.submit(full_context(), action, first)
    queue.approve(ticket.action_id, "owner")
    tampered = delete("workspace/src/b.py")
    approved = queue.consume(ticket.action_id, full_context(), tampered)
    assert approved is False
    again = decide(policy, ws, full_context(), tampered, approved=approved)
    assert (again.verdict, again.rule) == (Verdict.ASK_HUMAN, Rule.NEEDS_APPROVAL)

# ---------- #2b: hủy task ----------

def test_task_killed_cancels_all_agents_and_removes_only_matching_grants(queue):
    first = submit(queue)
    queue.approve_rest(first.action_id, "owner")
    auto = submit(queue, "workspace/src/b.py")
    assert auto.status is TicketStatus.APPROVED
    waiting = submit(queue, agent="coder_2")
    second = submit(queue, agent="coder_3")
    queue.approve_rest(second.action_id, "owner")
    other = submit(queue, task="task_2")
    queue.approve_rest(other.action_id, "owner")
    assert queue.task_killed("task_1") == {"cancelled": 4, "grants": 2}
    for ticket in (first, auto, waiting, second):
        assert queue.get(ticket.action_id).state is RequestState.CANCELLED
    assert not queue.consume(auto.action_id, ctx(), delete("workspace/src/b.py"))
    assert queue.task_tainted("task_1") == 0
    assert queue.consume(other.action_id, ctx(task="task_2"), delete())
    assert submit(queue, "workspace/src/b.py", task="task_2").status is TicketStatus.APPROVED

@pytest.mark.parametrize("method", ["approve", "approve_rest", "deny", "deny_and_pause"])
def test_task_killed_closes_pending_request(queue, method):
    ticket = submit(queue)
    queue.task_killed("task_1")
    with pytest.raises(ApprovalError) as caught:
        getattr(queue, method)(ticket.action_id, "owner")
    assert caught.value.code == "bad_state"
    assert queue.get(ticket.action_id).state is RequestState.CANCELLED

@pytest.mark.parametrize("agent", ["coder_1", "coder_2"])
def test_task_killed_blocks_future_requests_even_without_prior_tickets(queue, agent):
    assert queue.task_killed("task_1") == {"cancelled": 0, "grants": 0}
    refused(submit(queue, agent=agent), "task_killed")
    assert queue.pending() == []
    assert submit(queue, agent=agent, task="task_2").status is TicketStatus.PENDING

@pytest.mark.parametrize("state", [RequestState.USED, RequestState.DENIED, RequestState.EXPIRED, RequestState.CANCELLED])
def test_task_killed_preserves_closed_requests(queue, clock, state):
    key = submit(queue).action_id
    if state is RequestState.USED:
        queue.approve(key, "owner")
        assert queue.consume(key, ctx(), delete())
    elif state is RequestState.DENIED:
        queue.deny(key, "owner")
    elif state is RequestState.EXPIRED:
        clock.advance(600)
    else:
        queue.agent_killed("coder_1")
    # Không gọi get trước khi hủy vì get tự quét các vé hết hạn.
    assert queue.task_killed("task_1") == {"cancelled": 0, "grants": 0}
    assert queue.get(key).state is state

def test_task_killed_releases_queue_capacity(make_queue):
    queue = make_queue(max_pending=1, max_per_agent=1)
    ticket = approved_ticket(queue)
    refused(submit(queue, task="task_2"), "agent_limit")
    queue.task_killed("task_1")
    assert not queue.consume(ticket.action_id, ctx(), delete())
    assert submit(queue, task="task_2").status is TicketStatus.PENDING

def test_task_killed_logs_summary_once_without_args(queue, events):
    queue.approve_rest(submit(queue).action_id, "owner")
    submit(queue, "workspace/src/MARKER.py", agent="coder_2")
    assert queue.task_killed("task_1") == {"cancelled": 2, "grants": 1}
    assert queue.task_killed("task_1") == {"cancelled": 0, "grants": 0}
    killed = [e["data"] for e in events("approval") if e["data"]["event"] == "task_killed"]
    assert killed == [{"event": "task_killed", "task_id": "task_1", "cancelled": 2, "grants": 1}]

def test_task_killed_revokes_even_if_logging_fails(make_queue, log):
    flaky = FlakyLog(log)
    queue = make_queue(log=flaky)
    ticket = submit(queue)
    queue.approve_rest(ticket.action_id, "owner")
    flaky.fail = True
    assert queue.task_killed("task_1") == {"cancelled": 1, "grants": 1}
    flaky.fail = False
    assert not queue.consume(ticket.action_id, ctx(), delete())
    refused(submit(queue), "task_killed")
    assert queue.task_tainted("task_1") == 0

def test_task_killed_takes_precedence_over_cooldown(queue):
    queue.deny(submit(queue).action_id, "owner")
    refused(submit(queue), "cooldown")
    queue.task_killed("task_1")
    refused(submit(queue), "task_killed")

# ---------- 4F-2: `tainted_fetch` ----------

def test_a_tainted_fetch_can_be_approved_once_but_never_granted(queue):
    ask = Decision(verdict=Verdict.ASK_HUMAN, rule=Rule("tainted_fetch"))
    context = ctx(tainted=True)
    ticket = queue.submit(context, fetch(), ask)
    assert ticket.status == TicketStatus.PENDING
    with pytest.raises(ApprovalError) as info:
        queue.approve_rest(ticket.action_id, "owner")
    assert info.value.code == "task_tainted"
    queue.approve(ticket.action_id, "owner")
    assert queue.consume(ticket.action_id, context, fetch())
    assert queue.submit(context, fetch(), ask).status == TicketStatus.PENDING
