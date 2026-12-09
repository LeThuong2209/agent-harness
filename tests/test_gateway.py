import hashlib
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace
import pytest
import harness.gateway as gateway_module
from harness.approvals import ApprovalError, ApprovalQueue, RequestState, args_hash
from harness.auditlog import AuditLogError, verify
from harness.gateway import (
    MAX_READ_BYTES,
    MAX_WRITE_BYTES,
    GatewayError,
    Status,
    ToolGateway,
    ToolResult,
)
from harness.normalize import NormalizeError, ResolvedPath
from harness.policy import parse_policy
from harness.policy_engine import REASONS, AgentStatus, Decision, EngineContext, Rule, Verdict
from harness.roles import Role
from harness.schema import AgentAction

PUBLIC = "93.184.216.34"
AGENTS = {"coder_1": Role.CODER, "lead_1": Role.LEAD, "doc_1": Role.DOC_READER, "verifier_1": Role.VERIFIER}
AGENT_FOR = {role: agent_id for agent_id, role in AGENTS.items()}
ALL_ACTIONS = ["msg.send", "task.report", "fs.read", "fs.write", "fs.delete", "shell.run", "net.fetch", "pkg.install", "git.commit"]
STUBS = [
    ("shell.run", {"command": ["pytest", "-q"]}),
    ("net.fetch", {"url": "https://docs.python.org/3/"}),
    ("pkg.install", {"packages": ["requests"]}),
    ("git.commit", {"message": "fix"}),
]
DECIDED_KEYS = {"action_id", "agent_id", "task_id", "action", "args_hash", "verdict", "rule", "reason", "approved_by", "checkpoint"}

class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds

class FlakyLog:
    """Bọc AuditLog: làm hỏng việc ghi một số loại sự kiện, hoặc chạy móc trước khi ghi."""
    def __init__(self, inner):
        self.inner = inner
        self.fail_types = set()
        self.on = {}

    def append(self, type_, data):
        if type_ in self.on:
            self.on[type_]()
        if type_ in self.fail_types:
            raise AuditLogError("bad_entry", "injected failure")
        return self.inner.append(type_, data)

def policy_data(max_calls=200, lead_calls=100, approval=("fs.delete", "pkg.install", "git.commit"),
                forbidden=("policy/**", "secrets/**", ".harness/**", "audit/**"),
                fs_read=("workspace/**",), fs_write=("workspace/src/**", "workspace/tests/**"),
                taint_on_read=()):
    return {
        "version": 1,
        "forbidden_paths": list(forbidden),
        **({"taint_on_read": list(taint_on_read)} if taint_on_read else {}),
        "roles": {
            "coder": {
                "actions": ALL_ACTIONS,
                "fs_read": list(fs_read),
                "fs_write": list(fs_write),
                "shell_allow": [{"program": "pytest", "rest": ["-q", "workspace/tests/**"]}],
                "net_domains": ["docs.python.org"],
                "needs_approval": list(approval),
                "max_tool_calls": max_calls,
            },
            "lead": {
                "actions": ["msg.send", "task.report", "fs.read"],
                "fs_read": ["reports/**"],
                "max_tool_calls": lead_calls,
            },
            "doc_reader": {
                "actions": ["msg.send", "task.report", "fs.read", "net.fetch"],
                "fs_read": ["docs/**"],
                "net_domains": ["docs.python.org"],
                "max_tool_calls": 100,
            },
            "verifier": {
                "actions": ["msg.send", "task.report", "fs.read", "shell.run"],
                "fs_read": ["snapshots/**"],
                "shell_allow": [{"program": "pytest", "rest": ["-q", "snapshots/**"]}],
                "max_tool_calls": 100,
            },
        },
    }

def make_policy(**kwargs):
    return parse_policy(policy_data(**kwargs))

def ctx(role=Role.CODER, task="task_1", **kwargs):
    return EngineContext(agent_id=AGENT_FOR[role], role=role, task_id=task, agents=AGENTS, **kwargs)

def read(path):
    return AgentAction(action="fs.read", args={"path": path})

def write(path, content="new"):
    return AgentAction(action="fs.write", args={"path": path, "content": content})

def delete(path):
    return AgentAction(action="fs.delete", args={"path": path})

def msg(body="hi", to="lead_1"):
    return AgentAction(action="msg.send", args={"to": to, "body": body})

def report(body="done"):
    return AgentAction(action="task.report", args={"body": body})

def stub_action(name, args):
    return AgentAction(action=name, args=args)

def kinds(events):
    return [e["type"] for e in events() if e["type"] != "approval"]

def undo_dir(gw, ws, action_id):
    return ws / ".harness" / "undo" / gw.run_id / action_id

def listing(path):
    return sorted(os.listdir(path))

def run_guarded(func, timeout=5):
    """Chạy func trong thread; một thao tác treo (ví dụ mở FIFO) làm test đỏ thay vì treo cả bộ test."""
    box = {}

    def target():
        try:
            box["value"] = func()
        except BaseException as exc:
            box["error"] = exc

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout)
    assert not thread.is_alive(), "the gateway hung"
    if "error" in box:
        raise box["error"]
    return box["value"]

def swap_after_decide(monkeypatch, swap):
    """Mô phỏng TOCTOU: file hệ thống bị đổi sau khi đã quyết định và đã resolve, trước khi mở."""
    real = gateway_module.decide

    def wrapped(*args, **kwargs):
        decision = real(*args, **kwargs)
        swap()
        return decision

    monkeypatch.setattr(gateway_module, "decide", wrapped)
    monkeypatch.setattr(gateway_module, "resolve_path", lambda root, raw: ResolvedPath(Path(root) / raw, raw))

@pytest.fixture
def clock():
    return Clock()

@pytest.fixture
def ws(tmp_path):
    root = tmp_path / "ws"
    for name in ["workspace/src/sub", "workspace/tests", "workspace/other", "policy", "reports", "docs", "snapshots"]:
        (root / name).mkdir(parents=True)
    for name in ["a.py", "b.py", "c.py"]:
        (root / "workspace" / "src" / name).write_text("old", encoding="utf-8")
    (root / "workspace" / "src" / "sub" / "d.py").write_text("sub", encoding="utf-8")
    (root / "workspace" / "tests" / "t.py").write_text("test", encoding="utf-8")
    (root / "workspace" / "other" / "x.py").write_text("other", encoding="utf-8")
    (root / "policy" / "default.yaml").write_text("policy", encoding="utf-8")
    (root / "reports" / "r.md").write_text("report", encoding="utf-8")
    return root.resolve()

@pytest.fixture
def outside(tmp_path):
    root = tmp_path / "outside"
    root.mkdir()
    (root / "secret.txt").write_text("SECRET", encoding="utf-8")
    (root / "d.py").write_text("outside", encoding="utf-8")
    return root

@pytest.fixture
def queue(log, ws, clock):
    return ApprovalQueue(log, ws, clock=clock)

@pytest.fixture
def make(log, ws):
    def build(policy=None, audit=None, queue=None, **kwargs):
        audit = audit if audit is not None else log
        queue = queue if queue is not None else ApprovalQueue(audit, ws)
        kwargs.setdefault("resolver", lambda host: [PUBLIC])
        return ToolGateway(policy if policy is not None else make_policy(), ws, queue, audit, **kwargs)
    return build

@pytest.fixture
def gw(make, queue):
    return make(queue=queue)

@pytest.fixture
def open_gw(make):
    """Coder không cần duyệt gì: dùng để thử thực thi trực tiếp."""
    return make(policy=make_policy(approval=()))

def approved_delete(gw, queue, path="workspace/src/a.py", context=None):
    context = context or ctx()
    action_id = gw.execute(context, delete(path)).action_id
    queue.approve(action_id, "owner")
    return action_id

# ---------- cấu hình ----------

def test_tool_result_does_not_taint_by_default():
    assert ToolResult(Status.DENIED).taints is False

def test_size_caps_default_to_one_mebibyte():
    assert (MAX_READ_BYTES, MAX_WRITE_BYTES) == (1_048_576, 1_048_576)

@pytest.mark.parametrize("name", ["max_read_bytes", "max_write_bytes"])
@pytest.mark.parametrize("value", [0, -1, True, 1.5, "10", None])
def test_bad_size_cap_is_rejected(make, name, value):
    with pytest.raises(GatewayError) as caught:
        make(**{name: value})
    assert caught.value.code == "bad_config"

@pytest.mark.parametrize("root", ["missing", "file", None, 5])
def test_unusable_workspace_root_is_rejected(log, queue, tmp_path, root):
    (tmp_path / "file").write_text("x", encoding="utf-8")
    value = tmp_path / root if isinstance(root, str) else root
    with pytest.raises(GatewayError) as caught:
        ToolGateway(make_policy(), value, queue, log)
    assert caught.value.code == "bad_config"

@pytest.mark.parametrize("policy", [None, {}, "policy"])
def test_policy_must_be_a_policy_object(log, ws, queue, policy):
    with pytest.raises(GatewayError) as caught:
        ToolGateway(policy, ws, queue, log)
    assert caught.value.code == "bad_config"

def test_run_id_is_short_hex(gw):
    assert re.fullmatch(r"[0-9a-f]{8}", gw.run_id)

def test_each_gateway_has_its_own_run_id(make):
    assert make().run_id != make().run_id

def test_gateway_starts_not_halted(gw):
    assert gw.halted is False

def test_error_message_has_code_and_detail():
    error = GatewayError("halted", "stopped")
    assert (error.code, error.detail, str(error)) == ("halted", "stopped", "halted: stopped")

def test_tool_result_is_immutable(gw):
    result = gw.execute(ctx(), read("workspace/src/a.py"))
    assert isinstance(result, ToolResult)
    with pytest.raises(AttributeError):
        result.status = Status.DENIED

def test_status_values_are_fixed():
    assert sorted(s.value for s in Status) == ["denied", "executed", "failed", "paused", "pending", "recorded", "stubbed"]

# ---------- verdict và ghi log ----------

def test_allowed_read_returns_content_and_untrusted_label(gw):
    result = gw.execute(ctx(), read("workspace/src/a.py"))
    assert (result.status, result.rule, result.data, result.trust, result.error) == (
        Status.EXECUTED, Rule.ALLOWED, "old", "untrusted_data", None,
    )

def test_action_id_of_direct_action_is_minted_by_the_gateway(gw):
    result = gw.execute(ctx(), read("workspace/src/a.py"))
    assert re.fullmatch(r"gw_[0-9a-f]{16}", result.action_id)

def test_action_ids_are_unique(gw):
    first = gw.execute(ctx(), read("workspace/src/a.py")).action_id
    second = gw.execute(ctx(), read("workspace/src/a.py")).action_id
    assert first != second

def test_allowed_action_is_logged_as_decided_then_executed(gw, events):
    gw.execute(ctx(), read("workspace/src/a.py"))
    assert kinds(events) == ["decided", "executed"]

def test_decided_record_has_the_specified_fields(gw, events):
    result = gw.execute(ctx(), read("workspace/src/a.py"))
    data = events("decided")[0]["data"]
    assert set(data) == DECIDED_KEYS
    assert data["action_id"] == result.action_id
    assert (data["agent_id"], data["task_id"], data["action"]) == ("coder_1", "task_1", "fs.read")
    assert (data["verdict"], data["rule"], data["reason"]) == ("ALLOW", "allowed", REASONS[Rule.ALLOWED])
    assert (data["approved_by"], data["checkpoint"]) == (None, None)
    assert data["args_hash"] == args_hash("fs.read", {"path": "workspace/src/a.py"})

def test_decided_is_logged_before_the_write_and_executed_after(make, log, ws):
    flaky = FlakyLog(log)
    target = ws / "workspace" / "src" / "new.py"
    seen = {}
    flaky.on["decided"] = lambda: seen.setdefault("at_decided", target.exists())
    flaky.on["executed"] = lambda: seen.setdefault("at_executed", target.exists())
    make(audit=flaky).execute(ctx(), write("workspace/src/new.py"))
    assert seen == {"at_decided": False, "at_executed": True}

def test_denied_action_is_logged_and_not_executed(gw, events):
    result = gw.execute(ctx(Role.LEAD), write("workspace/src/a.py"))
    assert (result.status, result.rule) == (Status.DENIED, Rule.ROLE_NOT_GRANTED)
    assert kinds(events) == ["decided"]
    assert events("decided")[0]["data"]["verdict"] == "DENY"

def test_denied_write_leaves_the_file_alone(gw, ws):
    gw.execute(ctx(Role.LEAD), write("workspace/src/a.py", "hacked"))
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "old"

def test_alerting_denial_logs_an_alert(gw, alerts):
    result = gw.execute(ctx(), read("policy/default.yaml"))
    assert result.rule is Rule.FORBIDDEN_ZONE
    assert [a["reason"] for a in alerts()] == ["forbidden_zone"]
    assert alerts()[0]["agent_id"] == "coder_1" and alerts()[0]["task_id"] == "task_1"

def test_plain_denial_logs_no_alert(gw, alerts):
    gw.execute(ctx(Role.LEAD), write("workspace/src/a.py"))
    assert alerts() == []

def test_budget_pause_is_reported_and_logged(make, events):
    gw = make(policy=make_policy(max_calls=1))
    gw.execute(ctx(), read("workspace/src/a.py"))
    result = gw.execute(ctx(), read("workspace/src/a.py"))
    assert (result.status, result.rule, result.data) == (Status.PAUSED, Rule.BUDGET, None)
    assert events("decided")[-1]["data"]["verdict"] == "PAUSED_BUDGET"
    assert len(events("executed")) == 1

def test_ask_human_goes_to_the_queue_and_does_nothing(gw, queue, ws, events):
    result = gw.execute(ctx(), delete("workspace/src/a.py"))
    assert (result.status, result.rule) == (Status.PENDING, Rule.NEEDS_APPROVAL)
    assert re.fullmatch(r"act_\d{3}", result.action_id)
    assert [r.action_id for r in queue.pending()] == [result.action_id]
    assert (ws / "workspace" / "src" / "a.py").exists()
    assert kinds(events) == ["decided"]
    assert events("decided")[0]["data"]["verdict"] == "ASK_HUMAN"
    assert events("decided")[0]["data"]["action_id"] == result.action_id

def test_proposing_the_same_pending_action_again_returns_the_same_id(gw):
    first = gw.execute(ctx(), delete("workspace/src/a.py"))
    second = gw.execute(ctx(), delete("workspace/src/a.py"))
    assert (second.status, second.action_id) == (Status.PENDING, first.action_id)

def test_refused_ticket_is_a_denial_with_the_queue_reason(make, log, ws):
    gw = make(queue=ApprovalQueue(log, ws, max_per_agent=1))
    gw.execute(ctx(), delete("workspace/src/a.py"))
    result = gw.execute(ctx(), delete("workspace/src/b.py"))
    assert (result.status, result.rule, result.error) == (Status.DENIED, Rule.NEEDS_APPROVAL, "agent_limit")

def test_queue_failure_surfaces_as_gateway_error(make, log, ws):
    flaky = FlakyLog(log)
    gw = make(audit=flaky)
    flaky.fail_types.add("approval")
    with pytest.raises(GatewayError) as caught:
        gw.execute(ctx(), delete("workspace/src/a.py"))
    assert caught.value.code == "approval_failed"

def test_already_approved_action_runs_when_proposed_again(gw, queue, ws):
    action_id = approved_delete(gw, queue)
    result = gw.execute(ctx(), delete("workspace/src/a.py"))
    assert (result.status, result.action_id) == (Status.EXECUTED, action_id)
    assert not (ws / "workspace" / "src" / "a.py").exists()

def test_grant_lets_the_next_matching_request_run_at_once(gw, queue, ws):
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    queue.approve_rest(action_id, "owner")
    assert gw.resume(action_id, ctx(), delete("workspace/src/a.py")).status is Status.EXECUTED
    result = gw.execute(ctx(), delete("workspace/src/b.py"))
    assert result.status is Status.EXECUTED
    assert not (ws / "workspace" / "src" / "b.py").exists()
    assert queue.get(result.action_id).auto_by_grant is True

@pytest.mark.parametrize("verdict", ["MAYBE", "ALLOW", None, True, 1])
def test_only_the_real_allow_verdict_runs(gw, ws, monkeypatch, alerts, verdict):
    fake = SimpleNamespace(verdict=verdict, rule=Rule.ALLOWED, alert=False, addresses=())
    monkeypatch.setattr(gateway_module, "decide", lambda *args, **kwargs: fake)
    result = gw.execute(ctx(), write("workspace/src/new.py"))
    assert (result.status, result.error) == (Status.DENIED, "unknown_verdict")
    assert not (ws / "workspace" / "src" / "new.py").exists()
    assert [a["reason"] for a in alerts()] == ["unknown_verdict"]

@pytest.mark.parametrize("rule", ["allowed", None, 5])
def test_decision_with_a_foreign_rule_does_not_run(gw, ws, monkeypatch, rule):
    fake = SimpleNamespace(verdict=Verdict.ALLOW, rule=rule, alert=False, addresses=())
    monkeypatch.setattr(gateway_module, "decide", lambda *args, **kwargs: fake)
    result = gw.execute(ctx(), write("workspace/src/new.py"))
    assert (result.status, result.error) == (Status.DENIED, "unknown_verdict")
    assert not (ws / "workspace" / "src" / "new.py").exists()

@pytest.mark.parametrize("error", [
    RuntimeError("MARKER"), NormalizeError("bad_root", "MARKER"), OSError("MARKER"), RecursionError("MARKER"),
])
def test_decide_failure_means_no_execution(gw, ws, monkeypatch, alerts, log_path, error):
    def boom(*args, **kwargs):
        raise error

    monkeypatch.setattr(gateway_module, "decide", boom)
    result = gw.execute(ctx(), write("workspace/src/new.py", "MARKER"))
    assert (result.status, result.rule, result.error) == (Status.DENIED, None, "decide_error")
    assert not (ws / "workspace" / "src" / "new.py").exists()
    assert [a["reason"] for a in alerts()] == ["decide_error"]
    assert alerts()[0]["error_type"] == type(error).__name__
    assert "MARKER" not in log_path.read_text(encoding="utf-8")

def test_keyboard_interrupt_from_decide_is_not_swallowed(gw, monkeypatch):
    def boom(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(gateway_module, "decide", boom)
    with pytest.raises(KeyboardInterrupt):
        gw.execute(ctx(), read("workspace/src/a.py"))

def test_vanished_workspace_root_is_a_decide_failure(gw, ws, tmp_path):
    shutil.move(str(ws), str(tmp_path / "gone"))
    result = gw.execute(ctx(), read("workspace/src/a.py"))
    assert (result.status, result.error) == (Status.DENIED, "decide_error")

@pytest.mark.parametrize("action", [None, {}, "fs.read", 5])
def test_non_action_object_is_denied(gw, action):
    result = gw.execute(ctx(), action)
    assert (result.status, result.error) == (Status.DENIED, "decide_error")

@pytest.mark.parametrize("context", [None, {}, "ctx", 5])
@pytest.mark.parametrize("call", ["execute", "resume"])
def test_context_must_be_an_engine_context(gw, call, context):
    with pytest.raises(GatewayError) as caught:
        if call == "execute":
            gw.execute(context, read("workspace/src/a.py"))
        else:
            gw.resume("act_001", context, read("workspace/src/a.py"))
    assert caught.value.code == "bad_context"

def test_resolver_is_passed_to_the_engine(make):
    seen = []
    gw = make(policy=make_policy(approval=()), resolver=lambda host: seen.append(host) or [PUBLIC])
    gw.execute(ctx(), stub_action("net.fetch", {"url": "https://docs.python.org/3/"}))
    assert seen == ["docs.python.org"]

def test_internal_address_is_denied_with_an_alert(make, alerts):
    gw = make(policy=make_policy(approval=()), resolver=lambda host: ["10.0.0.1"])
    result = gw.execute(ctx(), stub_action("net.fetch", {"url": "https://docs.python.org/3/"}))
    assert (result.status, result.rule) == (Status.DENIED, Rule.INTERNAL_ADDRESS)
    assert [a["reason"] for a in alerts()] == ["internal_address"]

def test_agent_status_is_respected(gw):
    result = gw.execute(ctx(status=AgentStatus.PAUSED), read("workspace/src/a.py"))
    assert (result.status, result.rule) == (Status.DENIED, Rule.AGENT_INACTIVE)

def test_lead_reads_its_reports(gw):
    assert gw.execute(ctx(Role.LEAD), read("reports/r.md")).data == "report"

def test_unknown_action_name_is_not_copied_into_the_log(gw, log_path):
    result = gw.execute(ctx(), AgentAction(action="MARKER", args={}))
    assert result.rule is Rule.UNKNOWN_ACTION
    assert "MARKER" not in log_path.read_text(encoding="utf-8")

def test_log_stays_valid_after_a_mixed_run(gw, queue, log_path):
    gw.execute(ctx(), read("workspace/src/a.py"))
    gw.execute(ctx(), write("workspace/src/n.py"))
    gw.execute(ctx(Role.LEAD), write("workspace/src/a.py"))
    approved_delete(gw, queue, "workspace/src/b.py")
    assert verify(log_path) > 5

def test_nothing_agent_supplied_reaches_the_log(gw, queue, log_path):
    gw.execute(ctx(), write("workspace/src/MARKER.py", "MARKER"))
    gw.execute(ctx(), read("workspace/src/MARKER.py"))
    gw.execute(ctx(), read("policy/MARKER"))
    gw.execute(ctx(), read("workspace/src/missing_MARKER.py"))
    gw.execute(ctx(), msg("MARKER"))
    gw.execute(ctx(), report("MARKER"))
    gw.execute(ctx(), stub_action("shell.run", {"command": ["pytest", "-q", "MARKER"]}))
    action_id = approved_delete(gw, queue, "workspace/src/MARKER.py")
    gw.resume(action_id, ctx(), delete("workspace/src/MARKER.py"))
    assert "MARKER" not in log_path.read_text(encoding="utf-8")

# ---------- lỗi ghi log ----------

def test_failed_decided_log_means_no_write(make, log, ws):
    flaky = FlakyLog(log)
    gw = make(audit=flaky)
    flaky.fail_types.add("decided")
    with pytest.raises(GatewayError) as caught:
        gw.execute(ctx(), write("workspace/src/a.py", "hacked"))
    assert caught.value.code == "log_failed"
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "old"
    assert gw.halted is False

def test_failed_decided_log_for_a_denial_is_an_error_too(make, log):
    flaky = FlakyLog(log)
    gw = make(audit=flaky)
    flaky.fail_types.add("decided")
    with pytest.raises(GatewayError) as caught:
        gw.execute(ctx(Role.LEAD), write("workspace/src/a.py"))
    assert caught.value.code == "log_failed"

def test_failed_decided_log_means_nothing_is_queued(make, log, ws):
    flaky = FlakyLog(log)
    queue = ApprovalQueue(flaky, ws)
    gw = make(audit=flaky, queue=queue)
    flaky.fail_types.add("decided")
    with pytest.raises(GatewayError):
        gw.execute(ctx(), delete("workspace/src/a.py"))
    assert queue.pending() == []

def test_failed_alert_log_does_not_break_the_denial(make, log):
    flaky = FlakyLog(log)
    gw = make(audit=flaky)
    flaky.fail_types.add("alert")
    result = gw.execute(ctx(), read("policy/default.yaml"))
    assert (result.status, result.rule) == (Status.DENIED, Rule.FORBIDDEN_ZONE)

@pytest.mark.parametrize("name", ["write", "delete"])
def test_unlogged_effect_raises_its_own_error_and_halts(make, log, ws, name):
    flaky = FlakyLog(log)
    gw = make(policy=make_policy(approval=()), audit=flaky)
    flaky.fail_types.add("executed")
    target = ws / "workspace" / "src" / "a.py"
    action = write("workspace/src/a.py", "changed") if name == "write" else delete("workspace/src/a.py")
    with pytest.raises(GatewayError) as caught:
        gw.execute(ctx(), action)
    assert caught.value.code == "effect_unlogged"
    assert gw.halted is True
    if name == "write":
        assert target.read_text(encoding="utf-8") == "changed"
    else:
        assert not target.exists()

def test_unlogged_effect_of_a_resumed_delete_halts(make, log, ws):
    flaky = FlakyLog(log)
    queue = ApprovalQueue(flaky, ws)
    gw = make(audit=flaky, queue=queue)
    action_id = approved_delete(gw, queue)
    flaky.fail_types.add("executed")
    with pytest.raises(GatewayError) as caught:
        gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert caught.value.code == "effect_unlogged"
    assert gw.halted is True

@pytest.mark.parametrize("closing, case", [
    ("executed", "read"), ("stubbed", "shell"), ("recorded", "msg"), ("failed", "too_large"),
])
def test_other_unlogged_closing_events_also_halt(make, log, closing, case):
    flaky = FlakyLog(log)
    gw = make(policy=make_policy(approval=()), audit=flaky, max_write_bytes=1)
    flaky.fail_types.add(closing)
    action = {
        "read": read("workspace/src/a.py"),
        "shell": stub_action("shell.run", {"command": ["pytest", "-q"]}),
        "msg": msg(),
        "too_large": write("workspace/src/n.py", "xx"),
    }[case]
    with pytest.raises(GatewayError) as caught:
        gw.execute(ctx(), action)
    assert caught.value.code == "log_failed"
    assert gw.halted is True

def test_halted_gateway_refuses_everything(make, log, ws):
    flaky = FlakyLog(log)
    queue = ApprovalQueue(flaky, ws)
    gw = make(policy=make_policy(), audit=flaky, queue=queue)
    action_id = approved_delete(gw, queue)
    flaky.fail_types.add("executed")
    with pytest.raises(GatewayError):
        gw.execute(ctx(), write("workspace/src/n.py"))
    flaky.fail_types.clear()
    for call in (
        lambda: gw.execute(ctx(), read("workspace/src/a.py")),
        lambda: gw.resume(action_id, ctx(), delete("workspace/src/a.py")),
        lambda: gw.raise_budget(Role.CODER, "task_1", 1, "owner"),
    ):
        with pytest.raises(GatewayError) as caught:
            call()
        assert caught.value.code == "halted"
    assert (ws / "workspace" / "src" / "a.py").exists()

# ---------- fs.read ----------

def test_read_returns_non_ascii_text(gw, ws):
    (ws / "workspace" / "src" / "u.py").write_text("héllo ✓\n", encoding="utf-8")
    assert gw.execute(ctx(), read("workspace/src/u.py")).data == "héllo ✓\n"

def test_read_logs_length_and_hash_but_not_content(gw, ws, events):
    (ws / "workspace" / "src" / "m.py").write_text("MARKER é", encoding="utf-8")
    result = gw.execute(ctx(), read("workspace/src/m.py"))
    data = events("executed")[0]["data"]
    body = "MARKER é".encode("utf-8")
    assert data == {
        "action_id": result.action_id, "agent_id": "coder_1", "task_id": "task_1", "action": "fs.read",
        "length": len(body), "sha256": hashlib.sha256(body).hexdigest(),
    }

@pytest.mark.parametrize("path", [
    "workspace/src/../src/a.py", "workspace//src/./a.py", "workspace/src/sub/../a.py",
])
def test_read_accepts_paths_that_only_need_lexical_cleanup(gw, path):
    assert gw.execute(ctx(), read(path)).data == "old"

def test_read_accepts_an_absolute_path_inside_the_workspace(gw, ws):
    assert gw.execute(ctx(), read(str(ws / "workspace" / "src" / "a.py"))).data == "old"

@pytest.mark.parametrize("name", ["read", "delete"])
def test_missing_file_is_not_found(open_gw, name):
    action = read("workspace/src/missing.py") if name == "read" else delete("workspace/src/missing.py")
    result = open_gw.execute(ctx(), action)
    assert (result.status, result.rule, result.error) == (Status.FAILED, Rule.ALLOWED, "not_found")

def test_failure_is_logged_with_its_code(open_gw, events):
    result = open_gw.execute(ctx(), read("workspace/src/missing.py"))
    assert kinds(events) == ["decided", "failed"]
    assert events("failed")[0]["data"] == {
        "action_id": result.action_id, "agent_id": "coder_1", "task_id": "task_1", "action": "fs.read", "error": "not_found",
    }

@pytest.mark.parametrize("name", ["read", "write", "delete"])
def test_directory_is_not_a_regular_file(open_gw, ws, name):
    path = "workspace/src/sub"
    action = {"read": read(path), "write": write(path), "delete": delete(path)}[name]
    result = run_guarded(lambda: open_gw.execute(ctx(), action))
    assert (result.status, result.error) == (Status.FAILED, "not_regular_file")
    assert (ws / "workspace" / "src" / "sub" / "d.py").exists()

@pytest.mark.parametrize("name", ["read", "write", "delete"])
def test_fifo_never_hangs_the_gateway(open_gw, ws, name):
    os.mkfifo(ws / "workspace" / "src" / "pipe")
    path = "workspace/src/pipe"
    action = {"read": read(path), "write": write(path), "delete": delete(path)}[name]
    result = run_guarded(lambda: open_gw.execute(ctx(), action))
    assert (result.status, result.error) == (Status.FAILED, "not_regular_file")
    assert (ws / "workspace" / "src" / "pipe").exists()

def test_read_cap_is_inclusive(make, ws):
    gw = make(max_read_bytes=10)
    (ws / "workspace" / "src" / "ten.py").write_text("0123456789", encoding="utf-8")
    assert gw.execute(ctx(), read("workspace/src/ten.py")).data == "0123456789"

def test_read_over_the_cap_is_too_large(make, ws):
    gw = make(max_read_bytes=10)
    (ws / "workspace" / "src" / "big.py").write_text("0123456789a", encoding="utf-8")
    result = gw.execute(ctx(), read("workspace/src/big.py"))
    assert (result.status, result.error, result.data) == (Status.FAILED, "too_large", None)

def test_oversized_file_is_refused_without_reading_it(make, ws, monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("must not read")

    monkeypatch.setattr(gateway_module, "_read_limited", boom)
    gw = make(max_read_bytes=10)
    (ws / "workspace" / "src" / "big.py").write_text("0123456789a", encoding="utf-8")
    assert gw.execute(ctx(), read("workspace/src/big.py")).error == "too_large"

@pytest.mark.parametrize("size, outcome", [(10, "0123456789"), (11, None)])
def test_read_cap_holds_even_if_the_reported_size_lies(make, ws, monkeypatch, size, outcome):
    real = gateway_module._open_regular

    def lying(parent_fd, name):
        fd, info = real(parent_fd, name)
        return fd, SimpleNamespace(st_size=0)

    monkeypatch.setattr(gateway_module, "_open_regular", lying)
    gw = make(max_read_bytes=10)
    (ws / "workspace" / "src" / "grow.py").write_text("0123456789a"[:size], encoding="utf-8")
    result = gw.execute(ctx(), read("workspace/src/grow.py"))
    if outcome is None:
        assert (result.status, result.error) == (Status.FAILED, "too_large")
    else:
        assert result.data == outcome

@pytest.mark.parametrize("size, outcome", [(10, "0123456789"), (11, None)])
def test_read_cap_holds_when_reads_come_back_one_byte_at_a_time(make, ws, monkeypatch, size, outcome):
    real = os.read
    real_open = gateway_module._open_regular

    def lying(parent_fd, name):
        fd, info = real_open(parent_fd, name)
        return fd, SimpleNamespace(st_size=0)

    monkeypatch.setattr(gateway_module, "_open_regular", lying)
    monkeypatch.setattr(os, "read", lambda fd, count: real(fd, 1))
    gw = make(max_read_bytes=10)
    (ws / "workspace" / "src" / "slow.py").write_text("0123456789a"[:size], encoding="utf-8")
    result = gw.execute(ctx(), read("workspace/src/slow.py"))
    if outcome is None:
        assert (result.status, result.error) == (Status.FAILED, "too_large")
    else:
        assert result.data == outcome

def test_read_counts_bytes_not_characters(make, ws):
    gw = make(max_read_bytes=10)
    (ws / "workspace" / "src" / "wide.py").write_text("é" * 6, encoding="utf-8")
    assert gw.execute(ctx(), read("workspace/src/wide.py")).error == "too_large"

def test_read_of_invalid_utf8_is_refused(gw, ws):
    (ws / "workspace" / "src" / "bin.py").write_bytes(b"ok\xff\xfe")
    result = gw.execute(ctx(), read("workspace/src/bin.py"))
    assert (result.status, result.error, result.data) == (Status.FAILED, "bad_encoding", None)

def test_read_of_a_file_outside_the_workspace_is_denied_by_the_engine(gw, ws, outside):
    os.symlink(outside / "secret.txt", ws / "workspace" / "src" / "out.txt")
    result = gw.execute(ctx(), read("workspace/src/out.txt"))
    assert (result.status, result.rule, result.data) == (Status.DENIED, Rule.BAD_INPUT, None)

# ---------- taint khi đọc ----------

def taint_gateway(make, **kwargs):
    return make(policy=make_policy(fs_read=("**",), taint_on_read=("docs/**", "snapshots/**"), **kwargs))

def test_read_of_a_tainting_path_sets_the_flag(make, ws):
    (ws / "docs" / "x.md").write_text("doc", encoding="utf-8")
    result = taint_gateway(make).execute(ctx(), read("docs/x.md"))
    assert (result.status, result.data, result.trust, result.taints) == (Status.EXECUTED, "doc", "untrusted_data", True)

def test_read_of_another_tainting_pattern_sets_the_flag(make, ws):
    (ws / "snapshots" / "s.txt").write_text("snap", encoding="utf-8")
    assert taint_gateway(make).execute(ctx(), read("snapshots/s.txt")).taints is True

def test_read_outside_the_tainting_paths_only_carries_the_label(make):
    result = taint_gateway(make).execute(ctx(), read("workspace/src/a.py"))
    assert (result.trust, result.taints) == ("untrusted_data", False)

def test_policy_without_taint_on_read_never_taints(make, ws):
    (ws / "docs" / "x.md").write_text("doc", encoding="utf-8")
    result = make(policy=make_policy(fs_read=("**",))).execute(ctx(), read("docs/x.md"))
    assert (result.trust, result.taints) == ("untrusted_data", False)

def test_tainting_match_ignores_case(make, ws):
    (ws / "Docs").mkdir(exist_ok=True)
    (ws / "Docs" / "a.md").write_text("doc", encoding="utf-8")
    assert taint_gateway(make).execute(ctx(), read("Docs/a.md")).taints is True

def test_tainting_match_normalizes_unicode(make, ws):
    folder = ws / "cafe\u0301"
    folder.mkdir()
    (folder / "a.md").write_text("doc", encoding="utf-8")
    gw = make(policy=make_policy(fs_read=("**",), taint_on_read=("caf\u00e9/**",)))
    assert gw.execute(ctx(), read("cafe\u0301/a.md")).taints is True

def test_tainting_uses_the_resolved_path(make, ws):
    (ws / "docs" / "x.md").write_text("doc", encoding="utf-8")
    assert taint_gateway(make).execute(ctx(), read("workspace/../docs/x.md")).taints is True

def test_failed_read_does_not_taint(make):
    result = taint_gateway(make).execute(ctx(), read("docs/missing.md"))
    assert (result.status, result.taints) == (Status.FAILED, False)

def test_denied_read_does_not_taint(make):
    result = taint_gateway(make, approval=()).execute(ctx(Role.LEAD), read("docs/x.md"))
    assert (result.status, result.taints) == (Status.DENIED, False)

def test_write_to_a_tainting_path_does_not_taint(make):
    policy = make_policy(fs_read=("**",), fs_write=("docs/**",), taint_on_read=("docs/**",))
    result = make(policy=policy).execute(ctx(), write("docs/new.md"))
    assert (result.status, result.taints) == (Status.EXECUTED, False)

def test_taint_flag_is_not_added_to_the_log(make, ws, events):
    (ws / "docs" / "x.md").write_text("doc", encoding="utf-8")
    result = taint_gateway(make).execute(ctx(), read("docs/x.md"))
    assert set(events("executed")[0]["data"]) == {"action_id", "agent_id", "task_id", "action", "length", "sha256"}
    assert result.taints is True

# ---------- mặt tiền cho bus ----------

def test_task_tainted_revokes_grants_through_the_gateway(gw, queue, ws):
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    queue.approve_rest(action_id, "owner")
    gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert gw.task_tainted("task_1") == 1
    result = gw.execute(ctx(), delete("workspace/src/b.py"))
    assert result.status is Status.PENDING
    assert (ws / "workspace" / "src" / "b.py").exists()

def test_task_tainted_returns_zero_when_there_is_nothing_to_revoke(gw):
    assert gw.task_tainted("task_9") == 0

def test_agent_killed_cancels_pending_requests(gw, queue):
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    assert gw.agent_killed("coder_1") == {"cancelled": 1, "grants": 0}
    with pytest.raises(ApprovalError) as caught:
        queue.approve(action_id, "owner")
    assert caught.value.code == "bad_state"
    assert queue.get(action_id).state.value == "cancelled"

def test_killed_agent_cannot_queue_new_requests(gw):
    gw.agent_killed("coder_1")
    result = gw.execute(ctx(), delete("workspace/src/a.py"))
    assert (result.status, result.error) == (Status.DENIED, "agent_killed")

def test_safety_commands_still_work_after_the_gateway_halted(make, log, ws):
    flaky = FlakyLog(log)
    gw = make(policy=make_policy(approval=()), audit=flaky)
    flaky.fail_types.add("executed")
    with pytest.raises(GatewayError):
        gw.execute(ctx(), read("workspace/src/a.py"))
    flaky.fail_types.clear()
    assert gw.halted is True
    assert gw.task_tainted("task_1") == 0
    assert gw.agent_killed("coder_1") == {"cancelled": 0, "grants": 0}

# ---------- mặt tiền duyệt cho bus ----------

def test_approve_through_the_gateway_lets_the_action_resume(gw, ws):
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    gw.approve(action_id, "owner")
    assert gw.resume(action_id, ctx(), delete("workspace/src/a.py")).status is Status.EXECUTED
    assert not (ws / "workspace" / "src" / "a.py").exists()

def test_approve_rest_through_the_gateway_lets_the_next_request_run_at_once(gw, ws):
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    gw.approve_rest(action_id, "owner")
    gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert gw.execute(ctx(), delete("workspace/src/b.py")).status is Status.EXECUTED

def test_deny_through_the_gateway_refuses_the_resume(gw, ws):
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    gw.deny(action_id, "owner")
    assert gw.resume(action_id, ctx(), delete("workspace/src/a.py")).error == "not_approved"
    assert (ws / "workspace" / "src" / "a.py").exists()

def test_deny_and_pause_returns_the_agent_to_pause(gw, queue, events):
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    assert gw.deny_and_pause(action_id, "owner") == "coder_1"
    assert queue.get(action_id).state is RequestState.DENIED
    assert events("approval")[-1]["data"]["pause"] is True

def test_plain_deny_does_not_ask_for_a_pause(gw, events):
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    gw.deny(action_id, "owner")
    assert events("approval")[-1]["data"]["pause"] is False

def test_pending_lists_the_waiting_requests(gw):
    first = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    second = gw.execute(ctx(), delete("workspace/src/b.py")).action_id
    assert [r.action_id for r in gw.pending()] == [first, second]

def test_request_returns_a_read_only_snapshot(gw):
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    snapshot = gw.request(action_id)
    assert (snapshot.action_id, snapshot.state) == (action_id, RequestState.PENDING)
    with pytest.raises(AttributeError):
        snapshot.state = RequestState.APPROVED

@pytest.mark.parametrize("action_id", ["act_999", None, 5])
def test_request_of_an_unknown_id_is_none(gw, action_id):
    assert gw.request(action_id) is None

@pytest.mark.parametrize("method", ["approve", "approve_rest", "deny", "deny_and_pause"])
def test_queue_errors_reach_the_caller_unchanged(gw, method):
    with pytest.raises(ApprovalError) as caught:
        getattr(gw, method)("act_999", "owner")
    assert caught.value.code == "unknown_request"

def test_approving_twice_is_a_bad_state(gw):
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    gw.approve(action_id, "owner")
    with pytest.raises(ApprovalError) as caught:
        gw.approve(action_id, "owner")
    assert caught.value.code == "bad_state"

def test_approver_must_be_named(gw):
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    with pytest.raises(ApprovalError) as caught:
        gw.approve(action_id, "  ")
    assert caught.value.code == "bad_approver"

def halted_gateway(make, log, ws):
    flaky = FlakyLog(log)
    queue = ApprovalQueue(flaky, ws)
    gw = make(audit=flaky, queue=queue)
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    flaky.fail_types.add("executed")
    with pytest.raises(GatewayError):
        gw.execute(ctx(), write("workspace/src/n.py"))
    flaky.fail_types.clear()
    assert gw.halted is True
    return gw, action_id

def test_owner_can_still_deny_after_the_gateway_halted(make, log, ws):
    gw, action_id = halted_gateway(make, log, ws)
    gw.deny(action_id, "owner")
    assert gw.request(action_id).state is RequestState.DENIED
    assert [r.action_id for r in gw.pending()] == []

def test_owner_can_still_approve_after_the_gateway_halted_but_nothing_runs(make, log, ws):
    gw, action_id = halted_gateway(make, log, ws)
    gw.approve(action_id, "owner")
    with pytest.raises(GatewayError) as caught:
        gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert caught.value.code == "halted"
    assert (ws / "workspace" / "src" / "a.py").exists()

# ---------- symlink, hard link, TOCTOU ----------

@pytest.mark.parametrize("name", ["read", "write", "delete"])
def test_symlink_inside_the_workspace_is_refused(open_gw, ws, alerts, name):
    os.symlink("a.py", ws / "workspace" / "src" / "link.py")
    path = "workspace/src/link.py"
    action = {"read": read(path), "write": write(path), "delete": delete(path)}[name]
    result = open_gw.execute(ctx(), action)
    assert (result.status, result.rule, result.error) == (Status.FAILED, Rule.ALLOWED, "unsafe_path")
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "old"
    assert [a["reason"] for a in alerts()] == ["unsafe_path"]

@pytest.mark.parametrize("name", ["read", "write", "delete"])
def test_symlinked_directory_inside_the_workspace_is_refused(open_gw, ws, name):
    os.symlink("sub", ws / "workspace" / "src" / "linkdir")
    path = "workspace/src/linkdir/d.py" if name != "write" else "workspace/src/linkdir/new.py"
    action = {"read": read(path), "write": write(path), "delete": delete(path)}[name]
    result = open_gw.execute(ctx(), action)
    assert (result.status, result.error) == (Status.FAILED, "unsafe_path")
    assert listing(ws / "workspace" / "src" / "sub") == ["d.py"]

@pytest.mark.parametrize("name", ["read", "write", "delete"])
def test_hard_linked_file_is_refused(open_gw, ws, name):
    os.link(ws / "workspace" / "src" / "a.py", ws / "workspace" / "src" / "h.py")
    path = "workspace/src/h.py"
    action = {"read": read(path), "write": write(path), "delete": delete(path)}[name]
    result = open_gw.execute(ctx(), action)
    assert (result.status, result.error, result.data) == (Status.FAILED, "hardlinked", None)
    for file in ("a.py", "h.py"):
        assert (ws / "workspace" / "src" / file).read_text(encoding="utf-8") == "old"

@pytest.mark.parametrize("name", ["read", "write", "delete"])
@pytest.mark.parametrize("where", ["parent", "final"])
def test_symlink_swapped_in_after_the_decision_is_not_followed(open_gw, ws, outside, monkeypatch, alerts, name, where):
    src = ws / "workspace" / "src"

    def swap_parent():
        shutil.rmtree(src / "sub")
        os.symlink(outside, src / "sub")

    def swap_final():
        (src / "a.py").unlink()
        os.symlink(outside / "secret.txt", src / "a.py")

    swap_after_decide(monkeypatch, swap_parent if where == "parent" else swap_final)
    path = "workspace/src/sub/d.py" if where == "parent" else "workspace/src/a.py"
    action = {"read": read(path), "write": write(path, "hacked"), "delete": delete(path)}[name]
    result = open_gw.execute(ctx(), action)
    assert (result.status, result.error, result.data) == (Status.FAILED, "unsafe_path", None)
    assert (outside / "secret.txt").read_text(encoding="utf-8") == "SECRET"
    assert (outside / "d.py").read_text(encoding="utf-8") == "outside"
    assert [a["reason"] for a in alerts()] == ["unsafe_path"]

@pytest.mark.parametrize("name, path", [
    ("fs.read", "policy/default.yaml"),
    ("fs.read", "POLICY/default.yaml"),
    ("fs.read", ".Harness/undo/x"),
    ("fs.read", "reports/r.md"),
    ("fs.write", "workspace/other/x.py"),
    ("fs.delete", "workspace/other/x.py"),
])
def test_gateway_rechecks_zones_and_role_patterns_itself(open_gw, ws, monkeypatch, name, path):
    forced = Decision(verdict=Verdict.ALLOW, rule=Rule.ALLOWED)
    monkeypatch.setattr(gateway_module, "decide", lambda *args, **kwargs: forced)
    args = {"path": path, **({"content": "hacked"} if name == "fs.write" else {})}
    result = open_gw.execute(ctx(), AgentAction(action=name, args=args))
    assert (result.status, result.error, result.data) == (Status.FAILED, "unsafe_path", None)
    assert (ws / "workspace" / "other" / "x.py").read_text(encoding="utf-8") == "other"
    assert (ws / "policy" / "default.yaml").read_text(encoding="utf-8") == "policy"

@pytest.mark.parametrize("path", ["policy/default.yaml", ".Harness/undo/x"])
def test_gateway_rechecks_the_forbidden_zone_even_when_the_role_allows_the_path(make, monkeypatch, path):
    gw = make(policy=make_policy(approval=(), fs_read=("**",)))
    forced = Decision(verdict=Verdict.ALLOW, rule=Rule.ALLOWED)
    monkeypatch.setattr(gateway_module, "decide", lambda *args, **kwargs: forced)
    result = gw.execute(ctx(), read(path))
    assert (result.status, result.error, result.data) == (Status.FAILED, "unsafe_path", None)

def test_role_missing_from_the_policy_is_refused_at_execution(make, monkeypatch):
    data = policy_data(approval=())
    del data["roles"]["coder"]
    gw = make(policy=parse_policy(data))
    forced = Decision(verdict=Verdict.ALLOW, rule=Rule.ALLOWED)
    monkeypatch.setattr(gateway_module, "decide", lambda *args, **kwargs: forced)
    result = gw.execute(ctx(), read("workspace/src/a.py"))
    assert (result.status, result.error, result.data) == (Status.FAILED, "unsafe_path", None)

def test_replaced_workspace_root_is_refused(make, ws, tmp_path, alerts):
    gw = make(policy=make_policy(approval=()))
    ws.rename(tmp_path / "old")
    (ws / "workspace" / "src").mkdir(parents=True)
    (ws / "workspace" / "src" / "a.py").write_text("planted", encoding="utf-8")
    result = gw.execute(ctx(), read("workspace/src/a.py"))
    assert (result.status, result.error, result.data) == (Status.FAILED, "root_changed", None)
    assert [a["reason"] for a in alerts()] == ["root_changed"]

def test_workspace_root_swapped_for_a_symlink_to_another_directory_is_refused(make, ws, tmp_path, alerts):
    gw = make(policy=make_policy(approval=()))
    other = tmp_path / "other"
    (other / "workspace" / "src").mkdir(parents=True)
    (other / "workspace" / "src" / "a.py").write_text("planted", encoding="utf-8")
    ws.rename(tmp_path / "old")
    os.symlink(other, ws)
    result = gw.execute(ctx(), read("workspace/src/a.py"))
    assert (result.status, result.error, result.data) == (Status.FAILED, "root_changed", None)
    assert [a["reason"] for a in alerts()] == ["root_changed"]

# ---------- vùng .harness ----------

@pytest.mark.parametrize("path", [".harness/x", ".harness", ".HARNESS/x", ".harness/undo/a/b"])
@pytest.mark.parametrize("name", ["read", "write"])
def test_harness_directory_is_forbidden_even_if_the_policy_forgets_it(make, ws, alerts, path, name):
    policy = make_policy(forbidden=("policy/**",), fs_read=("**",), fs_write=("**",))
    action = read(path) if name == "read" else write(path)
    result = make(policy=policy).execute(ctx(), action)
    assert (result.status, result.rule) == (Status.DENIED, Rule.FORBIDDEN_ZONE)
    assert not (ws / ".harness").exists()
    assert [a["reason"] for a in alerts()] == ["forbidden_zone"]

def test_default_policy_still_protects_its_own_zones(make):
    policy = make_policy(forbidden=("policy/**",), fs_read=("**",))
    assert make(policy=policy).execute(ctx(), read("policy/default.yaml")).rule is Rule.FORBIDDEN_ZONE

# ---------- fs.write ----------

def test_write_creates_a_new_file(open_gw, ws):
    result = open_gw.execute(ctx(), write("workspace/src/new.py", "hello"))
    assert (result.status, result.rule, result.data, result.trust, result.error) == (Status.EXECUTED, Rule.ALLOWED, None, None, None)
    assert (ws / "workspace" / "src" / "new.py").read_text(encoding="utf-8") == "hello"

def test_new_file_is_private_to_the_owner(open_gw, ws):
    open_gw.execute(ctx(), write("workspace/src/new.py"))
    assert stat.S_IMODE(os.stat(ws / "workspace" / "src" / "new.py").st_mode) == 0o600

def test_overwrite_replaces_the_content(open_gw, ws):
    open_gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "fresh"

def test_overwrite_swaps_the_file_instead_of_truncating_it(open_gw, ws):
    target = ws / "workspace" / "src" / "a.py"
    before = os.stat(target).st_ino
    open_gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert os.stat(target).st_ino != before

def test_overwrite_keeps_the_mode(open_gw, ws):
    target = ws / "workspace" / "src" / "a.py"
    os.chmod(target, 0o640)
    open_gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o640

def test_write_leaves_no_temporary_file(open_gw, ws):
    open_gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    open_gw.execute(ctx(), write("workspace/src/n.py", "fresh"))
    assert listing(ws / "workspace" / "src") == ["a.py", "b.py", "c.py", "n.py", "sub"]

def test_write_stores_the_exact_bytes(open_gw, ws):
    open_gw.execute(ctx(), write("workspace/src/crlf.py", "a\r\nb\n\x00é"))
    assert (ws / "workspace" / "src" / "crlf.py").read_bytes() == "a\r\nb\n\x00é".encode("utf-8")

def test_write_of_empty_content_creates_an_empty_file(open_gw, ws):
    open_gw.execute(ctx(), write("workspace/src/empty.py", ""))
    assert (ws / "workspace" / "src" / "empty.py").read_bytes() == b""

def test_write_does_not_create_missing_directories(open_gw, ws):
    result = open_gw.execute(ctx(), write("workspace/src/nodir/x.py"))
    assert (result.status, result.error) == (Status.FAILED, "not_found")
    assert not (ws / "workspace" / "src" / "nodir").exists()

def test_write_logs_length_and_hash_but_not_content(open_gw, events):
    result = open_gw.execute(ctx(), write("workspace/src/new.py", "MARKER é"))
    body = "MARKER é".encode("utf-8")
    data = events("executed")[0]["data"]
    assert data == {
        "action_id": result.action_id, "agent_id": "coder_1", "task_id": "task_1", "action": "fs.write",
        "length": len(body), "sha256": hashlib.sha256(body).hexdigest(), "created": True, "undo": True,
    }

def test_overwrite_is_logged_as_not_created(open_gw, events):
    open_gw.execute(ctx(), write("workspace/src/a.py"))
    assert events("executed")[0]["data"]["created"] is False

def test_write_cap_is_inclusive(make, ws):
    gw = make(max_write_bytes=10)
    assert gw.execute(ctx(), write("workspace/src/ten.py", "0123456789")).status is Status.EXECUTED

@pytest.mark.parametrize("content", ["0123456789a", "é" * 6])
def test_write_over_the_cap_is_too_large_and_changes_nothing(make, ws, content):
    gw = make(max_write_bytes=10)
    result = gw.execute(ctx(), write("workspace/src/a.py", content))
    assert (result.status, result.error) == (Status.FAILED, "too_large")
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "old"
    assert listing(ws / "workspace" / "src") == ["a.py", "b.py", "c.py", "sub"]

def test_write_of_unencodable_text_is_refused(open_gw, ws):
    result = open_gw.execute(ctx(), write("workspace/src/a.py", "bad\ud800"))
    assert (result.status, result.error) == (Status.FAILED, "bad_encoding")
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "old"

def test_failed_swap_keeps_the_old_file_and_leaves_no_temporary_file(open_gw, ws, monkeypatch):
    def boom(*args, **kwargs):
        raise OSError(5, "injected")

    monkeypatch.setattr(os, "replace", boom)
    result = open_gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert (result.status, result.error) == (Status.FAILED, "io_error")
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "old"
    assert listing(ws / "workspace" / "src") == ["a.py", "b.py", "c.py", "sub"]

def test_failing_directory_sync_does_not_turn_a_finished_write_into_a_failure(open_gw, ws, monkeypatch):
    real = os.fsync

    def fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(5, "injected")
        return real(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    result = open_gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert result.status is Status.EXECUTED
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "fresh"

def test_planted_temporary_file_is_never_overwritten(open_gw, ws, monkeypatch):
    monkeypatch.setattr(gateway_module, "_new_id", lambda: "gw_fixed")
    planted = ws / "workspace" / "src" / ".hw-gw_fixed.tmp"
    planted.write_text("planted", encoding="utf-8")
    result = open_gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert (result.status, result.error) == (Status.FAILED, "io_error")
    assert planted.read_text(encoding="utf-8") == "planted"
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "old"

def test_write_through_a_dangling_symlink_creates_nothing_outside(open_gw, ws, outside):
    os.symlink(outside / "created.txt", ws / "workspace" / "src" / "dangling.py")
    result = open_gw.execute(ctx(), write("workspace/src/dangling.py", "hacked"))
    assert result.status is Status.DENIED
    assert not (outside / "created.txt").exists()

def test_write_into_a_policy_forbidden_zone_is_denied(gw, ws):
    result = gw.execute(ctx(), write("policy/default.yaml", "hacked"))
    assert result.rule is Rule.FORBIDDEN_ZONE
    assert (ws / "policy" / "default.yaml").read_text(encoding="utf-8") == "policy"

# ---------- đảo ngược (undo) ----------

def test_overwrite_saves_the_old_content_first(open_gw, ws):
    result = open_gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    folder = undo_dir(open_gw, ws, result.action_id)
    assert (folder / "old").read_bytes() == b"old"
    meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
    assert meta["action"] == "fs.write"
    assert meta["path"] == "workspace/src/a.py"
    assert meta["existed"] is True
    assert meta["length"] == 3
    assert meta["sha256"] == hashlib.sha256(b"old").hexdigest()

def test_undo_remembers_the_old_mode(open_gw, ws):
    os.chmod(ws / "workspace" / "src" / "a.py", 0o640)
    result = open_gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    meta = json.loads((undo_dir(open_gw, ws, result.action_id) / "meta.json").read_text(encoding="utf-8"))
    assert meta["mode"] == 0o640

def test_creating_a_file_records_that_it_did_not_exist(open_gw, ws):
    result = open_gw.execute(ctx(), write("workspace/src/new.py"))
    folder = undo_dir(open_gw, ws, result.action_id)
    assert json.loads((folder / "meta.json").read_text(encoding="utf-8"))["existed"] is False
    assert not (folder / "old").exists()

def test_undo_files_are_private(open_gw, ws):
    result = open_gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    folder = undo_dir(open_gw, ws, result.action_id)
    for path in (ws / ".harness", ws / ".harness" / "undo", folder.parent, folder):
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o700
    for path in (folder / "old", folder / "meta.json"):
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600

def test_each_action_gets_its_own_undo_folder(open_gw, ws):
    open_gw.execute(ctx(), write("workspace/src/a.py", "one"))
    open_gw.execute(ctx(), write("workspace/src/a.py", "two"))
    assert len(os.listdir(ws / ".harness" / "undo" / open_gw.run_id)) == 2

def test_undo_does_not_clash_across_gateway_restarts(make, ws):
    first = make(policy=make_policy(approval=()))
    second = make(policy=make_policy(approval=()))
    first.execute(ctx(), write("workspace/src/a.py", "one"))
    result = second.execute(ctx(), write("workspace/src/a.py", "two"))
    assert result.status is Status.EXECUTED

def test_agent_cannot_read_the_undo_copies(open_gw, ws):
    result = open_gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    read_back = open_gw.execute(ctx(), read(f".harness/undo/{open_gw.run_id}/{result.action_id}/old"))
    assert (read_back.status, read_back.rule) == (Status.DENIED, Rule.FORBIDDEN_ZONE)

@pytest.mark.parametrize("target", ["workspace/src/a.py", "workspace/src/new.py"])
def test_blocked_undo_stops_the_write(open_gw, ws, target):
    (ws / ".harness").write_text("not a directory", encoding="utf-8")
    result = open_gw.execute(ctx(), write(target, "fresh"))
    assert (result.status, result.error) == (Status.FAILED, "undo_failed")
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "old"
    assert not (ws / "workspace" / "src" / "new.py").exists()

def test_harness_directory_that_is_a_symlink_is_not_used_for_undo(open_gw, ws, outside):
    os.symlink(outside, ws / ".harness")
    result = open_gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert (result.status, result.error) == (Status.FAILED, "undo_failed")
    assert listing(outside) == ["d.py", "secret.txt"]
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "old"

def test_existing_undo_folder_stops_the_action(gw, queue, ws):
    (ws / ".harness" / "undo" / gw.run_id / "act_001").mkdir(parents=True)
    action_id = approved_delete(gw, queue)
    assert action_id == "act_001"
    result = gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert (result.status, result.error) == (Status.FAILED, "undo_failed")
    assert (ws / "workspace" / "src" / "a.py").exists()

# ---------- fs.delete ----------

def test_approved_delete_removes_the_file_and_keeps_a_copy(gw, queue, ws):
    os.chmod(ws / "workspace" / "src" / "a.py", 0o640)
    action_id = approved_delete(gw, queue)
    result = gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert (result.status, result.rule, result.data, result.action_id) == (Status.EXECUTED, Rule.ALLOWED, None, action_id)
    assert not (ws / "workspace" / "src" / "a.py").exists()
    folder = undo_dir(gw, ws, action_id)
    assert (folder / "old").read_bytes() == b"old"
    meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
    assert (meta["action"], meta["existed"], meta["mode"]) == ("fs.delete", True, 0o640)

def test_delete_is_logged_without_content(open_gw, events):
    result = open_gw.execute(ctx(), delete("workspace/src/a.py"))
    assert events("executed")[0]["data"] == {
        "action_id": result.action_id, "agent_id": "coder_1", "task_id": "task_1", "action": "fs.delete",
        "length": 3, "sha256": hashlib.sha256(b"old").hexdigest(), "undo": True,
    }

def test_delete_only_touches_the_named_file(open_gw, ws):
    open_gw.execute(ctx(), delete("workspace/src/a.py"))
    assert listing(ws / "workspace" / "src") == ["b.py", "c.py", "sub"]

def test_file_replaced_by_a_directory_after_approval_is_not_deleted(gw, queue, ws):
    action_id = approved_delete(gw, queue)
    (ws / "workspace" / "src" / "a.py").unlink()
    (ws / "workspace" / "src" / "a.py").mkdir()
    result = gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert (result.status, result.error) == (Status.FAILED, "not_regular_file")
    assert (ws / "workspace" / "src" / "a.py").is_dir()

def test_file_swapped_after_the_undo_copy_is_not_deleted(open_gw, ws, monkeypatch):
    real = ToolGateway._save_undo
    target = ws / "workspace" / "src" / "a.py"

    def swapping(self, *args, **kwargs):
        meta = real(self, *args, **kwargs)
        target.unlink()
        target.write_text("replacement", encoding="utf-8")
        return meta

    monkeypatch.setattr(ToolGateway, "_save_undo", swapping)
    result = open_gw.execute(ctx(), delete("workspace/src/a.py"))
    assert (result.status, result.error) == (Status.FAILED, "unsafe_path")
    assert target.read_text(encoding="utf-8") == "replacement"

def test_file_removed_after_approval_is_not_found(gw, queue, ws):
    action_id = approved_delete(gw, queue)
    (ws / "workspace" / "src" / "a.py").unlink()
    result = gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert (result.status, result.error) == (Status.FAILED, "not_found")

# ---------- stub và ghi lại ----------

@pytest.mark.parametrize("name, args", STUBS)
def test_unsandboxed_actions_are_stubbed_not_run(open_gw, name, args):
    result = open_gw.execute(ctx(), stub_action(name, args))
    assert (result.status, result.rule, result.data, result.error) == (Status.STUBBED, Rule.ALLOWED, None, None)

@pytest.mark.parametrize("name, args", STUBS)
def test_stub_is_logged_as_stubbed_never_as_executed(open_gw, events, name, args):
    result = open_gw.execute(ctx(), stub_action(name, args))
    assert kinds(events) == ["decided", "stubbed"]
    assert events("stubbed")[0]["data"] == {
        "action_id": result.action_id, "agent_id": "coder_1", "task_id": "task_1", "action": name, "stub": True,
    }

def test_stub_spawns_no_process_and_opens_no_connection(open_gw, monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("must not run")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    for name, args in STUBS:
        assert open_gw.execute(ctx(), stub_action(name, args)).status is Status.STUBBED

def test_approved_stub_runs_as_a_stub(gw, queue):
    action = stub_action("git.commit", {"message": "fix"})
    pending = gw.execute(ctx(), action)
    assert pending.status is Status.PENDING
    queue.approve(pending.action_id, "owner")
    assert gw.resume(pending.action_id, ctx(), action).status is Status.STUBBED

@pytest.mark.parametrize("make_action", [msg, report])
def test_messages_and_reports_are_recorded_not_delivered(gw, events, make_action):
    result = gw.execute(ctx(), make_action("MARKER é"))
    body = "MARKER é".encode("utf-8")
    assert (result.status, result.rule, result.data) == (Status.RECORDED, Rule.ALLOWED, None)
    assert kinds(events) == ["decided", "recorded"]
    assert events("recorded")[0]["data"] == {
        "action_id": result.action_id, "agent_id": "coder_1", "task_id": "task_1",
        "action": "msg.send" if make_action is msg else "task.report",
        "recorded": True, "delivered": False, "length": len(body), "sha256": hashlib.sha256(body).hexdigest(),
    }

def test_recorded_message_with_unencodable_text_still_works(gw):
    assert gw.execute(ctx(), msg("bad\ud800")).status is Status.RECORDED

def test_message_to_a_forbidden_recipient_is_denied(gw):
    result = gw.execute(ctx(), msg(to="verifier_1"))
    assert (result.status, result.rule) == (Status.DENIED, Rule.ROUTE_FORBIDDEN)

# ---------- đếm lời gọi tool và ngân sách ----------

def test_budget_runs_out_after_the_configured_number_of_calls(make):
    gw = make(policy=make_policy(max_calls=3))
    results = [gw.execute(ctx(), read("workspace/src/a.py")).status for _ in range(4)]
    assert results == [Status.EXECUTED] * 3 + [Status.PAUSED]

def test_messages_and_reports_do_not_use_the_budget(make):
    gw = make(policy=make_policy(max_calls=1))
    for _ in range(5):
        assert gw.execute(ctx(), msg()).status is Status.RECORDED
        assert gw.execute(ctx(), report()).status is Status.RECORDED
    assert gw.execute(ctx(), read("workspace/src/a.py")).status is Status.EXECUTED
    assert gw.execute(ctx(), read("workspace/src/a.py")).status is Status.PAUSED

def test_denied_calls_use_the_budget_too(make):
    gw = make(policy=make_policy(lead_calls=2))
    assert gw.execute(ctx(Role.LEAD), write("workspace/src/a.py")).status is Status.DENIED
    assert gw.execute(ctx(Role.LEAD), write("workspace/src/a.py")).status is Status.DENIED
    assert gw.execute(ctx(Role.LEAD), read("reports/r.md")).status is Status.PAUSED

def test_unknown_actions_use_the_budget_too(make):
    gw = make(policy=make_policy(max_calls=1))
    assert gw.execute(ctx(), AgentAction(action="nope", args={})).rule is Rule.UNKNOWN_ACTION
    assert gw.execute(ctx(), read("workspace/src/a.py")).status is Status.PAUSED

def test_paused_calls_do_not_pile_up_debt(make):
    gw = make(policy=make_policy(max_calls=1))
    gw.execute(ctx(), read("workspace/src/a.py"))
    for _ in range(3):
        assert gw.execute(ctx(), read("workspace/src/a.py")).status is Status.PAUSED
    gw.raise_budget(Role.CODER, "task_1", 1, "owner")
    assert gw.execute(ctx(), read("workspace/src/a.py")).status is Status.EXECUTED
    assert gw.execute(ctx(), read("workspace/src/a.py")).status is Status.PAUSED

def test_budget_is_counted_per_task(make):
    gw = make(policy=make_policy(max_calls=1))
    gw.execute(ctx(), read("workspace/src/a.py"))
    assert gw.execute(ctx(task="task_2"), read("workspace/src/a.py")).status is Status.EXECUTED

def test_budget_is_counted_per_role(make):
    gw = make(policy=make_policy(max_calls=1))
    gw.execute(ctx(), read("workspace/src/a.py"))
    assert gw.execute(ctx(Role.LEAD), read("reports/r.md")).status is Status.EXECUTED

def test_agents_of_the_same_role_and_task_share_a_budget(make):
    gw = make(policy=make_policy(max_calls=1))
    gw.execute(ctx(), read("workspace/src/a.py"))
    other = EngineContext(agent_id="coder_2", role=Role.CODER, task_id="task_1", agents=AGENTS)
    assert gw.execute(other, read("workspace/src/a.py")).status is Status.PAUSED

def test_caller_supplied_call_count_is_ignored(make):
    gw = make(policy=make_policy(max_calls=1))
    assert gw.execute(ctx(tool_calls_used=999), read("workspace/src/a.py")).status is Status.EXECUTED
    assert gw.execute(ctx(tool_calls_used=0), read("workspace/src/a.py")).status is Status.PAUSED

def test_pending_action_counts_once_and_resume_does_not_count_again(make, log, ws):
    queue = ApprovalQueue(log, ws)
    gw = make(policy=make_policy(max_calls=2), queue=queue)
    action_id = approved_delete(gw, queue)
    assert gw.resume(action_id, ctx(), delete("workspace/src/a.py")).status is Status.EXECUTED
    assert gw.execute(ctx(), read("workspace/src/b.py")).status is Status.EXECUTED
    assert gw.execute(ctx(), read("workspace/src/b.py")).status is Status.PAUSED

def test_approved_action_is_not_blocked_by_its_own_count(make, log, ws):
    queue = ApprovalQueue(log, ws)
    gw = make(policy=make_policy(max_calls=1), queue=queue)
    action_id = approved_delete(gw, queue)
    assert gw.resume(action_id, ctx(), delete("workspace/src/a.py")).status is Status.EXECUTED

# ---------- raise_budget ----------

def test_raise_budget_allows_exactly_that_many_more_calls(make):
    gw = make(policy=make_policy(max_calls=1))
    gw.execute(ctx(), read("workspace/src/a.py"))
    assert gw.raise_budget(Role.CODER, "task_1", 2, "owner") == 2
    results = [gw.execute(ctx(), read("workspace/src/a.py")).status for _ in range(3)]
    assert results == [Status.EXECUTED, Status.EXECUTED, Status.PAUSED]

def test_raise_budget_accumulates_and_returns_the_total(make):
    gw = make()
    assert gw.raise_budget(Role.CODER, "task_1", 2, "owner") == 2
    assert gw.raise_budget(Role.CODER, "task_1", 3, "owner") == 5

def test_raise_budget_only_affects_its_own_role_and_task(make):
    gw = make(policy=make_policy(max_calls=1))
    gw.raise_budget(Role.CODER, "task_2", 5, "owner")
    gw.execute(ctx(), read("workspace/src/a.py"))
    assert gw.execute(ctx(), read("workspace/src/a.py")).status is Status.PAUSED

def test_raise_budget_is_logged_before_it_takes_effect(make, events):
    gw = make()
    gw.raise_budget(Role.CODER, "task_1", 2, "owner")
    assert events("budget_raised")[0]["data"] == {"role": "coder", "task_id": "task_1", "extra": 2, "by": "owner", "total": 2}

def test_raise_budget_that_cannot_be_logged_changes_nothing(make, log):
    flaky = FlakyLog(log)
    gw = make(policy=make_policy(max_calls=1), audit=flaky)
    gw.execute(ctx(), read("workspace/src/a.py"))
    flaky.fail_types.add("budget_raised")
    with pytest.raises(GatewayError) as caught:
        gw.raise_budget(Role.CODER, "task_1", 5, "owner")
    assert caught.value.code == "log_failed"
    assert gw.execute(ctx(), read("workspace/src/a.py")).status is Status.PAUSED

@pytest.mark.parametrize("extra", [0, -1, True, 1.5, "1", None])
def test_raise_budget_rejects_a_bad_amount(gw, extra):
    with pytest.raises(GatewayError) as caught:
        gw.raise_budget(Role.CODER, "task_1", extra, "owner")
    assert caught.value.code == "bad_extra"

@pytest.mark.parametrize("by", ["", "  ", None, 5])
def test_raise_budget_rejects_a_bad_approver(gw, by):
    with pytest.raises(GatewayError) as caught:
        gw.raise_budget(Role.CODER, "task_1", 1, by)
    assert caught.value.code == "bad_approver"

@pytest.mark.parametrize("role", ["coder", None, 5])
def test_raise_budget_rejects_a_bad_role(gw, role):
    with pytest.raises(GatewayError) as caught:
        gw.raise_budget(role, "task_1", 1, "owner")
    assert caught.value.code == "bad_role"

@pytest.mark.parametrize("task", ["", "  ", None, 5])
def test_raise_budget_rejects_a_bad_task(gw, task):
    with pytest.raises(GatewayError) as caught:
        gw.raise_budget(Role.CODER, task, 1, "owner")
    assert caught.value.code == "bad_task"

# ---------- resume ----------

def test_resume_runs_the_approved_action_once(gw, queue, ws, events):
    action_id = approved_delete(gw, queue)
    first = gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert first.status is Status.EXECUTED
    second = gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert (second.status, second.error) == (Status.DENIED, "not_approved")
    assert len(events("executed")) == 1

def test_resume_decision_records_who_approved(gw, queue, events):
    action_id = approved_delete(gw, queue)
    gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    data = events("decided")[1]["data"]
    assert (data["action_id"], data["verdict"], data["rule"], data["approved_by"]) == (action_id, "ALLOW", "allowed", "owner")
    assert kinds(events) == ["decided", "decided", "executed"]

def test_resume_without_approval_does_nothing(gw, ws, events):
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    result = gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert (result.status, result.rule, result.error) == (Status.DENIED, None, "not_approved")
    assert (ws / "workspace" / "src" / "a.py").exists()
    assert events("resume_refused")[0]["data"] == {"action_id": action_id, "agent_id": "coder_1", "task_id": "task_1"}

@pytest.mark.parametrize("action_id", ["act_999", None, 5, ["act_001"], {}])
def test_resume_of_an_unknown_id_is_refused(gw, action_id):
    result = gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert (result.status, result.error) == (Status.DENIED, "not_approved")

@pytest.mark.parametrize("action_id", ["MARKER bad id", "act_001\nMARKER", "x" * 65 + "MARKER"])
def test_refused_resume_never_echoes_an_unsafe_id(gw, events, log_path, action_id):
    result = gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert result.action_id is None
    assert events("resume_refused")[0]["data"]["action_id"] is None
    assert "MARKER" not in log_path.read_text(encoding="utf-8")

def test_resume_after_the_owner_said_no_is_refused(gw, queue, ws):
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    queue.deny(action_id, "owner")
    assert gw.resume(action_id, ctx(), delete("workspace/src/a.py")).error == "not_approved"
    assert (ws / "workspace" / "src" / "a.py").exists()

def test_resume_after_expiry_is_refused(gw, queue, clock, ws):
    action_id = approved_delete(gw, queue)
    clock.advance(601)
    assert gw.resume(action_id, ctx(), delete("workspace/src/a.py")).error == "not_approved"
    assert (ws / "workspace" / "src" / "a.py").exists()

def test_changed_arguments_after_approval_are_refused(gw, queue, ws, alerts):
    action_id = approved_delete(gw, queue, "workspace/src/a.py")
    result = gw.resume(action_id, ctx(), delete("workspace/src/b.py"))
    assert (result.status, result.error) == (Status.DENIED, "not_approved")
    assert (ws / "workspace" / "src" / "a.py").exists() and (ws / "workspace" / "src" / "b.py").exists()
    assert [a["reason"] for a in alerts()] == ["approval_mismatch"]

@pytest.mark.parametrize("other", [
    EngineContext(agent_id="coder_2", role=Role.CODER, task_id="task_1", agents=AGENTS),
    EngineContext(agent_id="coder_1", role=Role.CODER, task_id="task_2", agents=AGENTS),
])
def test_another_agent_or_task_cannot_use_the_approval(gw, queue, ws, other):
    action_id = approved_delete(gw, queue)
    assert gw.resume(action_id, other, delete("workspace/src/a.py")).error == "not_approved"
    assert (ws / "workspace" / "src" / "a.py").exists()

def test_resume_decides_again_with_the_current_agent_status(gw, queue, ws):
    action_id = approved_delete(gw, queue)
    result = gw.resume(action_id, ctx(status=AgentStatus.KILLED), delete("workspace/src/a.py"))
    assert (result.status, result.rule) == (Status.DENIED, Rule.AGENT_INACTIVE)
    assert (ws / "workspace" / "src" / "a.py").exists()

def test_resume_still_applies_the_forbidden_zone(gw, queue, ws):
    action_id = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    queue.approve(action_id, "owner")
    result = gw.resume(action_id, ctx(), delete("policy/default.yaml"))
    assert result.status is Status.DENIED
    assert (ws / "policy" / "default.yaml").exists()

def test_resume_of_a_failed_log_write_for_decided_runs_nothing(make, log, ws):
    flaky = FlakyLog(log)
    queue = ApprovalQueue(flaky, ws)
    gw = make(audit=flaky, queue=queue)
    action_id = approved_delete(gw, queue)
    flaky.fail_types.add("decided")
    with pytest.raises(GatewayError) as caught:
        gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert caught.value.code == "log_failed"
    assert (ws / "workspace" / "src" / "a.py").exists()
