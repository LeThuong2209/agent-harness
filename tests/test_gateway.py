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
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
import pytest
import harness.gateway as gateway_module
from harness import sandbox as sb
from harness import snapshot as snap
from harness.approvals import ApprovalError, ApprovalQueue, RequestState, args_hash
from harness.auditlog import AuditLogError, verify
from harness.fetch import FetchError
from harness.gateway import (
    MAX_READ_BYTES,
    MAX_UNDO_RUN_BYTES,
    MAX_UNDO_TOTAL_BYTES,
    MAX_WRITE_BYTES,
    MIN_FREE_BYTES,
    UNDO_ENTRY_BYTES,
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

def no_page(url, addresses, *, authorize, cancel):
    raise FetchError("connect_failed")

def test_resolver_is_passed_to_the_engine(make):
    seen = []
    gw = make(policy=make_policy(approval=()), resolver=lambda host: seen.append(host) or [PUBLIC], fetcher=no_page)
    gw.execute(ctx(), stub_action("net.fetch", {"url": "https://docs.python.org/3/"}))
    assert seen == ["docs.python.org"]

def test_internal_address_is_denied_with_an_alert(make, alerts):
    gw = make(policy=make_policy(approval=()), resolver=lambda host: ["10.0.0.1"], fetcher=no_page)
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

@pytest.fixture
def umask():
    """Đặt umask cho riêng một test rồi trả lại."""
    before = os.umask(0o022)
    yield os.umask
    os.umask(before)

@pytest.mark.parametrize("mask, expected", [(0o022, 0o644), (0o002, 0o644), (0o027, 0o640), (0o077, 0o600)])
def test_new_file_mode_is_0644_minus_the_umask(open_gw, ws, umask, mask, expected):
    umask(mask)
    assert open_gw.execute(ctx(), write("workspace/src/new.py")).status is Status.EXECUTED
    assert stat.S_IMODE(os.stat(ws / "workspace" / "src" / "new.py").st_mode) == expected

def test_overwriting_a_private_file_does_not_open_it_up(open_gw, ws, umask):
    target = ws / "workspace" / "src" / "a.py"
    os.chmod(target, 0o600)
    open_gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o600

def test_temporary_file_of_a_private_file_is_never_readable_by_others(open_gw, ws, umask, monkeypatch):
    os.chmod(ws / "workspace" / "src" / "a.py", 0o600)
    seen, real = [], gateway_module._write_all
    monkeypatch.setattr(gateway_module, "_write_all", lambda fd, data: (seen.append(stat.S_IMODE(os.fstat(fd).st_mode)), real(fd, data)))
    open_gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert seen and set(seen) == {0o600}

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

# ---------- trần dung lượng bản sao khôi phục (quyết định #9) ----------

MiB = 1024 * 1024

def fill_old_run(ws, size, run="oldrun", action="act_x"):
    """Một bản khôi phục của run khác, `size` byte dữ liệu."""
    folder = ws / ".harness" / "undo" / run / action
    folder.mkdir(parents=True)
    (folder / "old").write_bytes(b"x" * size)
    return folder

def free_space(monkeypatch, free):
    real = os.statvfs
    monkeypatch.setattr(gateway_module.os, "statvfs", lambda target: SimpleNamespace(
        f_frsize=1, f_bavail=free, f_bfree=free, f_blocks=real("/").f_blocks))

def test_undo_caps_default_to_50_mib_per_run_500_mib_total_and_100_mib_free():
    assert (MAX_UNDO_RUN_BYTES, MAX_UNDO_TOTAL_BYTES, MIN_FREE_BYTES) == (50 * MiB, 500 * MiB, 100 * MiB)
    assert UNDO_ENTRY_BYTES == 4096

@pytest.mark.parametrize("name", ["max_undo_run_bytes", "max_undo_total_bytes", "min_free_bytes"])
@pytest.mark.parametrize("value", [0, -1, True, 1.5, "10", None])
def test_bad_undo_cap_is_rejected(make, name, value):
    with pytest.raises(GatewayError) as caught:
        make(**{name: value})
    assert caught.value.code == "bad_config"

def test_a_write_within_all_the_caps_still_saves_its_undo(make, ws):
    gw = make(policy=make_policy(approval=()), max_undo_run_bytes=MiB, max_undo_total_bytes=MiB, min_free_bytes=1)
    result = gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert result.status is Status.EXECUTED
    assert (undo_dir(gw, ws, result.action_id) / "old").read_bytes() == b"old"

def test_the_run_cap_refuses_the_write_before_it_happens(make, ws):
    gw = make(policy=make_policy(approval=()), max_undo_run_bytes=1000)
    result = gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert (result.status, result.error) == (Status.FAILED, "undo_quota")
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "old"
    assert not (ws / ".harness" / "undo" / gw.run_id / result.action_id).exists()

def test_a_new_file_is_refused_too_when_even_the_metadata_does_not_fit(make, ws):
    gw = make(policy=make_policy(approval=()), max_undo_run_bytes=1000)
    result = gw.execute(ctx(), write("workspace/src/new.py", "fresh"))
    assert (result.status, result.error) == (Status.FAILED, "undo_quota")
    assert not (ws / "workspace" / "src" / "new.py").exists()

def test_a_delete_is_refused_without_deleting(make, ws):
    gw = make(policy=make_policy(approval=()), max_undo_run_bytes=1000)
    result = gw.execute(ctx(), delete("workspace/src/a.py"))
    assert (result.status, result.error) == (Status.FAILED, "undo_quota")
    assert (ws / "workspace" / "src" / "a.py").exists()

def test_the_run_cap_counts_what_this_run_has_already_saved(make, ws):
    gw = make(policy=make_policy(approval=()), max_undo_run_bytes=20000)
    first = gw.execute(ctx(), write("workspace/src/a.py", "one"))
    second = gw.execute(ctx(), write("workspace/src/b.py", "two"))
    assert first.status is Status.EXECUTED
    assert (second.status, second.error) == (Status.FAILED, "undo_quota")
    assert (ws / "workspace" / "src" / "b.py").read_text(encoding="utf-8") == "old"
    assert (undo_dir(gw, ws, first.action_id) / "old").read_bytes() == b"old"

def test_the_size_of_the_old_file_counts_toward_the_run_cap(make, ws):
    (ws / "workspace" / "src" / "a.py").write_bytes(b"y" * 40000)
    gw = make(policy=make_policy(approval=()), max_undo_run_bytes=30000)
    result = gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert (result.status, result.error) == (Status.FAILED, "undo_quota")
    assert (ws / "workspace" / "src" / "a.py").read_bytes() == b"y" * 40000

def test_the_total_cap_counts_the_copies_of_other_runs(make, ws):
    fill_old_run(ws, 50000)
    gw = make(policy=make_policy(approval=()), max_undo_total_bytes=60000)
    result = gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert (result.status, result.error) == (Status.FAILED, "undo_quota")
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "old"

def test_the_run_cap_ignores_the_copies_of_other_runs(make, ws):
    fill_old_run(ws, 50000)
    gw = make(policy=make_policy(approval=()), max_undo_run_bytes=30000)
    result = gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert result.status is Status.EXECUTED

def test_the_total_cap_has_room_when_the_old_copies_are_small(make, ws):
    fill_old_run(ws, 100)
    gw = make(policy=make_policy(approval=()), max_undo_total_bytes=200000)
    assert gw.execute(ctx(), write("workspace/src/a.py", "fresh")).status is Status.EXECUTED

def test_a_half_finished_copy_left_by_an_earlier_crash_counts_toward_the_total(make, ws):
    folder = ws / ".harness" / "undo" / "crashed" / "act_1"
    folder.mkdir(parents=True)
    (folder / "old").write_bytes(b"z" * 50000)
    gw = make(policy=make_policy(approval=()), max_undo_total_bytes=60000)
    assert gw.execute(ctx(), write("workspace/src/a.py", "fresh")).error == "undo_quota"

def test_a_symlink_inside_the_undo_area_is_not_followed_when_counting(make, ws, outside):
    (outside / "big.bin").write_bytes(b"b" * 300000)
    (ws / ".harness" / "undo").mkdir(parents=True)
    os.symlink(outside, ws / ".harness" / "undo" / "link")
    gw = make(policy=make_policy(approval=()), max_undo_total_bytes=100000)
    assert gw.execute(ctx(), write("workspace/src/a.py", "fresh")).status is Status.EXECUTED
    assert (outside / "big.bin").read_bytes() == b"b" * 300000

def test_too_little_free_disk_space_refuses_the_write(make, ws, monkeypatch):
    gw = make(policy=make_policy(approval=()), min_free_bytes=1000)
    free_space(monkeypatch, 500)
    result = gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert (result.status, result.error) == (Status.FAILED, "undo_quota")
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "old"

def test_plenty_of_free_disk_space_lets_the_write_through(make, ws, monkeypatch):
    gw = make(policy=make_policy(approval=()), min_free_bytes=1000)
    free_space(monkeypatch, 10**9)
    assert gw.execute(ctx(), write("workspace/src/a.py", "fresh")).status is Status.EXECUTED

def test_the_free_space_check_counts_the_size_of_the_copy(make, ws, monkeypatch):
    (ws / "workspace" / "src" / "a.py").write_bytes(b"y" * 40000)
    gw = make(policy=make_policy(approval=()), min_free_bytes=1000)
    free_space(monkeypatch, 1000 + 20000)
    assert gw.execute(ctx(), write("workspace/src/a.py", "fresh")).error == "undo_quota"

def test_the_minimum_free_space_is_kept_after_the_copy_not_just_the_copy_fitting(make, ws, monkeypatch):
    gw = make(policy=make_policy(approval=()), min_free_bytes=1000)
    free_space(monkeypatch, 13400)
    assert gw.execute(ctx(), write("workspace/src/a.py", "fresh")).error == "undo_quota"

def test_a_file_that_grows_during_the_copy_is_stopped_and_its_partial_copy_removed(make, ws, monkeypatch):
    target = ws / "workspace" / "src" / "a.py"
    target.write_bytes(b"y" * 40000)
    real_open = gateway_module._open_regular

    def small_looking(parent_fd, leaf):
        fd, info = real_open(parent_fd, leaf)
        fields = {n: getattr(info, n) for n in dir(info) if n.startswith("st_")}
        fields["st_size"] = 0
        return fd, SimpleNamespace(**fields)

    monkeypatch.setattr(gateway_module, "_open_regular", small_looking)
    gw = make(policy=make_policy(approval=()), max_undo_run_bytes=30000)
    result = gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert (result.status, result.error) == (Status.FAILED, "undo_quota")
    assert target.read_bytes() == b"y" * 40000
    assert not (ws / ".harness" / "undo" / gw.run_id / result.action_id).exists()

def test_a_refusal_keeps_every_earlier_copy_and_never_deletes_one(make, ws):
    older = fill_old_run(ws, 50000)
    gw = make(policy=make_policy(approval=()), max_undo_total_bytes=60000)
    gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert (older / "old").read_bytes() == b"x" * 50000

def test_a_refusal_does_not_remove_a_folder_it_did_not_create(gw, queue, ws):
    folder = ws / ".harness" / "undo" / gw.run_id / "act_001"
    folder.mkdir(parents=True)
    (folder / "keep").write_text("mine", encoding="utf-8")
    action_id = approved_delete(gw, queue)
    result = gw.resume(action_id, ctx(), delete("workspace/src/a.py"))
    assert result.error == "undo_failed"
    assert (folder / "keep").read_text(encoding="utf-8") == "mine"

def test_a_refusal_raises_an_alert_with_codes_only_and_no_content(make, ws, alerts, log_path):
    gw = make(policy=make_policy(approval=()), max_undo_run_bytes=1000)
    result = gw.execute(ctx(), write("workspace/src/a.py", "MARKER-content"))
    found = alerts("undo_quota")
    assert len(found) == 1
    assert found[0]["action_id"] == result.action_id
    assert found[0]["agent_id"] == ctx().agent_id
    assert "MARKER" not in log_path.read_text(encoding="utf-8")

def test_a_refusal_is_logged_as_a_failed_action_with_the_error_code(make, ws, events):
    gw = make(policy=make_policy(approval=()), max_undo_run_bytes=1000)
    result = gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    failed = [e["data"] for e in events("failed")]
    assert [(d["action_id"], d["error"]) for d in failed] == [(result.action_id, "undo_quota")]

def test_a_blocked_undo_area_is_still_undo_failed_not_a_quota_error(make, ws):
    (ws / ".harness").write_text("not a directory", encoding="utf-8")
    gw = make(policy=make_policy(approval=()))
    assert gw.execute(ctx(), write("workspace/src/a.py", "fresh")).error == "undo_failed"

# ---------- trần undo: dự phòng metadata đo thật và tệp tạm tính vào dung lượng trống ----------

def test_a_long_unicode_path_needs_more_room_than_the_old_fixed_metadata_reserve(make, ws):
    name = "é" * 100
    folder = ws / "workspace" / "src" / name
    folder.mkdir()
    (folder / f"{name}.py").write_bytes(b"old")
    gw = make(policy=make_policy(approval=()), max_undo_run_bytes=3 * UNDO_ENTRY_BYTES + 1024 + 100)
    result = gw.execute(ctx(), write(f"workspace/src/{name}/{name}.py", "fresh"))
    assert (result.status, result.error) == (Status.FAILED, "undo_quota")
    assert (folder / f"{name}.py").read_bytes() == b"old"

def test_a_short_path_needs_less_room_than_the_old_fixed_metadata_reserve(make, ws):
    gw = make(policy=make_policy(approval=()), max_undo_run_bytes=3 * UNDO_ENTRY_BYTES + 600)
    result = gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    assert result.status is Status.EXECUTED
    assert (undo_dir(gw, ws, result.action_id) / "meta.json").exists()

ROOM_FOR_THE_COPY_ONLY = 1000 + 3 * UNDO_ENTRY_BYTES + 1100

def test_the_temporary_file_of_a_write_counts_toward_the_minimum_free_space(make, ws, monkeypatch):
    gw = make(policy=make_policy(approval=()), min_free_bytes=1000)
    free_space(monkeypatch, ROOM_FOR_THE_COPY_ONLY)
    result = gw.execute(ctx(), write("workspace/src/a.py", "a" * 20000))
    assert (result.status, result.error) == (Status.FAILED, "undo_quota")
    assert (ws / "workspace" / "src" / "a.py").read_text(encoding="utf-8") == "old"

def test_a_delete_has_no_temporary_file_so_the_same_free_space_is_enough(make, ws, monkeypatch):
    gw = make(policy=make_policy(approval=()), min_free_bytes=1000)
    free_space(monkeypatch, ROOM_FOR_THE_COPY_ONLY)
    assert gw.execute(ctx(), delete("workspace/src/a.py")).status is Status.EXECUTED

def test_a_small_write_fits_in_the_same_free_space(make, ws, monkeypatch):
    gw = make(policy=make_policy(approval=()), min_free_bytes=1000)
    free_space(monkeypatch, ROOM_FOR_THE_COPY_ONLY)
    assert gw.execute(ctx(), write("workspace/src/a.py", "fresh")).status is Status.EXECUTED

def test_the_size_of_the_body_is_not_charged_to_the_undo_caps(make, ws):
    gw = make(policy=make_policy(approval=()), max_undo_run_bytes=3 * UNDO_ENTRY_BYTES + 1500)
    assert gw.execute(ctx(), write("workspace/src/a.py", "a" * 20000)).status is Status.EXECUTED

def test_the_metadata_reserve_is_the_real_size_plus_the_digits_still_to_come(make, ws):
    gw = make(policy=make_policy(approval=()))
    result = gw.execute(ctx(), write("workspace/src/a.py", "fresh"))
    raw = (undo_dir(gw, ws, result.action_id) / "meta.json").read_bytes()
    saved = json.loads(raw)
    start = {k: saved[k] for k in ("action", "path", "existed")}
    spare = (20 - len(str(saved["length"]))) + (4 - len(str(saved["mode"])))
    assert gateway_module._meta_bytes(start) == len(raw) + spare

# ---------- #2b: hủy task ----------

@pytest.mark.parametrize("action", [
    read("workspace/src/a.py"), write("workspace/src/a.py", "MARKER"), delete("workspace/src/a.py"),
    msg(), report(), stub_action("shell.run", {"command": ["pytest", "-q"]}),
])
def test_task_killed_blocks_execute_before_any_effect(gw, ws, events, alerts, action):
    gw.task_killed("task_1")
    result = gw.execute(ctx(), action)
    assert (result.status, result.error, result.data) == (Status.DENIED, "task_killed", None)
    alert, = alerts("task_killed")
    assert (alert["task_id"], alert["action_id"]) == ("task_1", result.action_id)
    assert gw.pending() == []
    assert (ws / "workspace/src/a.py").read_text(encoding="utf-8") == "old"
    assert not (ws / ".harness").exists()
    assert events("executed") == events("stubbed") == events("recorded") == []
    assert "MARKER" not in json.dumps(events())

@pytest.mark.parametrize("approval", ["approve", "approve_rest"])
def test_task_killed_refuses_resume_of_unused_approval(gw, ws, events, approval):
    action = delete("workspace/src/a.py")
    key = gw.execute(ctx(), action).action_id
    getattr(gw, approval)(key, "owner")
    assert gw.task_killed("task_1") == {"cancelled": 1, "grants": int(approval == "approve_rest")}
    result = gw.resume(key, ctx(), action)
    assert (result.status, result.error) == (Status.DENIED, "task_killed")
    assert result.action_id == key
    assert gw.request(key).state.value == "cancelled"
    assert (ws / "workspace/src/a.py").exists()
    assert events("executed") == []

def test_task_killed_leaves_other_task_approval_usable(gw, ws):
    action = delete("workspace/src/a.py")
    key = gw.execute(ctx(task="task_2"), action).action_id
    gw.approve(key, "owner")
    gw.task_killed("task_1")
    assert gw.resume(key, ctx(), action).error == "task_killed"
    assert gw.resume(key, ctx(task="task_2"), action).status is Status.EXECUTED
    assert not (ws / "workspace/src/a.py").exists()

def test_task_killed_forwards_once_and_preserves_other_pending_requests(gw, queue):
    action = delete("workspace/src/a.py")
    first = gw.execute(ctx(), action).action_id
    second = gw.execute(ctx(task="task_2"), action).action_id
    assert gw.task_killed("task_1") == {"cancelled": 1, "grants": 0}
    assert gw.task_killed("task_1") == {"cancelled": 0, "grants": 0}
    assert queue.get(first).state.value == "cancelled"
    assert [r.action_id for r in gw.pending()] == [second]

def test_task_killed_can_still_cancel_after_gateway_halt(make, log):
    flaky = FlakyLog(log)
    gw = make(audit=flaky)
    key = gw.execute(ctx(), delete("workspace/src/a.py")).action_id
    flaky.fail_types.add("executed")
    with pytest.raises(GatewayError):
        gw.execute(ctx(), read("workspace/src/b.py"))
    assert gw.halted
    assert gw.task_killed("task_1") == {"cancelled": 1, "grants": 0}
    assert gw.request(key).state.value == "cancelled"

def test_task_killed_prevents_even_unconditional_delete(open_gw, ws, events):
    open_gw.task_killed("task_1")
    action = delete("workspace/src/a.py")
    result = open_gw.execute(ctx(), action)
    assert (result.status, result.error) == (Status.DENIED, "task_killed")
    assert (ws / "workspace/src/a.py").exists()
    assert events("executed") == []
    assert open_gw.execute(ctx(task="task_2"), action).status is Status.EXECUTED

# ---------- #C2: shell.run qua sandbox tùy chọn ----------

class ShellProbe:
    def __init__(self, ws):
        self.state_dir = ws / ".harness/sandbox/state"
        self.state_dir.mkdir(parents=True)
        self.calls = []
        self.result = sb.SandboxResult(0, "ok", False, 0.25)
        self.failure = None
        self.hook = None

    def run(self, program, args, input_dir, *, cancel=None):
        root = Path(input_dir)
        assert root.is_dir()
        assert isinstance(cancel, threading.Event)
        files = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
        self.calls.append(SimpleNamespace(program=program, args=args, root=root, files=files, cancel=cancel))
        if self.hook:
            self.hook(cancel)
        if self.failure:
            raise self.failure
        return self.result

@pytest.fixture
def probe(ws):
    return ShellProbe(ws)

def c2_command(*args):
    return stub_action("shell.run", {"command": ["pytest", *args]})

def test_c2_explicit_none_preserves_stub_and_creates_no_store(make, ws, events):
    result = make(sandbox=None).execute(ctx(), c2_command("-q"))
    assert result.status is Status.STUBBED and not result.taints
    assert not (ws / ".harness/sandbox").exists()
    assert kinds(events) == ["decided", "stubbed"]

@pytest.mark.parametrize("invalid", [False, object(), SimpleNamespace(run=1)])
def test_c2_invalid_backend_fails_closed(make, invalid):
    with pytest.raises(GatewayError) as caught:
        make(sandbox=invalid)
    assert caught.value.code == "bad_config"

@pytest.mark.parametrize("location", ["outside", "workspace", "link", "parent_link"])
def test_c2_rejects_state_outside_private_directory(make, probe, ws, tmp_path, location):
    if location == "outside":
        probe.state_dir = tmp_path
    elif location == "workspace":
        probe.state_dir = ws / "workspace"
    elif location == "parent_link":
        parent = probe.state_dir.parent
        moved = parent.rename(tmp_path / "moved")
        parent.symlink_to(moved, target_is_directory=True)
    else:
        probe.state_dir.rmdir()
        probe.state_dir.symlink_to(ws / "workspace", target_is_directory=True)
    with pytest.raises(GatewayError) as caught:
        make(sandbox=probe)
    assert caught.value.code == "bad_config"
    assert probe.calls == []

@pytest.mark.parametrize("name, args", STUBS[1:])
def test_c2_other_stubs_never_enter_sandbox(make, probe, name, args):
    gw = make(policy=make_policy(approval=()), sandbox=probe)
    result = gw.execute(ctx(), stub_action(name, args))
    assert result.status is Status.STUBBED
    assert probe.calls == []

@pytest.mark.parametrize("actor, action", [
    (Role.LEAD, c2_command("-q")),
    (Role.CODER, c2_command("--bad")),
    (Role.CODER, c2_command("workspace/tests/../src/a.py")),
])
def test_c2_denied_command_never_creates_snapshot(make, probe, actor, action, events):
    result = make(sandbox=probe).execute(ctx(actor), action)
    assert result.status is Status.DENIED and not result.taints
    assert probe.calls == [] and events("executed") == []
    assert not (probe.state_dir.parent / "inputs").exists()

def test_c2_paused_budget_never_starts_another_run(make, probe):
    gw = make(policy=make_policy(max_calls=1), sandbox=probe)
    assert gw.execute(ctx(), c2_command()).status is Status.EXECUTED
    assert gw.execute(ctx(), c2_command()).status is Status.PAUSED
    assert len(probe.calls) == 1

def test_c2_approval_is_bound_to_exact_arguments_and_consumed_once(make, probe):
    gw = make(sandbox=probe)
    context = ctx(tainted=True)
    action = c2_command("-q")
    pending = gw.execute(context, action)
    assert pending.status is Status.PENDING and not pending.taints
    assert probe.calls == []
    gw.approve(pending.action_id, "owner")
    assert gw.resume(pending.action_id, context, c2_command()).error == "not_approved"
    assert probe.calls == []
    assert gw.resume(pending.action_id, context, action).status is Status.EXECUTED
    assert gw.resume(pending.action_id, context, action).error == "not_approved"
    assert len(probe.calls) == 1

@pytest.mark.parametrize("role, args", [
    (Role.CODER, ()), (Role.CODER, ("-q", "workspace/tests/t.py")),
    (Role.VERIFIER, ("snapshots/test.py", "-q")),
])
def test_c2_keeps_relative_argv_and_only_exposes_role_files(make, probe, ws, role, args):
    (ws / "snapshots/test.py").write_bytes(b"verifier")
    result = make(sandbox=probe).execute(ctx(role), c2_command(*args))
    assert result.status is Status.EXECUTED
    call, = probe.calls
    assert (call.program, tuple(call.args)) == ("pytest", args)
    expected = {p.relative_to(ws).as_posix(): p.read_bytes() for p in (ws / "workspace").rglob("*") if p.is_file()}
    assert call.files == (expected if role is Role.CODER else {"snapshots/test.py": b"verifier"})
    assert call.root.name == "files"
    assert re.fullmatch("[0-9a-f]{64}", call.root.parent.name)
    assert call.root.parents[2] == ws / ".harness/sandbox/inputs"
    assert not call.root.parents[1].exists() and probe.state_dir.is_dir()

@pytest.mark.parametrize("read_action", [True, False])
def test_c2_empty_read_scope_is_never_expanded_to_all(make, probe, read_action):
    policy = policy_data(fs_read=())
    if not read_action:
        policy["roles"]["coder"]["actions"] = [a for a in ALL_ACTIONS if a != "fs.read"]
    gw = make(policy=parse_policy(policy), sandbox=probe)
    assert gw.execute(ctx(), c2_command()).status is Status.EXECUTED
    call, = probe.calls
    assert call.files == {}

def test_c2_filters_private_files_even_under_broad_read_scope(make, probe, ws):
    for path in (".git/config", "workspace/src/.GiT/index", "workspace/tests/.git", "AuDiT/file", ".harness/data"):
        target = ws / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"MARKER")
    gw = make(policy=make_policy(fs_read=("**",)), sandbox=probe)
    assert gw.execute(ctx(), c2_command()).status is Status.EXECUTED
    call, = probe.calls
    assert "workspace/src/a.py" in call.files
    assert "policy/default.yaml" not in call.files
    assert all(data not in (b"MARKER", b"SECRET") for data in call.files.values())

def test_c2_read_scope_preserves_case_and_excludes_forbidden_descendants(make, probe, ws):
    (ws / "workspace/src/LOWER.py").write_bytes(b"MARKER")
    policy = make_policy(fs_read=("workspace/src/lower.py", "workspace/tests/**", "workspace/src/sub/**"),
                         forbidden=("WORKSPACE/SRC/SUB/**",))
    assert make(policy=policy, sandbox=probe).execute(ctx(), c2_command()).status is Status.EXECUTED
    assert probe.calls[0].files == {"workspace/tests/t.py": b"test"}

def test_c2_same_snapshot_uses_distinct_temporary_stores(make, probe):
    gw = make(sandbox=probe)
    for _ in range(2):
        assert gw.execute(ctx(), c2_command()).status is Status.EXECUTED
    a, b = probe.calls
    assert a.root.parent.name == b.root.parent.name
    assert a.root.parents[1] != b.root.parents[1]
    assert not a.root.parents[1].exists() and not b.root.parents[1].exists()

@pytest.mark.parametrize("code, oom", [(0, False), (1, False), (125, False), (137, True)])
def test_c2_exit_is_a_result_with_safe_audit_metadata(make, probe, events, code, oom):
    text = "MARKER-output ☃"
    probe.result = sb.SandboxResult(code, text, oom, 0.25)
    result = make(sandbox=probe).execute(ctx(), c2_command("workspace/tests/MARKER-arg"))
    assert (result.status, result.trust, result.taints) == (Status.EXECUTED, "untrusted_data", True)
    assert json.loads(result.data) == {"exit_code": code, "output": text, "truncated": False}
    entry, = events("executed")
    data = entry["data"]
    assert data["snapshot_id"] == probe.calls[0].root.parent.name
    assert data["action_id"] == result.action_id
    assert (data["exit_code"], data["oom_killed"], data["truncated"]) == (code, oom, False)
    assert (data["length"], data["sha256"]) == (len(text.encode()), hashlib.sha256(text.encode()).hexdigest())
    assert "MARKER" not in json.dumps(events())
    assert events("stubbed") == []

@pytest.mark.parametrize("code", [
    "bad_config", "sandbox_unavailable", "unknown_program", "timeout", "output_limit",
    "cancelled", "start_failed", "cleanup_pending", "busy",
])
def test_c2_sandbox_errors_are_closed_without_leaking_output(make, probe, events, alerts, code):
    probe.failure = sb.SandboxError(code, "MARKER-detail", output="MARKER-output", truncated=code == "output_limit")
    result = make(sandbox=probe).execute(ctx(), c2_command("workspace/tests/MARKER-arg"))
    assert (result.status, result.error, result.data) == (Status.FAILED, code, None)
    assert result.taints and result.trust == "untrusted_data"
    failed, = events("failed")
    assert failed["data"]["error"] == code
    assert failed["data"]["snapshot_id"] == probe.calls[0].root.parent.name
    if code == "output_limit":
        assert failed["data"]["truncated"] is True
    assert events("executed") == events("stubbed") == []
    if code in ("sandbox_unavailable", "cleanup_pending"):
        assert len(alerts(code)) == 1
    assert "MARKER" not in json.dumps(events())
    assert not probe.calls[0].root.parents[1].exists()

@pytest.mark.parametrize("point", ["source", "inputs", "root"])
def test_c2_changed_or_unsafe_paths_never_reach_backend(make, probe, ws, outside, events, point):
    gw = make(sandbox=probe)
    before = {p.name: p.read_bytes() for p in outside.iterdir()}
    if point == "source":
        (ws / "workspace/src/MARKER").symlink_to(outside / "secret.txt")
    elif point == "inputs":
        (probe.state_dir.parent / "inputs").symlink_to(outside, target_is_directory=True)
    else:
        ws.rename(ws.with_name("old"))
        ws.mkdir()
    result = gw.execute(ctx(), c2_command())
    assert result.status is Status.FAILED and result.taints
    assert result.error == ("root_changed" if point == "root" else "unsafe_path")
    assert probe.calls == [] and events("executed") == []
    assert {p.name: p.read_bytes() for p in outside.iterdir()} == before
    assert "MARKER" not in json.dumps(events())

def test_c2_unlisted_file_in_snapshot_prevents_launch(make, probe, monkeypatch):
    take = snap.take_snapshot

    def add_file(workspace, store, forbidden, **options):
        base = take(workspace, store, forbidden, **options)
        (store / base.id / "files/extra").write_bytes(b"MARKER")
        return base

    monkeypatch.setattr(snap, "take_snapshot", add_file)
    result = make(sandbox=probe).execute(ctx(), c2_command())
    assert (result.status, result.error) == (Status.FAILED, "tampered")
    assert probe.calls == []
    assert listing(probe.state_dir.parent / "inputs") == []

@pytest.mark.parametrize("code", ["too_large", "quota_exceeded", "source_changed", "no_space"])
def test_c2_failed_snapshot_prevents_launch_and_cleans_own_store(make, probe, monkeypatch, events, code):
    stores = []

    def refuse_snapshot(workspace, store, forbidden, **options):
        stores.append(Path(store))
        raise snap.SnapshotError(code, "MARKER-detail")

    monkeypatch.setattr(snap, "take_snapshot", refuse_snapshot)
    result = make(sandbox=probe).execute(ctx(), c2_command())
    assert (result.status, result.error, result.taints) == (Status.FAILED, code, True)
    assert probe.calls == [] and events("executed") == []
    store, = stores
    assert not store.exists()
    assert "MARKER" not in json.dumps(events())

@pytest.mark.parametrize("prior_error", [None, "timeout"])
def test_c2_cleanup_failure_alerts_but_does_not_block_a_new_run(make, probe, monkeypatch, alerts, events, prior_error):
    gw = make(sandbox=probe)
    if prior_error:
        probe.failure = sb.SandboxError(prior_error, "MARKER-timeout")

    def fail_cleanup(store, snapshot_id):
        raise OSError("MARKER-cleanup")

    with monkeypatch.context() as patch:
        patch.setattr(snap, "remove_snapshot", fail_cleanup)
        result = gw.execute(ctx(), c2_command())
    assert (result.status, result.error) == (Status.FAILED, prior_error or "cleanup_pending")
    assert len(alerts("cleanup_pending")) == 1
    assert events("executed") == []
    assert "MARKER" not in json.dumps(events())
    probe.failure = None
    assert gw.execute(ctx(), c2_command()).status is Status.EXECUTED
    assert probe.calls[0].root != probe.calls[1].root

def test_c2_cleanup_never_deletes_a_replacement_store(make, probe, alerts):
    def replace_store(cancel):
        files = probe.calls[0].root
        store = files.parents[1]
        store.rename(store.with_name("moved"))
        files.mkdir(parents=True)
        (files / "other").write_bytes(b"keep")

    probe.hook = replace_store
    result = make(sandbox=probe).execute(ctx(), c2_command())
    assert (result.status, result.error) == (Status.FAILED, "cleanup_pending")
    assert len(alerts("cleanup_pending")) == 1
    assert (probe.calls[0].root / "other").read_bytes() == b"keep"

def test_c2_cancel_task_only_signals_the_active_run_and_never_the_next_one(make, probe):
    gw = make(sandbox=probe)
    entered = threading.Event()
    release = threading.Event()

    def wait_for_cancel(cancel):
        entered.set()
        assert release.wait(5)
        if cancel.is_set():
            raise sb.SandboxError("cancelled", "cancelled")

    probe.hook = wait_for_cancel
    assert gw.cancel_task("task_1") is False
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(gw.execute, ctx(), c2_command())
        try:
            assert entered.wait(3)
            assert gw.cancel_task("task_2") is False
            assert not probe.calls[0].cancel.is_set()
            assert gw.cancel_task("task_1") is True
            assert gw.cancel_task("task_1") is True
            assert probe.calls[0].cancel.is_set()
        finally:
            release.set()
        result = future.result(timeout=5)
    assert (result.status, result.error, result.taints) == (Status.FAILED, "cancelled", True)
    assert not probe.calls[0].root.parents[1].exists()
    assert gw.cancel_task("task_1") is False
    probe.hook = None
    assert gw.execute(ctx(), c2_command()).status is Status.EXECUTED
    assert not probe.calls[1].cancel.is_set()

def test_c2_cancellation_during_snapshot_skips_backend_and_removes_snapshot(make, probe, monkeypatch):
    gw = make(sandbox=probe)
    take = snap.take_snapshot
    stores = []

    def cancel_after_copy(workspace, store, forbidden, **options):
        base = take(workspace, store, forbidden, **options)
        stores.append(Path(store))
        assert gw.cancel_task("task_1") is True
        return base

    monkeypatch.setattr(snap, "take_snapshot", cancel_after_copy)
    result = gw.execute(ctx(), c2_command())
    assert (result.status, result.error, result.taints) == (Status.FAILED, "cancelled", True)
    store, = stores
    assert not store.exists() and probe.calls == []
    assert gw.cancel_task("task_1") is False

def test_c2_failed_execution_log_halts_after_removing_snapshot(make, log, probe):
    flaky = FlakyLog(log)
    flaky.fail_types.add("executed")
    gw = make(sandbox=probe, audit=flaky)
    with pytest.raises(GatewayError) as caught:
        gw.execute(ctx(), c2_command())
    assert caught.value.code == "effect_unlogged" and gw.halted
    assert not probe.calls[0].root.parents[1].exists()
    assert gw.cancel_task("task_1") is False

# ---------- #D: tín hiệu hủy theo lượt, CL-048 ----------

def d_dispatch(gw, approved):
    context = ctx(tainted=approved)
    action = c2_command("-q")
    if not approved:
        return lambda **opts: gw.execute(context, action, **opts)
    pending = gw.execute(context, action)
    assert pending.status is Status.PENDING
    gw.approve(pending.action_id, "owner")
    return lambda **opts: gw.resume(pending.action_id, context, action, **opts)

@pytest.mark.parametrize("approved", [False, True])
@pytest.mark.parametrize("source", ["timer", "task", "other_task"])
def test_d_running_shell_uses_only_its_turn_event(make, probe, approved, source):
    gw = make(sandbox=probe)
    dispatch = d_dispatch(gw, approved)
    signal = threading.Event()
    entered = threading.Event()
    release = threading.Event()

    def invoke():
        try:
            return dispatch(cancel=signal)
        finally:
            entered.set()

    def block(cancel):
        entered.set()
        assert release.wait(5)
        if cancel.is_set():
            raise sb.SandboxError("cancelled", "cancelled")

    probe.hook = block
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(invoke)
        try:
            assert entered.wait(3)
            if not probe.calls:
                future.result(timeout=1)
                pytest.fail("backend did not start")
            assert probe.calls[0].cancel is signal
            if source == "timer":
                signal.set()
            elif source == "task":
                assert gw.cancel_task("task_1") is True
            else:
                assert gw.cancel_task("task_2") is False
            assert signal.is_set() is (source != "other_task")
        finally:
            release.set()
        result = future.result(timeout=5)
    expected = (Status.EXECUTED, None) if source == "other_task" else (Status.FAILED, "cancelled")
    assert (result.status, result.error) == expected
    assert not probe.calls[0].root.parents[1].exists()
    assert gw.cancel_task("task_1") is False

@pytest.mark.parametrize("approved", [False, True])
@pytest.mark.parametrize("point", ["before", "decided", "snapshot"])
def test_d_cancel_before_launch_survives_dispatch(make, probe, monkeypatch, approved, point):
    gw = make(sandbox=probe)
    dispatch = d_dispatch(gw, approved)
    signal = threading.Event()
    append = gw._append
    take = snap.take_snapshot
    copies = []

    def after_decision(kind, data):
        append(kind, data)
        if kind == "decided":
            signal.set()

    def after_copy(*args, **kwargs):
        copies.append(True)
        base = take(*args, **kwargs)
        if point == "snapshot":
            signal.set()
        return base

    monkeypatch.setattr(snap, "take_snapshot", after_copy)
    if point == "before":
        signal.set()
    elif point == "decided":
        monkeypatch.setattr(gw, "_append", after_decision)
    result = dispatch(cancel=signal)
    assert len(copies) == (1 if point == "snapshot" else 0)
    assert signal.is_set() and not probe.calls
    assert (result.status, result.error) == (Status.FAILED, "cancelled")
    assert gw.cancel_task("task_1") is False

@pytest.mark.parametrize("approved", [False, True])
def test_d_late_timer_cannot_cancel_next_turn_of_same_task(make, probe, approved):
    gw = make(sandbox=probe)
    old = threading.Event()
    current = threading.Event()
    assert d_dispatch(gw, False)(cancel=old).status is Status.EXECUTED

    def late(cancel):
        old.set()
        assert cancel is current and not cancel.is_set()

    probe.hook = late
    assert d_dispatch(gw, approved)(cancel=current).status is Status.EXECUTED
    assert [call.cancel for call in probe.calls] == [old, current]

# ---------- #H: đọc tiếp theo ký tự, băm toàn bộ byte của tệp ----------

H_PATH = "workspace/src/a.py"

def h_read(path=H_PATH, **options):
    return AgentAction(action="fs.read", args={"path": path, **options})

@pytest.mark.parametrize("text, options", [
    ("", {}),
    ("a\r\nb", {}),
    ("a🌱é", {"offset": 0}),
    ("a🌱é", {"offset": 2}),
    ("e\u0301漢", {"offset": 1}),
    ("🌱à", {"offset": 2}),
    ("α" * 25000, {"offset": 1}),
])
def test_h_gateway_returns_the_whole_suffix_and_file_metadata(gw, ws, events, text, options):
    raw = text.encode("utf-8")
    (ws / H_PATH).write_bytes(raw)
    result = gw.execute(ctx(), h_read(**options))
    start = options.get("offset", 0)
    assert result.status is Status.EXECUTED
    assert result.data == text[start:]
    digest = hashlib.sha256(raw).hexdigest()
    assert result.meta == {"offset": start, "total_chars": len(text), "sha256": digest}
    assert (result.trust, result.taints) == ("untrusted_data", False)
    entry, = events("executed")
    assert (entry["data"]["length"], entry["data"]["sha256"]) == (len(raw), digest)

@pytest.mark.parametrize("options", [{}, {"offset": 1}, {"offset": 3}])
def test_h_matching_digest_covers_bytes_before_and_after_offset(gw, ws, options):
    text = "🌱éZ"
    raw = text.encode()
    (ws / H_PATH).write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    result = gw.execute(ctx(), h_read(sha256=digest, **options))
    offset = options.get("offset", 0)
    assert result.status is Status.EXECUTED
    assert result.data == text[offset:]
    assert result.meta == {"offset": offset, "total_chars": 3, "sha256": digest}

@pytest.mark.parametrize("options, error", [
    ({"offset": 4}, "bad_offset"),
    ({"offset": 10**60}, "bad_offset"),
    ({"sha256": "0" * 64}, "changed"),
    ({"offset": 3, "sha256": "0" * 64}, "changed"),
    ({"offset": 4, "sha256": "0" * 64}, "changed"),
])
def test_h_invalid_cursor_returns_neither_content_nor_metadata(gw, events, options, error):
    result = gw.execute(ctx(), h_read(**options))
    assert (result.status, result.error) == (Status.FAILED, error)
    assert (result.data, result.meta, result.taints) == (None, None, False)
    assert events("executed") == []
    failure, = events("failed")
    assert failure["data"]["error"] == error and "sha256" not in failure["data"]

@pytest.mark.parametrize("raw, error", [
    (b"abcdef", "too_large"),
    ("🌱é".encode(), "too_large"),
    (b"\xffabc", "bad_encoding"),
    (b"abc\xff", "bad_encoding"),
])
def test_h_file_checks_precede_offset_and_digest(make, ws, raw, error):
    (ws / H_PATH).write_bytes(raw)
    result = make(max_read_bytes=5).execute(ctx(), h_read(offset=99, sha256="0" * 64))
    assert (result.status, result.error) == (Status.FAILED, error)
    assert result.data is None and result.meta is None

@pytest.mark.parametrize("offset", [0, 1, 3])
def test_h_each_successful_doc_read_taints_even_at_eof(make, ws, offset):
    (ws / "docs/page").write_text("a漢b", encoding="utf-8")
    result = taint_gateway(make).execute(ctx(), h_read("docs/page", offset=offset))
    assert result.status is Status.EXECUTED and result.taints
    assert result.trust == "untrusted_data" and result.data == "a漢b"[offset:]

@pytest.mark.parametrize("field, replacement", [("offset", 2), ("sha256", "0" * 64)])
def test_h_approval_binds_cursor_and_digest(make, field, replacement):
    gw = make(policy=make_policy(approval=("fs.read",)))
    args = {"offset": 1, "sha256": hashlib.sha256(b"old").hexdigest()}
    action = h_read(**args)
    pending = gw.execute(ctx(), action)
    assert pending.status is Status.PENDING and pending.meta is None
    gw.approve(pending.action_id, "owner")
    changed = h_read(**{**args, field: replacement})
    refused = gw.resume(pending.action_id, ctx(), changed)
    assert (refused.status, refused.error) == (Status.DENIED, "not_approved")
    result = gw.resume(pending.action_id, ctx(), action)
    assert result.status is Status.EXECUTED and result.data == "ld"
    assert result.meta == {**args, "total_chars": 3}

@pytest.mark.parametrize("action, status", [
    (write(H_PATH), Status.EXECUTED),
    (c2_command(), Status.STUBBED),
    (read("workspace/src/missing"), Status.FAILED),
])
def test_h_other_results_have_no_read_metadata(gw, action, status):
    result = gw.execute(ctx(), action)
    assert result.status is status
    assert result.meta is None
