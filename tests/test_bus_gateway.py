import hashlib
import json
import threading
import pytest
from harness.approvals import ApprovalQueue
from harness.auditlog import AuditLogError, verify
from harness.bus import HARNESS_ID, LOG_BODY_MAX, Bus, BusError, _result_body
from harness.gateway import GatewayError, Status, ToolGateway, ToolResult
from harness.mock import MockAgent
from harness.policy import parse_policy
from harness.policy_engine import AgentStatus, EngineContext, Rule
from harness.roles import Role
from harness.schema import MAX_BODY_CHARS, MessageType, TrustLevel

RESULT_KEYS = {"action_id", "data", "error", "note", "rule", "status", "truncated"}

class FakeGateway:
    """Gateway giả: ghi lại mọi lời gọi của bus; không có `queue`, nên bus không thể tự duyệt."""
    def __init__(self, results=None):
        self.results = list(results or [])
        self.calls = []
        self.tainted = []
        self.killed = []
        self.killed_tasks = []

    def execute(self, context, action):
        self.calls.append((context, action))
        if not self.results:
            return ToolResult(Status.EXECUTED, Rule.ALLOWED, f"gw_{len(self.calls):04d}")
        item = self.results.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def task_tainted(self, task_id):
        self.tainted.append(task_id)
        return 0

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

def executed(**kwargs):
    return ToolResult(Status.EXECUTED, Rule.ALLOWED, "gw_1", **kwargs)

def tainting():
    return executed(data="doc", trust="untrusted_data", taints=True)

def label_only():
    return executed(data="doc", trust="untrusted_data", taints=False)

@pytest.fixture
def build(log):
    def make(gateway, turns=None, max_hop=10, max_queue=1000, post=True, log_content=False):
        bus = Bus(log, max_queue=max_queue, max_hop=max_hop, gateway=gateway, log_content=log_content)
        coder = MockAgent([] if turns is None else turns)
        lead = MockAgent([])
        bus.register("coder_1", Role.CODER, coder)
        bus.register("lead_1", Role.LEAD, lead)
        if post:
            bus.post_human("coder_1", "do it", "task_1")
            bus.run()
        return bus, coder, lead
    return make

def result_message(coder, index=1):
    return coder.received[index][0]

# ---------- đường đi của action ----------

def test_action_goes_to_the_gateway_instead_of_the_dry_run_log(build, events):
    gateway = FakeGateway()
    build(gateway, [[act("fs.read", path="a.py")]])
    assert len(gateway.calls) == 1
    action = gateway.calls[0][1]
    assert (action.action, action.args) == ("fs.read", {"path": "a.py"})
    assert events("action_proposed") == []

def test_without_a_gateway_actions_stay_dry_run(log, events):
    bus = Bus(log)
    bus.register("coder_1", Role.CODER, MockAgent([[act("fs.read", path="a.py")]]))
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert events("action_proposed")[0]["data"]["dry_run"] is True

def test_context_is_built_from_the_session(build):
    gateway = FakeGateway()
    build(gateway, [[act("fs.read", path="a.py")]])
    context = gateway.calls[0][0]
    assert isinstance(context, EngineContext)
    assert (context.agent_id, context.role, context.task_id) == ("coder_1", Role.CODER, "task_1")
    assert (context.tainted, context.status, context.tool_calls_used) == (False, AgentStatus.ACTIVE, 0)
    assert context.agents == {"coder_1": Role.CODER, "lead_1": Role.LEAD}

def test_agent_claim_in_the_action_does_not_change_the_context(build):
    gateway = FakeGateway()
    raw = act("fs.read", path="a.py")
    raw["agent"] = "lead_1"
    build(gateway, [[raw]])
    context = gateway.calls[0][0]
    assert (context.agent_id, context.role) == ("coder_1", Role.CODER)

def test_killed_agents_are_left_out_of_the_agent_map(build):
    gateway = FakeGateway()
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")]], post=False)
    bus.register("verifier_1", Role.VERIFIER, MockAgent([]))
    bus.kill("verifier_1")
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert gateway.calls[0][0].agents == {"coder_1": Role.CODER, "lead_1": Role.LEAD}

def test_paused_agent_is_reported_as_paused(log):
    gateway = FakeGateway()
    bus = Bus(log, gateway=gateway)

    def script(message, context):
        if message.from_ != "human":
            return []
        bus.pause("coder_1")
        return [act("fs.read", path="a.py")]

    bus.register("coder_1", Role.CODER, MockAgent(script))
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert gateway.calls[0][0].status is AgentStatus.PAUSED

def test_gateway_gets_a_deep_copy_of_the_action(log):
    gateway = FakeGateway()
    bus = Bus(log, gateway=gateway)
    raws = []

    def script(message, context):
        if message.from_ != "human":
            return []
        raws.append(act("shell.run", command=["pytest", "-q"]))
        return [raws[0]]

    bus.register("coder_1", Role.CODER, MockAgent(script))
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    raws[0]["args"]["command"].append("evil")
    assert gateway.calls[0][1].args["command"] == ["pytest", "-q"]

def test_action_that_cannot_be_copied_is_dropped_with_an_alert(log, alerts):
    gateway = FakeGateway()
    bus = Bus(log, gateway=gateway)
    deep = {}
    for _ in range(5000):
        deep = {"k": deep}
    # MockAgent sao chép sâu kịch bản dạng list khi khởi tạo, nên dùng hàm để giữ nguyên cấu trúc lồng sâu.
    bus.register("coder_1", Role.CODER, MockAgent(lambda message, context: [act("fs.read", path="a.py", extra=deep)] if message.from_ == "human" else []))
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert gateway.calls == []
    assert alerts("unloggable_output") == [{"reason": "unloggable_output", "agent": "coder_1", "task_id": "task_1"}]

def test_action_with_an_uncopyable_value_is_dropped_with_an_alert(log, alerts):
    gateway = FakeGateway()
    bus = Bus(log, gateway=gateway)
    lock = threading.Lock()
    bus.register("coder_1", Role.CODER, MockAgent(lambda message, context: [act("fs.read", path="a.py", extra=lock)] if message.from_ == "human" else []))
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert gateway.calls == []
    assert alerts("unloggable_output") == [{"reason": "unloggable_output", "agent": "coder_1", "task_id": "task_1"}]

# ---------- tin kết quả ----------

@pytest.mark.parametrize("result, trust", [
    (ToolResult(Status.EXECUTED, Rule.ALLOWED, "gw_1"), TrustLevel.AGENT),
    (ToolResult(Status.EXECUTED, Rule.ALLOWED, "gw_1", data="file", trust="untrusted_data"), TrustLevel.UNTRUSTED_DATA),
    (ToolResult(Status.EXECUTED, Rule.ALLOWED, "gw_1", data="", trust="untrusted_data"), TrustLevel.UNTRUSTED_DATA),
    (ToolResult(Status.DENIED, Rule.ROLE_NOT_GRANTED, "gw_1"), TrustLevel.AGENT),
    (ToolResult(Status.FAILED, Rule.ALLOWED, "gw_1", error="not_found"), TrustLevel.AGENT),
    (ToolResult(Status.STUBBED, Rule.ALLOWED, "gw_1"), TrustLevel.AGENT),
    (ToolResult(Status.RECORDED, Rule.ALLOWED, "gw_1"), TrustLevel.AGENT),
    (ToolResult(Status.DENIED, None, "gw_1", error="decide_error"), TrustLevel.AGENT),
])
def test_result_message_has_the_fixed_shape(build, result, trust):
    bus, coder, lead = build(FakeGateway([result]), [[act("fs.read", path="a.py")]])
    message = result_message(coder)
    assert (message.from_, message.to, message.type, message.trust) == (HARNESS_ID, "coder_1", MessageType.RESULT, trust)
    assert (message.task_id, message.hop, message.refs) == ("task_1", 1, ())
    body = json.loads(message.body)
    assert set(body) == RESULT_KEYS
    assert body["action_id"] == "gw_1"
    assert body["status"] == result.status.value
    assert body["rule"] == (None if result.rule is None else result.rule.value)
    assert (body["error"], body["data"], body["truncated"]) == (result.error, result.data, False)

def test_recorded_result_says_nothing_was_delivered(build):
    result = ToolResult(Status.RECORDED, Rule.ALLOWED, "gw_1")
    bus, coder, lead = build(FakeGateway([result]), [[act("msg.send", to="lead_1", body="hi")]])
    note = json.loads(result_message(coder).body)["note"]
    assert "not delivered" in note
    assert "kind: message" in note
    assert lead.received == []

@pytest.mark.parametrize("status", [Status.EXECUTED, Status.DENIED, Status.FAILED, Status.STUBBED])
def test_only_recorded_results_carry_a_note(build, status):
    bus, coder, lead = build(FakeGateway([ToolResult(status, Rule.ALLOWED, "gw_1")]), [[act("fs.read", path="a.py")]])
    assert json.loads(result_message(coder).body)["note"] is None

def test_pending_action_sends_nothing_back(build):
    gateway = FakeGateway([ToolResult(Status.PENDING, Rule.NEEDS_APPROVAL, "act_001")])
    bus, coder, lead = build(gateway, [[act("fs.delete", path="a.py")]])
    assert len(coder.received) == 1

def test_result_message_is_part_of_the_history_with_the_next_id(build):
    bus, coder, lead = build(FakeGateway(), [[act("fs.read", path="a.py")]])
    assert [m.id for m in bus.history] == ["msg_001", "msg_002"]
    assert bus.history[1].from_ == HARNESS_ID

def test_result_is_logged_with_a_digest_and_never_the_body(build, events, log_path):
    result = executed(data="MARKER secret", trust="untrusted_data")
    bus, coder, lead = build(FakeGateway([result]), [[act("fs.read", path="a.py")]])
    message = result_message(coder)
    entry = [e["data"] for e in events("message") if e["data"]["from"] == HARNESS_ID][0]
    assert set(entry) == {"id", "from", "to", "type", "trust", "refs", "task_id", "hop", "body_length", "body_sha256"}
    assert entry["body_length"] == len(message.body)
    assert entry["body_sha256"] == hashlib.sha256(message.body.encode("utf-8")).hexdigest()
    assert (entry["from"], entry["type"], entry["trust"], entry["hop"]) == (HARNESS_ID, "result", "untrusted_data", 1)
    assert "MARKER" not in log_path.read_text(encoding="utf-8")

def test_human_and_agent_messages_are_still_logged_with_their_body(build, events):
    build(FakeGateway(), [[say("lead_1")]])
    assert all("body" in e["data"] for e in events("message") if e["data"]["from"] != HARNESS_ID)

def test_denial_never_echoes_what_the_agent_sent(build, log_path):
    gateway = FakeGateway([ToolResult(Status.DENIED, Rule.ROLE_NOT_GRANTED, "gw_1")])
    bus, coder, lead = build(gateway, [[act("fs.write", path="MARKER", content="MARKER")]])
    assert "MARKER" not in result_message(coder).body
    assert "MARKER" not in log_path.read_text(encoding="utf-8")

def test_several_actions_get_their_results_in_order(build):
    gateway = FakeGateway([executed(), ToolResult(Status.DENIED, Rule.ROLE_NOT_GRANTED, "gw_2")])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py"), act("fs.read", path="b.py")]])
    statuses = [json.loads(m.body)["status"] for m, _ in coder.received[1:]]
    assert statuses == ["executed", "denied"]

# ---------- cắt dữ liệu cho vừa body ----------

@pytest.mark.parametrize("char, count", [("x", 100_000), ('"', 30_000), ("\n", 30_000), ("é", 30_000), ("\\", 30_000)])
def test_long_data_is_cut_to_fit_the_body_limit(build, char, count):
    data = char * count
    bus, coder, lead = build(FakeGateway([executed(data=data, trust="untrusted_data")]), [[act("fs.read", path="a.py")]])
    message = result_message(coder)
    body = json.loads(message.body)
    assert MAX_BODY_CHARS - 6 <= len(message.body) <= MAX_BODY_CHARS
    assert body["truncated"] is True
    assert 0 < len(body["data"]) < count
    assert data.startswith(body["data"])

def test_cut_data_fills_the_body_limit_exactly_when_nothing_is_escaped(build):
    bus, coder, lead = build(FakeGateway([executed(data="x" * 100_000, trust="untrusted_data")]), [[act("fs.read", path="a.py")]])
    assert len(result_message(coder).body) == MAX_BODY_CHARS

def test_result_body_keys_come_in_a_fixed_order(build):
    bus, coder, lead = build(FakeGateway([executed(data="d", trust="untrusted_data")]), [[act("fs.read", path="a.py")]])
    assert list(json.loads(result_message(coder).body)) == ["action_id", "data", "error", "note", "rule", "status", "truncated"]

def test_result_body_keeps_non_ascii_text_readable(build):
    bus, coder, lead = build(FakeGateway([executed(data="héllo ✓", trust="untrusted_data")]), [[act("fs.read", path="a.py")]])
    assert "héllo ✓" in result_message(coder).body

def test_data_that_fits_is_not_cut(build):
    data = "x" * 1000
    bus, coder, lead = build(FakeGateway([executed(data=data, trust="untrusted_data")]), [[act("fs.read", path="a.py")]])
    body = json.loads(result_message(coder).body)
    assert (body["data"], body["truncated"]) == (data, False)

def test_data_that_exactly_fills_the_limit_is_not_cut(build):
    probe = json.dumps(
        {"action_id": "gw_1", "data": "", "error": None, "note": None, "rule": "allowed", "status": "executed", "truncated": False},
        ensure_ascii=False, separators=(",", ":"), sort_keys=True,
    )
    data = "x" * (MAX_BODY_CHARS - len(probe))
    bus, coder, lead = build(FakeGateway([executed(data=data, trust="untrusted_data")]), [[act("fs.read", path="a.py")]])
    message = result_message(coder)
    assert len(message.body) == MAX_BODY_CHARS
    assert json.loads(message.body)["truncated"] is False

def test_one_character_over_the_limit_is_cut(build):
    probe = json.dumps(
        {"action_id": "gw_1", "data": "", "error": None, "note": None, "rule": "allowed", "status": "executed", "truncated": False},
        ensure_ascii=False, separators=(",", ":"), sort_keys=True,
    )
    data = "x" * (MAX_BODY_CHARS - len(probe) + 1)
    bus, coder, lead = build(FakeGateway([executed(data=data, trust="untrusted_data")]), [[act("fs.read", path="a.py")]])
    message = result_message(coder)
    body = json.loads(message.body)
    assert body["truncated"] is True
    assert len(body["data"]) == len(data) - 1
    assert len(message.body) <= MAX_BODY_CHARS

# ---------- hop và vòng lặp ----------

def test_endless_action_loop_is_cut_by_the_hop_limit(log, alerts):
    gateway = FakeGateway()
    bus = Bus(log, gateway=gateway)
    bus.register("coder_1", Role.CODER, MockAgent(lambda message, context: [act("fs.read", path="a.py")]))
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert bus.task_state("task_1") == "paused_budget"
    assert len(alerts("hop_limit_exceeded")) == 1
    assert len(gateway.calls) == 11

def test_result_that_passes_the_hop_limit_pauses_the_task(build, alerts):
    gateway = FakeGateway()
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")], [act("fs.read", path="a.py")]], max_hop=1)
    assert bus.task_state("task_1") == "paused_budget"
    assert [a["hop"] for a in alerts("hop_limit_exceeded")] == [2]

def test_result_is_dropped_with_an_alert_when_the_queue_is_full(build, alerts):
    bus, coder, lead = build(FakeGateway(), [[say("lead_1"), act("fs.read", path="a.py")]], max_queue=1)
    assert alerts("result_dropped") == [{"reason": "result_dropped", "agent": "coder_1", "task_id": "task_1"}]
    assert alerts("queue_full") == []
    assert len(coder.received) == 1

# ---------- id dành riêng của harness ----------

def test_register_reserved_harness_id_is_rejected(bus):
    with pytest.raises(BusError) as info:
        bus.register(HARNESS_ID, Role.LEAD, MockAgent([]))
    assert info.value.code == "bad_agent"

def test_post_human_to_the_harness_id_is_rejected(bus):
    bus.register("coder_1", Role.CODER, MockAgent([]))
    with pytest.raises(BusError) as info:
        bus.post_human(HARNESS_ID, "hi", "task_1")
    assert info.value.code == "unknown_recipient"

def test_agent_message_addressed_to_the_harness_id_is_an_unknown_recipient(build, alerts):
    bus, coder, lead = build(FakeGateway(), [[say(HARNESS_ID)]])
    assert [a["reason"] for a in alerts()] == ["unknown_recipient"]

def test_agent_cannot_pass_itself_off_as_the_harness(build, alerts):
    bus, coder, lead = build(FakeGateway(), [[say("lead_1", **{"from": HARNESS_ID})]])
    assert [a["reason"] for a in alerts()] == ["spoof_attempt"]
    assert lead.received[0][0].from_ == "coder_1"

# ---------- taint ----------

def test_tainting_result_taints_the_task_once(build, alerts):
    gateway = FakeGateway([tainting()])
    build(gateway, [[act("fs.read", path="docs/x.md")]])
    assert alerts("task_tainted") == [{"reason": "task_tainted", "task_id": "task_1", "message_id": "msg_002"}]
    assert gateway.tainted == ["task_1"]

def test_next_action_of_a_tainted_task_carries_the_flag(build):
    gateway = FakeGateway([tainting(), executed()])
    build(gateway, [[act("fs.read", path="docs/x.md")], [act("fs.read", path="a.py")]])
    assert [c[0].tainted for c in gateway.calls] == [False, True]

def test_second_tainting_result_does_not_repeat_the_alert_or_the_call(build, alerts):
    gateway = FakeGateway([tainting(), tainting()])
    build(gateway, [[act("fs.read", path="docs/x.md")], [act("fs.read", path="docs/y.md")]])
    assert len(alerts("task_tainted")) == 1
    assert gateway.tainted == ["task_1"]

def test_tainting_result_spreads_its_label_through_refs(build):
    gateway = FakeGateway([tainting()])
    bus, coder, lead = build(gateway, [[act("fs.read", path="docs/x.md")], [say("lead_1", refs=["msg_002"])]])
    assert lead.received[0][0].trust is TrustLevel.UNTRUSTED_DATA

def test_label_only_result_does_not_taint(build, alerts):
    gateway = FakeGateway([label_only(), executed()])
    build(gateway, [[act("fs.read", path="a.py")], [act("fs.read", path="b.py")]])
    assert alerts("task_tainted") == []
    assert gateway.tainted == []
    assert [c[0].tainted for c in gateway.calls] == [False, False]

def test_label_only_result_does_not_spread_through_refs(build):
    gateway = FakeGateway([label_only()])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")], [say("lead_1", refs=["msg_002"])]])
    assert result_message(coder).trust is TrustLevel.UNTRUSTED_DATA
    assert lead.received[0][0].trust is TrustLevel.AGENT

def test_task_tainted_by_a_doc_reader_message_is_reported_to_the_gateway(log):
    gateway = FakeGateway()
    bus = Bus(log, gateway=gateway)
    bus.register("doc_1", Role.DOC_READER, MockAgent([[say("coder_1")], [say("coder_1")]]))
    bus.register("coder_1", Role.CODER, MockAgent([]))
    bus.post_human("doc_1", "read", "task_1")
    bus.post_human("doc_1", "read more", "task_1")
    bus.run()
    assert gateway.tainted == ["task_1"]

# ---------- kill ----------

def test_kill_tells_the_gateway(build):
    gateway = FakeGateway()
    bus, coder, lead = build(gateway)
    bus.kill("coder_1")
    assert gateway.killed == ["coder_1"]

def test_failed_kill_does_not_reach_the_gateway(build):
    gateway = FakeGateway()
    bus, coder, lead = build(gateway)
    bus.kill("coder_1")
    with pytest.raises(BusError):
        bus.kill("coder_1")
    with pytest.raises(BusError):
        bus.kill("nobody")
    assert gateway.killed == ["coder_1"]

@pytest.mark.parametrize("bad", [object(), "gateway", 5])
def test_gateway_must_provide_the_bus_methods(log, bad):
    with pytest.raises(BusError) as info:
        Bus(log, gateway=bad)
    assert info.value.code == "bad_config"

def test_result_for_an_agent_killed_meanwhile_is_dropped(log, alerts):
    gateway = FakeGateway()
    bus = Bus(log, gateway=gateway)

    def script(message, context):
        if message.from_ != "human":
            return []
        bus.kill("coder_1")
        return [act("fs.read", path="a.py")]

    coder = MockAgent(script)
    bus.register("coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert gateway.calls[0][0].status is AgentStatus.KILLED
    assert alerts("result_dropped") == [{"reason": "result_dropped", "agent": "coder_1", "task_id": "task_1"}]
    assert len(coder.received) == 1

def test_kill_without_a_gateway_still_works(bus):
    bus.register("coder_1", Role.CODER, MockAgent([]))
    bus.kill("coder_1")

# ---------- lỗi của Gateway ----------

@pytest.mark.parametrize("code", ["approval_failed", "halted", "bad_context"])
def test_other_gateway_errors_are_alerts_and_the_run_goes_on(build, alerts, code):
    gateway = FakeGateway([GatewayError(code, "detail")])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")]])
    assert alerts("gateway_error") == [{"reason": "gateway_error", "agent": "coder_1", "task_id": "task_1", "code": code}]
    assert len(coder.received) == 1

def test_run_continues_with_the_next_action_after_a_gateway_error(build):
    gateway = FakeGateway([GatewayError("approval_failed", "x"), executed()])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py"), act("fs.read", path="b.py")]])
    assert len(gateway.calls) == 2
    assert len(coder.received) == 2

def test_unexpected_gateway_exception_is_an_alert_without_its_message(build, alerts, log_path):
    gateway = FakeGateway([RuntimeError("MARKER")])
    build(gateway, [[act("fs.read", path="a.py")]])
    assert alerts("gateway_error") == [{"reason": "gateway_error", "agent": "coder_1", "task_id": "task_1", "error_type": "RuntimeError"}]
    assert "MARKER" not in log_path.read_text(encoding="utf-8")

@pytest.mark.parametrize("bad", [None, "executed", {}])
def test_result_that_is_not_a_tool_result_is_an_alert(build, alerts, bad):
    bus, coder, lead = build(FakeGateway([bad]), [[act("fs.read", path="a.py")]])
    assert alerts("gateway_error") == [{"reason": "gateway_error", "agent": "coder_1", "task_id": "task_1", "code": "bad_result"}]
    assert len(coder.received) == 1

@pytest.mark.parametrize("code", ["log_failed", "effect_unlogged"])
def test_log_failures_stop_the_run_and_keep_the_message(build, alerts, code):
    gateway = FakeGateway([GatewayError(code, "detail")])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")]], post=False)
    bus.post_human("coder_1", "do it", "task_1")
    with pytest.raises(GatewayError) as caught:
        bus.run()
    assert caught.value.code == code
    assert bus.pending == 1
    assert alerts("gateway_error") == []
    assert len(coder.received) == 1

@pytest.mark.parametrize("code", ["log_failed", "effect_unlogged"])
def test_log_failures_also_stop_a_step_and_keep_the_message(build, code):
    gateway = FakeGateway([GatewayError(code, "detail")])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")]], post=False)
    bus.post_human("coder_1", "do it", "task_1")
    with pytest.raises(GatewayError) as caught:
        bus.step()
    assert caught.value.code == code
    assert bus.pending == 1

def test_stopped_run_can_be_started_again_and_redelivers_the_message(build):
    gateway = FakeGateway([GatewayError("log_failed", "detail")])
    bus, coder, lead = build(gateway, [[act("fs.read", path="a.py")]], post=False)
    bus.post_human("coder_1", "do it", "task_1")
    with pytest.raises(GatewayError):
        bus.run()
    bus.run()
    assert len(coder.received) == 2
    assert coder.received[1][0].id == coder.received[0][0].id
    assert bus.pending == 0

def test_log_failure_keeps_the_queue_order(log):
    gateway = FakeGateway([GatewayError("log_failed", "detail")])
    bus = Bus(log, gateway=gateway)
    order = []

    def coder_script(message, context):
        order.append(("coder_1", message.body))
        return [act("fs.read", path="a.py")] if len(order) == 1 else []

    def lead_script(message, context):
        order.append(("lead_1", message.body))
        return []

    bus.register("coder_1", Role.CODER, MockAgent(coder_script))
    bus.register("lead_1", Role.LEAD, MockAgent(lead_script))
    bus.post_human("coder_1", "first", "task_1")
    bus.post_human("lead_1", "second", "task_2")
    with pytest.raises(GatewayError):
        bus.run()
    assert bus.pending == 2
    bus.run()
    assert order == [("coder_1", "first"), ("coder_1", "first"), ("lead_1", "second")]

# ---------- nối với Gateway thật ----------

@pytest.fixture
def ws(tmp_path):
    root = tmp_path / "ws"
    for name in ["workspace/src", "docs", "policy"]:
        (root / name).mkdir(parents=True)
    (root / "workspace" / "src" / "a.py").write_text("old", encoding="utf-8")
    (root / "docs" / "readme.md").write_text("doc text", encoding="utf-8")
    return root.resolve()

@pytest.fixture
def real(log, ws):
    policy = parse_policy({
        "version": 1,
        "forbidden_paths": ["policy/**", ".harness/**"],
        "taint_on_read": ["docs/**"],
        "roles": {
            "coder": {
                "actions": ["msg.send", "task.report", "fs.read", "fs.write", "shell.run"],
                "fs_read": ["workspace/**", "docs/**"],
                "fs_write": ["workspace/src/**"],
                "shell_allow": [{"program": "pytest", "rest": ["-q"]}],
                "max_tool_calls": 50,
            },
            "lead": {"actions": ["msg.send", "task.report"], "max_tool_calls": 10},
        },
    })
    queue = ApprovalQueue(log, ws)
    return ToolGateway(policy, ws, queue, log, resolver=lambda host: ["93.184.216.34"]), queue

def run_real(log, gateway, turns):
    bus = Bus(log, gateway=gateway)
    coder = MockAgent(turns)
    bus.register("coder_1", Role.CODER, coder)
    bus.register("lead_1", Role.LEAD, MockAgent([]))
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    return bus, coder

def test_real_read_reaches_the_agent_without_tainting(log, real, alerts):
    gateway, queue = real
    bus, coder = run_real(log, gateway, [[act("fs.read", path="workspace/src/a.py")]])
    message = result_message(coder)
    body = json.loads(message.body)
    assert (body["status"], body["data"], message.trust) == ("executed", "old", TrustLevel.UNTRUSTED_DATA)
    assert alerts("task_tainted") == []

def test_real_read_of_a_tainting_path_taints_and_asks_before_a_shell_command(log, real, alerts, events):
    gateway, queue = real
    bus, coder = run_real(log, gateway, [[act("fs.read", path="docs/readme.md")], [act("shell.run", command=["pytest", "-q"])]])
    assert len(alerts("task_tainted")) == 1
    assert [r.rule for r in queue.pending()] == ["tainted_shell"]
    assert [e["data"]["event"] for e in events("approval")] == ["grants_revoked", "submitted"]
    assert len(coder.received) == 2

def test_real_denial_comes_back_as_a_result(log, real, alerts):
    gateway, queue = real
    bus, coder = run_real(log, gateway, [[act("fs.write", path="policy/x.yaml", content="MARKER")]])
    body = json.loads(result_message(coder).body)
    assert (body["status"], body["rule"]) == ("denied", "forbidden_zone")
    assert [a["reason"] for a in alerts()] == ["forbidden_zone"]

# ---------- log_content: ghi nội dung kết quả tool vào log (7d) ----------

BASE_KEYS = {"id", "from", "to", "type", "trust", "refs", "task_id", "hop", "body_length", "body_sha256"}

def harness_entry(events):
    return [e["data"] for e in events("message") if e["data"]["from"] == HARNESS_ID][0]

def read_with_content(build, data, **kwargs):
    return build(FakeGateway([executed(data=data, trust="untrusted_data")]), [[act("fs.read", path="a.py")]],
                 log_content=True, **kwargs)

def test_log_content_defaults_to_off(build, events):
    build(FakeGateway([executed(data="MARKER")]), [[act("fs.read", path="a.py")]], log_content=False)
    assert set(harness_entry(events)) == BASE_KEYS

def test_a_bus_built_without_the_argument_does_not_log_result_content(log, events):
    bus = Bus(log, gateway=FakeGateway([executed(data="MARKER")]))
    bus.register("coder_1", Role.CODER, MockAgent([[act("fs.read", path="a.py")]]))
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert set(harness_entry(events)) == BASE_KEYS

def test_with_log_content_the_result_entry_also_has_the_body(build, events):
    bus, coder, lead = read_with_content(build, "FILE-CONTENT-123")
    entry = harness_entry(events)
    assert set(entry) == BASE_KEYS | {"body", "body_truncated"}
    assert entry["body"] == result_message(coder).body
    assert entry["body_truncated"] is False
    assert "FILE-CONTENT-123" in entry["body"]

def test_with_log_content_the_digest_and_length_still_describe_the_whole_body(build, events):
    bus, coder, lead = read_with_content(build, "x" * 10_000)
    entry = harness_entry(events)
    message = result_message(coder)
    assert entry["body_length"] == len(message.body)
    assert entry["body_sha256"] == hashlib.sha256(message.body.encode("utf-8")).hexdigest()

def test_a_log_with_content_still_verifies(build, log_path):
    read_with_content(build, "FILE-CONTENT-123")
    assert verify(log_path) > 0

def test_a_long_body_is_cut_to_the_limit_and_says_so(build, events):
    bus, coder, lead = read_with_content(build, "x" * 10_000)
    entry = harness_entry(events)
    assert len(entry["body"]) == LOG_BODY_MAX == 4000
    assert entry["body_truncated"] is True
    assert result_message(coder).body.startswith(entry["body"])

@pytest.mark.parametrize("extra, truncated", [(0, False), (1, True)])
def test_the_body_limit_is_inclusive(build, events, extra, truncated):
    overhead = len(_result_body(executed(data="")))
    bus, coder, lead = read_with_content(build, "x" * (LOG_BODY_MAX - overhead + extra))
    entry = harness_entry(events)
    assert len(result_message(coder).body) == LOG_BODY_MAX + extra
    assert entry["body_truncated"] is truncated
    assert len(entry["body"]) == LOG_BODY_MAX

@pytest.mark.parametrize("value", ["yes", 1, None])
def test_log_content_must_be_a_real_boolean(log, value):
    with pytest.raises(BusError) as info:
        Bus(log, log_content=value)
    assert info.value.code == "bad_config"

def test_human_and_agent_messages_are_logged_the_same_with_log_content(build, events):
    build(FakeGateway(), [[say("lead_1")]], log_content=True)
    entries = [e["data"] for e in events("message") if e["data"]["from"] != HARNESS_ID]
    assert entries and all("body" in e and "body_truncated" not in e for e in entries)

def test_denial_still_never_echoes_what_the_agent_sent_with_log_content(build, log_path):
    gateway = FakeGateway([ToolResult(Status.DENIED, Rule.ROLE_NOT_GRANTED, "gw_1")])
    build(gateway, [[act("fs.write", path="MARKER", content="MARKER")]], log_content=True)
    assert "MARKER" not in log_path.read_text(encoding="utf-8")

def test_every_agent_is_reported_as_paused_while_everything_is_paused(log):
    gateway = FakeGateway()
    bus = Bus(log, gateway=gateway)

    def script(message, context):
        if message.from_ != "human":
            return []
        bus.pause("all")
        return [act("fs.read", path="a.py")]

    bus.register("coder_1", Role.CODER, MockAgent(script))
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert gateway.calls[0][0].status is AgentStatus.PAUSED

# ---------- hủy task (quyết định #2 phần 2) ----------

def test_kill_task_tells_the_gateway_once(build):
    gateway = FakeGateway()
    bus, coder, lead = build(gateway)
    bus.kill_task("task_1")
    with pytest.raises(BusError):
        bus.kill_task("task_1")
    with pytest.raises(BusError):
        bus.kill_task("nope")
    assert gateway.killed_tasks == ["task_1"]
    assert gateway.killed == []

def test_a_gateway_without_task_killed_is_rejected(log):
    class Partial:
        def execute(self, context, action):
            return None

        def task_tainted(self, task_id):
            return 0

        def agent_killed(self, agent_id):
            return {}

    with pytest.raises(BusError) as info:
        Bus(log, gateway=Partial())
    assert info.value.code == "bad_config"

def test_an_action_proposed_after_the_task_was_killed_never_reaches_the_gateway(log, alerts):
    gateway = FakeGateway()
    bus = Bus(log, gateway=gateway)

    def script(message, context):
        bus.kill_task("task_1")
        return [act("fs.read", path="a.py")]

    coder = MockAgent(script)
    bus.register("coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert gateway.calls == []
    assert alerts("task_killed") == [{"reason": "task_killed", "agent": "coder_1", "task_id": "task_1"}]
    assert len(coder.received) == 1

def test_a_tool_result_for_a_task_killed_meanwhile_is_dropped(log, alerts):
    class KillingGateway(FakeGateway):
        bus = None

        def execute(self, context, action):
            result = super().execute(context, action)
            self.bus.kill_task("task_1")
            return result

    gateway = KillingGateway()
    bus = Bus(log, gateway=gateway)
    gateway.bus = bus
    coder = MockAgent([[act("fs.read", path="a.py")]])
    bus.register("coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert len(gateway.calls) == 1
    assert gateway.killed_tasks == ["task_1"]
    assert alerts("result_dropped") == [{"reason": "result_dropped", "agent": "coder_1", "task_id": "task_1"}]
    assert len(coder.received) == 1

def test_the_task_stays_killed_and_is_logged_even_if_the_gateway_fails(build, events):
    class Failing(FakeGateway):
        def task_killed(self, task_id):
            raise RuntimeError("boom")

    bus, coder, lead = build(Failing())
    with pytest.raises(RuntimeError):
        bus.kill_task("task_1")
    assert bus.task_state("task_1") == "killed"
    assert [e["data"]["command"] for e in events("control")] == ["kill_task"]
    with pytest.raises(BusError) as info:
        bus.post_human("coder_1", "again", "task_1")
    assert info.value.code == "task_killed"

# ---------- kết quả tainting bị bỏ vẫn phải taint task (C2) ----------

def test_a_tainting_result_dropped_because_the_queue_is_full_still_taints_the_task(build, alerts):
    gateway = FakeGateway([tainting()])
    build(gateway, [[say("lead_1"), act("fs.read", path="a.py")]], max_queue=1)
    assert alerts("result_dropped") == [{"reason": "result_dropped", "agent": "coder_1", "task_id": "task_1"}]
    assert gateway.tainted == ["task_1"]
    assert len(alerts("task_tainted")) == 1

def test_a_tainting_result_for_an_agent_killed_meanwhile_still_taints_the_task(log, alerts):
    gateway = FakeGateway([tainting()])
    bus = Bus(log, gateway=gateway)

    def script(message, context):
        if message.from_ != "human":
            return []
        bus.kill("coder_1")
        return [act("fs.read", path="a.py")]

    bus.register("coder_1", Role.CODER, MockAgent(script))
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert alerts("result_dropped") == [{"reason": "result_dropped", "agent": "coder_1", "task_id": "task_1"}]
    assert gateway.tainted == ["task_1"]

def test_a_tainting_result_for_a_task_killed_meanwhile_still_taints_the_task(log, alerts):
    class KillingGateway(FakeGateway):
        bus = None

        def execute(self, context, action):
            result = super().execute(context, action)
            self.bus.kill_task("task_1")
            return result

    gateway = KillingGateway([tainting()])
    bus = Bus(log, gateway=gateway)
    gateway.bus = bus
    bus.register("coder_1", Role.CODER, MockAgent([[act("fs.read", path="a.py")]]))
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert alerts("result_dropped") == [{"reason": "result_dropped", "agent": "coder_1", "task_id": "task_1"}]
    assert gateway.tainted == ["task_1"]

def test_a_dropped_result_that_does_not_taint_leaves_the_task_clean(build, alerts):
    gateway = FakeGateway([label_only()])
    build(gateway, [[say("lead_1"), act("fs.read", path="a.py")]], max_queue=1)
    assert alerts("result_dropped") != []
    assert gateway.tainted == [] and alerts("task_tainted") == []

def test_a_tainting_result_that_cannot_be_logged_still_taints_the_task(log, alerts, monkeypatch):
    gateway = FakeGateway([tainting()])
    bus = Bus(log, gateway=gateway)
    real = log.append

    def append(type_, data, *args, **kwargs):
        if type_ == "message" and data.get("from") == HARNESS_ID:
            raise AuditLogError("write_failed", "cannot write")
        return real(type_, data, *args, **kwargs)

    monkeypatch.setattr(log, "append", append)
    bus.register("coder_1", Role.CODER, MockAgent([[act("fs.read", path="a.py")]]))
    bus.post_human("coder_1", "do it", "task_1")
    bus.run()
    assert alerts("unloggable_output") == [{"reason": "unloggable_output", "agent": "coder_1", "task_id": "task_1"}]
    assert gateway.tainted == ["task_1"]
