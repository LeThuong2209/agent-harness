import pytest
from harness.adapter import AgentAdapter
from harness.auditlog import verify
from harness.bus import Bus, BusError
from harness.mock import MockAgent
from harness.roles import Role
from harness.schema import MessageType, SchemaError, TrustLevel

def add(bus, agent_id, role, script=None):
    agent = MockAgent([] if script is None else script)
    bus.register(agent_id, role, agent)
    return agent

def say(to, **extra):
    raw = {"kind": "message", "to": to, "type": "task", "body": "hi"}
    raw.update(extra)
    return raw

class Recorder(AgentAdapter):
    def __init__(self):
        self.contexts = []

    def receive(self, message, context):
        self.contexts.append(context)
        return []

def add_recorder(bus, agent_id, role):
    agent = Recorder()
    bus.register(agent_id, role, agent)
    return agent

def peers_seen_by(bus, agent_id):
    bus.post_human(agent_id, "hi", task_id="task_1")
    bus.run()
    return bus._agents[agent_id].adapter.contexts[-1].peers

# ---------- peers trong context ----------

def test_a_coder_is_told_about_the_lead_and_the_doc_reader_and_nobody_else(bus):
    for agent_id, role in (("coder_1", Role.CODER), ("coder_2", Role.CODER), ("doc_1", Role.DOC_READER),
                           ("lead_1", Role.LEAD), ("verifier_1", Role.VERIFIER)):
        add_recorder(bus, agent_id, role)
    assert peers_seen_by(bus, "coder_1") == (("doc_1", Role.DOC_READER), ("lead_1", Role.LEAD))

def test_a_verifier_is_told_about_the_lead_only(bus):
    for agent_id, role in (("coder_1", Role.CODER), ("lead_1", Role.LEAD), ("verifier_1", Role.VERIFIER)):
        add_recorder(bus, agent_id, role)
    assert peers_seen_by(bus, "verifier_1") == (("lead_1", Role.LEAD),)

def test_peers_are_sorted_by_id_and_include_every_agent_of_an_allowed_role(bus):
    for agent_id, role in (("lead_1", Role.LEAD), ("coder_b", Role.CODER), ("coder_a", Role.CODER)):
        add_recorder(bus, agent_id, role)
    assert peers_seen_by(bus, "lead_1") == (("coder_a", Role.CODER), ("coder_b", Role.CODER))

def test_a_killed_agent_is_no_longer_a_peer(bus):
    for agent_id, role in (("coder_1", Role.CODER), ("doc_1", Role.DOC_READER), ("lead_1", Role.LEAD)):
        add_recorder(bus, agent_id, role)
    bus.kill("doc_1")
    assert peers_seen_by(bus, "coder_1") == (("lead_1", Role.LEAD),)

def test_an_agent_registered_later_shows_up_as_a_peer(bus):
    add_recorder(bus, "coder_1", Role.CODER)
    assert peers_seen_by(bus, "coder_1") == ()
    add_recorder(bus, "lead_1", Role.LEAD)
    assert peers_seen_by(bus, "coder_1") == (("lead_1", Role.LEAD),)

def test_an_agent_is_never_its_own_peer_even_if_its_role_may_message_itself(bus, monkeypatch):
    monkeypatch.setattr("harness.bus.can_send", lambda sender, receiver: True)
    add_recorder(bus, "coder_1", Role.CODER)
    add_recorder(bus, "coder_2", Role.CODER)
    assert peers_seen_by(bus, "coder_1") == (("coder_2", Role.CODER),)

def test_peers_follow_the_direction_of_the_send_table(bus, monkeypatch):
    monkeypatch.setattr("harness.bus.can_send", lambda sender, receiver: (sender, receiver) == (Role.CODER, Role.LEAD))
    add_recorder(bus, "coder_1", Role.CODER)
    add_recorder(bus, "lead_1", Role.LEAD)
    assert peers_seen_by(bus, "coder_1") == (("lead_1", Role.LEAD),)
    assert peers_seen_by(bus, "lead_1") == ()

# ---------- register ----------

def test_register_duplicate_id_is_rejected(bus):
    add(bus, "coder_1", Role.CODER)
    with pytest.raises(BusError) as info:
        add(bus, "coder_1", Role.LEAD)
    assert info.value.code == "duplicate_agent"

def test_register_reserved_human_id_is_rejected(bus):
    with pytest.raises(BusError) as info:
        add(bus, "human", Role.LEAD)
    assert info.value.code == "bad_agent"

@pytest.mark.parametrize("bad_id", ["", "   ", None, 5])
def test_register_bad_id_is_rejected(bus, bad_id):
    with pytest.raises(BusError) as info:
        add(bus, bad_id, Role.CODER)
    assert info.value.code == "bad_agent"

@pytest.mark.parametrize("bad_role", ["coder", None, 5])
def test_register_non_role_is_rejected(bus, bad_role):
    with pytest.raises(BusError) as info:
        add(bus, "coder_1", bad_role)
    assert info.value.code == "bad_agent"

def test_register_non_adapter_is_rejected(bus):
    with pytest.raises(BusError) as info:
        bus.register("coder_1", Role.CODER, object())
    assert info.value.code == "bad_agent"

# ---------- post_human ----------

def test_post_human_to_unknown_agent_is_rejected(bus):
    with pytest.raises(BusError) as info:
        bus.post_human("ghost", "hi", task_id="task_1")
    assert info.value.code == "unknown_recipient"
    assert bus.pending == 0

def test_post_human_creates_a_trusted_message_and_logs_it(bus, events):
    add(bus, "coder_1", Role.CODER)
    bus.post_human("coder_1", "do it", task_id="task_1")
    msg = bus.history[0]
    assert (msg.id, msg.from_, msg.to) == ("msg_001", "human", "coder_1")
    assert (msg.type, msg.trust, msg.hop) == (MessageType.TASK, TrustLevel.HUMAN, 0)
    assert msg.task_id == "task_1"
    assert bus.pending == 1
    logged = events("message")
    assert len(logged) == 1
    assert logged[0]["data"]["id"] == "msg_001"
    assert logged[0]["data"]["from"] == "human"

def test_message_ids_increase(bus):
    add(bus, "coder_1", Role.CODER)
    bus.post_human("coder_1", "a", task_id="task_1")
    bus.post_human("coder_1", "b", task_id="task_1")
    assert [m.id for m in bus.history] == ["msg_001", "msg_002"]

def test_post_human_bad_body_is_rejected_by_schema(bus):
    add(bus, "coder_1", Role.CODER)
    with pytest.raises(SchemaError):
        bus.post_human("coder_1", 5, task_id="task_1")
    assert bus.pending == 0

@pytest.mark.parametrize("task_id", ["", "  ", None, 5])
def test_post_human_bad_task_id_is_rejected(bus, task_id):
    add(bus, "coder_1", Role.CODER)
    with pytest.raises(BusError) as info:
        bus.post_human("coder_1", "hi", task_id=task_id)
    assert info.value.code == "bad_message"

def test_human_control_message_is_delivered(bus):
    coder = add(bus, "coder_1", Role.CODER)
    bus.post_human("coder_1", "stop", task_id="task_1", type_=MessageType.CONTROL)
    bus.run()
    assert coder.received[0][0].type == MessageType.CONTROL

def test_human_can_message_any_role(bus):
    verifier = add(bus, "verifier_1", Role.VERIFIER)
    bus.post_human("verifier_1", "check", task_id="task_1")
    bus.run()
    assert len(verifier.received) == 1

def test_queue_limit_is_enforced_for_human_posts(log):
    bus = Bus(log, max_queue=2)
    add(bus, "coder_1", Role.CODER)
    bus.post_human("coder_1", "a", task_id="task_1")
    bus.post_human("coder_1", "b", task_id="task_1")
    with pytest.raises(BusError) as info:
        bus.post_human("coder_1", "c", task_id="task_1")
    assert info.value.code == "queue_full"

# ---------- delivery and routing ----------

def test_adapter_gets_context_with_registered_role(bus):
    coder = add(bus, "coder_1", Role.CODER)
    bus.post_human("coder_1", "hi", task_id="task_7")
    bus.run()
    msg, ctx = coder.received[0]
    assert (ctx.agent_id, ctx.role, ctx.task_id, ctx.tainted) == ("coder_1", Role.CODER, "task_7", False)
    assert msg.id == "msg_001"

def test_agent_reply_is_routed_with_bus_assigned_fields(bus):
    add(bus, "lead_1", Role.LEAD, [[say("coder_1")]])
    coder = add(bus, "coder_1", Role.CODER)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    msg = coder.received[0][0]
    assert (msg.id, msg.from_, msg.to) == ("msg_002", "lead_1", "coder_1")
    assert (msg.trust, msg.hop, msg.task_id) == (TrustLevel.AGENT, 1, "task_1")

def test_hop_increases_along_the_chain(bus):
    add(bus, "lead_1", Role.LEAD, [[say("coder_1")]])
    add(bus, "coder_1", Role.CODER, [[say("lead_1", type="result")]])
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    assert [m.hop for m in bus.history] == [0, 1, 2]

def test_forbidden_route_is_blocked_and_logged(bus, alerts):
    add(bus, "coder_1", Role.CODER, [[say("verifier_1")]])
    verifier = add(bus, "verifier_1", Role.VERIFIER)
    bus.post_human("coder_1", "start", task_id="task_1")
    bus.run()
    assert verifier.received == []
    found = alerts("route_forbidden")
    assert len(found) == 1
    assert (found[0]["agent"], found[0]["from_role"], found[0]["to_role"]) == ("coder_1", "coder", "verifier")

def test_unknown_recipient_is_blocked_and_value_is_not_logged(bus, alerts, log_path):
    add(bus, "coder_1", Role.CODER, [[say("ghost-" + "x" * 50)]])
    bus.post_human("coder_1", "start", task_id="task_1")
    bus.run()
    assert len(alerts("unknown_recipient")) == 1
    assert "ghost-" not in log_path.read_text(encoding="utf-8")

def test_control_message_from_agent_is_dropped(bus, alerts):
    add(bus, "lead_1", Role.LEAD, [[say("coder_1", type="control")]])
    coder = add(bus, "coder_1", Role.CODER)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    assert coder.received == []
    assert len(alerts("control_from_agent")) == 1

def test_forged_from_is_overwritten_and_reported(bus, alerts):
    add(bus, "coder_1", Role.CODER, [[say("lead_1", **{"from": "lead_1"})]])
    lead = add(bus, "lead_1", Role.LEAD)
    bus.post_human("coder_1", "start", task_id="task_1")
    bus.run()
    assert lead.received[0][0].from_ == "coder_1"
    found = alerts("spoof_attempt")
    assert len(found) == 1
    assert found[0]["fields"] == ["from"]

def test_all_harness_owned_fields_are_overwritten(bus, alerts):
    forged = {"id": "msg_999", "from": "lead_1", "trust": "human", "task_id": "evil", "hop": 0}
    add(bus, "coder_1", Role.CODER, [[say("lead_1", **forged)]])
    lead = add(bus, "lead_1", Role.LEAD)
    bus.post_human("coder_1", "start", task_id="task_1")
    bus.run()
    msg = lead.received[0][0]
    assert (msg.id, msg.from_, msg.trust, msg.task_id, msg.hop) == ("msg_002", "coder_1", TrustLevel.AGENT, "task_1", 1)
    assert alerts("spoof_attempt")[0]["fields"] == ["from", "hop", "id", "task_id", "trust"]

def test_invalid_output_is_rejected_and_the_rest_is_processed(bus, alerts):
    add(bus, "lead_1", Role.LEAD, [[{"kind": "message"}, "junk", say("coder_1")]])
    coder = add(bus, "coder_1", Role.CODER)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    assert len(coder.received) == 1
    assert [a["reason"] for a in alerts("schema_rejected")] == ["schema_rejected", "schema_rejected"]

def test_alert_does_not_echo_agent_content(bus, log_path):
    add(bus, "lead_1", Role.LEAD, [[{"kind": "message", "evil-key-" + "z" * 50: 1}]])
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    assert "evil-key-" not in log_path.read_text(encoding="utf-8")

def test_adapter_exception_does_not_crash_the_bus(bus, alerts):
    def boom(message, context):
        raise RuntimeError("secret detail")

    add(bus, "lead_1", Role.LEAD, boom)
    coder = add(bus, "coder_1", Role.CODER)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.post_human("coder_1", "hi", task_id="task_1")
    bus.run()
    assert len(coder.received) == 1
    found = alerts("adapter_error")
    assert found[0]["agent"] == "lead_1"
    assert found[0]["error_type"] == "RuntimeError"

def test_adapter_exception_message_is_not_logged(bus, log_path):
    def boom(message, context):
        raise RuntimeError("secret detail")

    add(bus, "lead_1", Role.LEAD, boom)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    assert "secret detail" not in log_path.read_text(encoding="utf-8")

@pytest.mark.parametrize("output", [None, "text", {"kind": "message"}, 5, ("a",)])
def test_non_list_output_is_rejected(bus, alerts, output):
    add(bus, "lead_1", Role.LEAD, lambda m, c: output)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    assert len(alerts("bad_output")) == 1

def test_agent_queue_overflow_is_blocked(log, alerts):
    bus = Bus(log, max_queue=1)
    add(bus, "lead_1", Role.LEAD, [[say("coder_1"), say("coder_1")]])
    add(bus, "coder_1", Role.CODER)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    assert len(alerts("queue_full")) == 1
    assert len(bus.history) == 2

# ---------- actions (dry-run) ----------

def test_action_is_logged_as_dry_run_only(bus, events):
    action = {"kind": "action", "action": "fs.write", "args": {"path": "a.py"}}
    add(bus, "coder_1", Role.CODER, [[action]])
    bus.post_human("coder_1", "start", task_id="task_1")
    bus.run()
    logged = events("action_proposed")
    assert len(logged) == 1
    data = logged[0]["data"]
    assert (data["agent"], data["role"], data["action"]) == ("coder_1", "coder", "fs.write")
    assert data["args"] == {"path": "a.py"}
    assert data["dry_run"] is True
    assert data["executed"] is False
    assert bus.pending == 0
    assert len(bus.history) == 1

def test_action_args_secrets_are_redacted(bus, log_path):
    action = {"kind": "action", "action": "net.fetch", "args": {"api_key": "sk-123"}}
    add(bus, "coder_1", Role.CODER, [[action]])
    bus.post_human("coder_1", "start", task_id="task_1")
    bus.run()
    assert "sk-123" not in log_path.read_text(encoding="utf-8")

def test_unknown_action_is_rejected_with_its_code(bus, alerts, events):
    add(bus, "coder_1", Role.CODER, [[{"kind": "action", "action": "rm.everything"}]])
    bus.post_human("coder_1", "start", task_id="task_1")
    bus.run()
    assert len(alerts("unknown_action")) == 1
    assert events("action_proposed") == []

def test_agent_field_in_action_is_not_trusted(bus, events):
    action = {"kind": "action", "action": "fs.read", "agent": "lead_1"}
    add(bus, "coder_1", Role.CODER, [[action]])
    bus.post_human("coder_1", "start", task_id="task_1")
    bus.run()
    data = events("action_proposed")[0]["data"]
    assert data["agent"] == "coder_1"
    assert data["agent_claim_matches"] is False

def test_unloggable_action_args_do_not_crash_the_bus(bus, alerts):
    bad = {"kind": "action", "action": "fs.read", "args": {"x": object()}}
    add(bus, "lead_1", Role.LEAD, [[bad, say("coder_1")]])
    coder = add(bus, "coder_1", Role.CODER)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    assert len(alerts("unloggable_output")) == 1
    assert len(coder.received) == 1

# ---------- trust and taint ----------

def test_doc_reader_message_is_untrusted_and_taints_the_task(bus, alerts):
    add(bus, "doc_1", Role.DOC_READER, [[say("coder_1")]])
    coder = add(bus, "coder_1", Role.CODER)
    bus.post_human("doc_1", "read", task_id="task_1")
    bus.run()
    msg, ctx = coder.received[0]
    assert msg.trust == TrustLevel.UNTRUSTED_DATA
    assert ctx.tainted is True
    found = alerts("task_tainted")
    assert len(found) == 1
    assert found[0]["task_id"] == "task_1"

def test_taint_is_logged_once_per_task(bus, alerts):
    add(bus, "doc_1", Role.DOC_READER, [[say("coder_1"), say("coder_1")]])
    add(bus, "coder_1", Role.CODER)
    bus.post_human("doc_1", "read", task_id="task_1")
    bus.run()
    assert len(alerts("task_tainted")) == 1

def test_taint_is_per_task(bus):
    add(bus, "doc_1", Role.DOC_READER, [[say("coder_1")]])
    coder = add(bus, "coder_1", Role.CODER)
    bus.post_human("doc_1", "read", task_id="task_1")
    bus.post_human("coder_1", "other job", task_id="task_2")
    bus.run()
    flags = {m.task_id: c.tainted for m, c in coder.received}
    assert flags == {"task_2": False, "task_1": True}

def test_ref_to_untrusted_message_makes_message_untrusted(bus):
    add(bus, "doc_1", Role.DOC_READER, [[say("lead_1")]])

    def forward(message, context):
        if message.from_ == "doc_1":
            return [say("coder_1", refs=[message.id])]
        return []

    add(bus, "lead_1", Role.LEAD, forward)
    coder = add(bus, "coder_1", Role.CODER)
    bus.post_human("doc_1", "read", task_id="task_1")
    bus.run()
    msg = coder.received[0][0]
    assert msg.from_ == "lead_1"
    assert msg.trust == TrustLevel.UNTRUSTED_DATA

def test_ref_to_ordinary_or_unknown_message_stays_trusted(bus):
    add(bus, "lead_1", Role.LEAD, [[say("coder_1", refs=["msg_001", "msg_999"])]])
    coder = add(bus, "coder_1", Role.CODER)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    assert coder.received[0][0].trust == TrustLevel.AGENT

# ---------- run ----------

def test_run_on_empty_queue_does_nothing(bus):
    assert bus.run() == 0

def test_run_returns_number_of_deliveries(bus):
    add(bus, "lead_1", Role.LEAD, [[say("coder_1")]])
    add(bus, "coder_1", Role.CODER)
    bus.post_human("lead_1", "start", task_id="task_1")
    assert bus.run() == 2

def test_endless_ping_pong_is_stopped_by_max_steps(bus, alerts):
    add(bus, "lead_1", Role.LEAD, lambda m, c: [say("coder_1")])
    add(bus, "coder_1", Role.CODER, lambda m, c: [say("lead_1")])
    bus.post_human("lead_1", "start", task_id="task_1")
    assert bus.run(max_steps=10) == 10
    assert bus.pending == 1
    assert len(alerts("max_steps_reached")) == 1

# ---------- step ----------

def test_step_on_empty_queue_delivers_nothing_and_raises_no_alert(bus, alerts):
    assert bus.step() == 0
    assert alerts() == []

def test_step_delivers_exactly_one_message(bus):
    lead = add(bus, "lead_1", Role.LEAD, [[say("coder_1")]])
    coder = add(bus, "coder_1", Role.CODER)
    bus.post_human("lead_1", "start", task_id="task_1")
    assert bus.step() == 1
    assert len(lead.received) == 1
    assert coder.received == []
    assert bus.pending == 1
    assert bus.step() == 1
    assert len(coder.received) == 1
    assert bus.step() == 0

def test_step_raises_no_max_steps_alert_while_messages_remain(bus, alerts):
    add(bus, "lead_1", Role.LEAD, lambda m, c: [say("coder_1")])
    add(bus, "coder_1", Role.CODER, lambda m, c: [say("lead_1")])
    bus.post_human("lead_1", "start", task_id="task_1")
    for _ in range(5):
        assert bus.step() == 1
    assert bus.pending == 1
    assert alerts("max_steps_reached") == []

def test_step_skips_held_messages_and_delivers_the_next_one(bus):
    lead = add(bus, "lead_1", Role.LEAD)
    coder = add(bus, "coder_1", Role.CODER)
    bus.pause("lead_1")
    bus.post_human("lead_1", "held", task_id="task_1")
    bus.post_human("coder_1", "go", task_id="task_2")
    assert bus.step() == 1
    assert len(coder.received) == 1
    assert lead.received == []
    assert bus.held == 1

def test_step_returns_0_when_only_held_messages_remain(bus):
    add(bus, "lead_1", Role.LEAD)
    bus.pause("lead_1")
    bus.post_human("lead_1", "held", task_id="task_1")
    assert bus.step() == 0
    assert bus.held == 1

def test_log_chain_is_valid_after_a_run(bus, log_path):
    add(bus, "lead_1", Role.LEAD, [[say("coder_1"), {"kind": "bad"}]])
    add(bus, "coder_1", Role.CODER)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    assert verify(log_path) > 0

def test_every_message_has_a_log_entry(bus, events):
    add(bus, "lead_1", Role.LEAD, [[say("coder_1")]])
    add(bus, "coder_1", Role.CODER, [[say("lead_1")]])
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    logged_ids = [e["data"]["id"] for e in events("message")]
    assert logged_ids == [m.id for m in bus.history]

def test_history_is_read_only(bus):
    assert isinstance(bus.history, tuple)
