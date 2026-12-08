import pytest
from harness.auditlog import verify
from harness.bus import Bus, BusError
from harness.mock import MockAgent
from harness.roles import Role

def add(bus, agent_id, role, script=None):
    agent = MockAgent([] if script is None else script)
    bus.register(agent_id, role, agent)
    return agent

def say(to, **extra):
    raw = {"kind": "message", "to": to, "type": "task", "body": "hi"}
    raw.update(extra)
    return raw

def ping_pong(bus):
    lead = add(bus, "lead_1", Role.LEAD, lambda m, c: [say("coder_1")])
    coder = add(bus, "coder_1", Role.CODER, lambda m, c: [say("lead_1")])
    return lead, coder

# ---------- cấu hình ----------

@pytest.mark.parametrize("bad", [-1, None, "5", True, 1.5])
def test_bad_max_hop_is_rejected(log, bad):
    with pytest.raises(BusError) as info:
        Bus(log, max_hop=bad)
    assert info.value.code == "bad_config"

@pytest.mark.parametrize("bad", [0, -1, None, "5", True, 1.5])
def test_bad_max_queue_is_rejected(log, bad):
    with pytest.raises(BusError) as info:
        Bus(log, max_queue=bad)
    assert info.value.code == "bad_config"

# ---------- hop limit (threat model #6) ----------

def test_endless_conversation_is_cut_at_the_default_hop_limit(bus, alerts):
    ping_pong(bus)
    bus.post_human("lead_1", "start", task_id="task_1")
    assert bus.run() == 11
    assert [m.hop for m in bus.history] == list(range(12))
    assert bus.task_state("task_1") == "paused_budget"
    assert bus.held == 1
    assert alerts("max_steps_reached") == []

def test_hop_equal_to_limit_is_allowed_and_next_one_pauses(log, alerts):
    bus = Bus(log, max_hop=2)
    _, coder = ping_pong(bus)
    bus.post_human("lead_1", "start", task_id="task_1")
    assert bus.run() == 3
    assert [m.hop for m in bus.history] == [0, 1, 2, 3]
    assert [m.hop for m, _ in coder.received] == [1]
    found = alerts("hop_limit_exceeded")
    assert len(found) == 1
    assert (found[0]["task_id"], found[0]["hop"], found[0]["max_hop"]) == ("task_1", 3, 2)

def test_hop_limit_alert_is_logged_once(log, alerts):
    bus = Bus(log, max_hop=1)
    ping_pong(bus)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    bus.run()
    assert len(alerts("hop_limit_exceeded")) == 1

def test_hop_limit_only_pauses_its_own_task(log):
    bus = Bus(log, max_hop=1)
    ping_pong(bus)
    other = add(bus, "coder_2", Role.CODER)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.post_human("coder_2", "other job", task_id="task_2")
    bus.run()
    assert bus.task_state("task_1") == "paused_budget"
    assert bus.task_state("task_2") == "running"
    assert len(other.received) == 1

def test_human_post_to_paused_task_is_held(log):
    bus = Bus(log, max_hop=1)
    _, coder = ping_pong(bus)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    before = len(coder.received)
    bus.post_human("coder_1", "more", task_id="task_1")
    bus.run()
    assert len(coder.received) == before
    assert bus.held == 2

def test_resume_task_extends_the_budget_and_releases_held_messages(log, events):
    bus = Bus(log, max_hop=2)
    ping_pong(bus)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    bus.resume_task("task_1", extra_hops=2)
    assert bus.task_state("task_1") == "running"
    assert bus.held == 0
    bus.run()
    assert [m.hop for m in bus.history] == [0, 1, 2, 3, 4, 5]
    assert bus.task_state("task_1") == "paused_budget"
    command = [e["data"] for e in events("control")][0]
    assert (command["command"], command["task_id"], command["extra_hops"]) == ("resume_task", "task_1", 2)
    assert command["new_limit"] == 4

def test_resume_task_that_is_not_paused_is_rejected(bus):
    add(bus, "coder_1", Role.CODER)
    bus.post_human("coder_1", "hi", task_id="task_1")
    with pytest.raises(BusError) as info:
        bus.resume_task("task_1", extra_hops=1)
    assert info.value.code == "bad_state"

def test_resume_unknown_task_is_rejected(bus):
    with pytest.raises(BusError) as info:
        bus.resume_task("nope", extra_hops=1)
    assert info.value.code == "unknown_task"

@pytest.mark.parametrize("extra", [0, -1, True, "1", None, 1.5])
def test_resume_task_bad_extra_hops_is_rejected(log, extra):
    bus = Bus(log, max_hop=1)
    ping_pong(bus)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    with pytest.raises(BusError) as info:
        bus.resume_task("task_1", extra_hops=extra)
    assert info.value.code == "bad_extra_hops"
    assert bus.task_state("task_1") == "paused_budget"

def test_task_state_of_unknown_task_is_rejected(bus):
    with pytest.raises(BusError) as info:
        bus.task_state("nope")
    assert info.value.code == "unknown_task"

# ---------- pause / resume agent ----------

def test_pause_holds_messages_for_that_agent_only(bus):
    coder = add(bus, "coder_1", Role.CODER)
    verifier = add(bus, "verifier_1", Role.VERIFIER)
    bus.pause("coder_1")
    bus.post_human("coder_1", "a", task_id="task_1")
    bus.post_human("verifier_1", "b", task_id="task_1")
    bus.run()
    assert coder.received == []
    assert len(verifier.received) == 1
    assert bus.held == 1

def test_resume_releases_held_messages_in_order(bus):
    coder = add(bus, "coder_1", Role.CODER)
    bus.pause("coder_1")
    bus.post_human("coder_1", "a", task_id="task_1")
    bus.post_human("coder_1", "b", task_id="task_1")
    bus.run()
    bus.resume("coder_1")
    bus.run()
    assert [m.id for m, _ in coder.received] == ["msg_001", "msg_002"]
    assert bus.held == 0

def test_messages_posted_while_paused_come_after_held_ones(bus):
    coder = add(bus, "coder_1", Role.CODER)
    bus.pause("coder_1")
    bus.post_human("coder_1", "a", task_id="task_1")
    bus.run()
    bus.post_human("coder_1", "b", task_id="task_1")
    bus.resume("coder_1")
    bus.run()
    assert [m.id for m, _ in coder.received] == ["msg_001", "msg_002"]

def test_pause_and_resume_are_logged_as_control_events(bus, events):
    add(bus, "coder_1", Role.CODER)
    bus.pause("coder_1")
    bus.resume("coder_1")
    commands = [(e["data"]["command"], e["data"]["agent"]) for e in events("control")]
    assert commands == [("pause", "coder_1"), ("resume", "coder_1")]

@pytest.mark.parametrize("method", ["pause", "resume", "kill"])
def test_control_on_unknown_agent_is_rejected(bus, method):
    with pytest.raises(BusError) as info:
        getattr(bus, method)("ghost")
    assert info.value.code == "unknown_agent"

def test_pause_twice_is_rejected(bus):
    add(bus, "coder_1", Role.CODER)
    bus.pause("coder_1")
    with pytest.raises(BusError) as info:
        bus.pause("coder_1")
    assert info.value.code == "bad_state"

def test_resume_agent_that_is_not_paused_is_rejected(bus):
    add(bus, "coder_1", Role.CODER)
    with pytest.raises(BusError) as info:
        bus.resume("coder_1")
    assert info.value.code == "bad_state"

def test_held_messages_count_toward_the_queue_limit(log):
    bus = Bus(log, max_queue=1)
    add(bus, "coder_1", Role.CODER)
    bus.pause("coder_1")
    bus.post_human("coder_1", "a", task_id="task_1")
    bus.run()
    with pytest.raises(BusError) as info:
        bus.post_human("coder_1", "b", task_id="task_1")
    assert info.value.code == "queue_full"

# ---------- kill ----------

def test_kill_discards_queued_messages(bus, events):
    coder = add(bus, "coder_1", Role.CODER)
    bus.post_human("coder_1", "a", task_id="task_1")
    bus.post_human("coder_1", "b", task_id="task_1")
    bus.kill("coder_1")
    bus.run()
    assert coder.received == []
    assert bus.pending == 0
    command = [e["data"] for e in events("control")][0]
    assert (command["command"], command["agent"], command["dropped"]) == ("kill", "coder_1", 2)

def test_kill_discards_held_messages(bus):
    coder = add(bus, "coder_1", Role.CODER)
    bus.pause("coder_1")
    bus.post_human("coder_1", "a", task_id="task_1")
    bus.run()
    assert bus.held == 1
    bus.kill("coder_1")
    assert bus.held == 0
    bus.run()
    assert coder.received == []

def test_kill_does_not_affect_other_agents(bus):
    add(bus, "coder_1", Role.CODER)
    verifier = add(bus, "verifier_1", Role.VERIFIER)
    bus.kill("coder_1")
    bus.post_human("verifier_1", "hi", task_id="task_1")
    bus.run()
    assert len(verifier.received) == 1

def test_post_human_to_killed_agent_is_rejected(bus):
    add(bus, "coder_1", Role.CODER)
    bus.kill("coder_1")
    with pytest.raises(BusError) as info:
        bus.post_human("coder_1", "hi", task_id="task_1")
    assert info.value.code == "agent_killed"

def test_agent_message_to_killed_agent_is_dropped_with_alert(bus, alerts):
    add(bus, "lead_1", Role.LEAD, [[say("coder_1")]])
    coder = add(bus, "coder_1", Role.CODER)
    bus.kill("coder_1")
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    assert coder.received == []
    assert bus.pending == 0
    found = alerts("recipient_killed")
    assert len(found) == 1
    assert found[0]["agent"] == "lead_1"

def test_killed_agent_cannot_be_paused_resumed_or_killed_again(bus):
    add(bus, "coder_1", Role.CODER)
    bus.kill("coder_1")
    for method in ("pause", "resume", "kill"):
        with pytest.raises(BusError) as info:
            getattr(bus, method)("coder_1")
        assert info.value.code == "bad_state"

def test_killed_agent_id_cannot_be_registered_again(bus):
    add(bus, "coder_1", Role.CODER)
    bus.kill("coder_1")
    with pytest.raises(BusError) as info:
        add(bus, "coder_1", Role.CODER)
    assert info.value.code == "duplicate_agent"

def test_kill_while_paused_clears_the_pause(bus):
    add(bus, "coder_1", Role.CODER)
    bus.pause("coder_1")
    bus.kill("coder_1")
    with pytest.raises(BusError):
        bus.resume("coder_1")

def test_log_chain_is_valid_after_control_commands(bus, log_path):
    add(bus, "coder_1", Role.CODER)
    add(bus, "verifier_1", Role.VERIFIER)
    bus.pause("coder_1")
    bus.resume("coder_1")
    bus.kill("coder_1")
    assert verify(log_path) == 3
