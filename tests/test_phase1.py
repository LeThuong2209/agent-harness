"""Bốn tiêu chí hoàn thành Giai đoạn 1 (mục 7 của PLAN.md)."""

import json
import pytest
from harness.adapter import AgentAdapter
from harness.auditlog import AuditLogError, verify
from harness.bus import Bus
from harness.mock import MockAgent
from harness.roles import Role

def say(to, **extra):
    raw = {"kind": "message", "to": to, "type": "task", "body": "hi"}
    raw.update(extra)
    return raw

def test_criterion_1_two_mock_agents_talk_then_are_cut_at_the_hop_limit(log):
    bus = Bus(log, max_hop=4)
    lead = MockAgent(lambda m, c: [say("coder_1")])
    coder = MockAgent(lambda m, c: [say("lead_1")])
    bus.register("lead_1", Role.LEAD, lead)
    bus.register("coder_1", Role.CODER, coder)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    assert len(lead.received) + len(coder.received) == 5
    assert [m.hop for m in bus.history] == [0, 1, 2, 3, 4, 5]
    assert bus.task_state("task_1") == "paused_budget"

def test_criterion_2_every_message_and_proposed_action_is_in_the_log(bus, events):
    action = {"kind": "action", "action": "fs.write", "args": {"path": "src/a.py"}}
    bus.register("lead_1", Role.LEAD, MockAgent([[say("coder_1")]]))
    bus.register("coder_1", Role.CODER, MockAgent([[action, say("lead_1", type="result")]]))
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    logged_ids = [e["data"]["id"] for e in events("message")]
    assert logged_ids == [m.id for m in bus.history]
    assert len(logged_ids) == 3
    proposed = events("action_proposed")
    assert len(proposed) == 1
    assert proposed[0]["data"]["executed"] is False

def test_criterion_3_verify_passes_then_fails_after_editing_one_line(bus, log_path):
    bus.register("lead_1", Role.LEAD, MockAgent([[say("coder_1")]]))
    bus.register("coder_1", Role.CODER, MockAgent([]))
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    count = verify(log_path)
    assert count >= 2

    lines = log_path.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[1])
    entry["data"]["body"] = "tampered"
    lines[1] = json.dumps(entry)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(AuditLogError) as info:
        verify(log_path)
    assert info.value.code == "log_corrupt"

def test_criterion_4_new_adapter_class_works_without_changing_the_bus(bus):
    class EchoAdapter(AgentAdapter):
        def __init__(self):
            self.seen = []

        def receive(self, message, context):
            self.seen.append(message.id)
            if message.from_ == "human":
                return [say("coder_1", body="echo")]
            return []

    echo = EchoAdapter()
    coder = MockAgent([])
    bus.register("lead_1", Role.LEAD, echo)
    bus.register("coder_1", Role.CODER, coder)
    bus.post_human("lead_1", "start", task_id="task_1")
    bus.run()
    assert echo.seen == ["msg_001"]
    assert coder.received[0][0].body == "echo"
