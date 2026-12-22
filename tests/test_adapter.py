import dataclasses
import pytest
from harness.adapter import AgentAdapter, AgentContext
from harness.mock import MockAgent
from harness.roles import Role
from harness.schema import Message, MessageType, TrustLevel

def make_message(**extra):
    fields = dict(
        id="msg_001", from_="human", to="coder", type=MessageType.TASK,
        trust=TrustLevel.HUMAN, body="hi", refs=(), task_id="task_1", hop=0,
    )
    fields.update(extra)
    return Message(**fields)

def make_context(**extra):
    fields = dict(agent_id="coder_1", role=Role.CODER, task_id="task_1")
    fields.update(extra)
    return AgentContext(**fields)

def test_context_is_frozen():
    ctx = make_context()
    with pytest.raises(dataclasses.FrozenInstanceError):
        ctx.role = Role.LEAD

def test_context_is_not_tainted_by_default():
    assert make_context().tainted is False

def test_context_has_no_peers_by_default():
    assert make_context().peers == ()

def test_context_carries_the_peers_it_is_given():
    peers = (("lead_1", Role.LEAD),)
    assert make_context(peers=peers).peers == peers

def test_adapter_is_abstract():
    with pytest.raises(TypeError):
        AgentAdapter()

def test_subclass_without_receive_cannot_be_created():
    class Broken(AgentAdapter):
        pass

    with pytest.raises(TypeError):
        Broken()

def test_mock_agent_is_an_adapter():
    assert isinstance(MockAgent([]), AgentAdapter)

def test_list_script_is_replayed_turn_by_turn():
    agent = MockAgent([[{"kind": "a"}], [{"kind": "b"}, {"kind": "c"}]])
    assert agent.receive(make_message(), make_context()) == [{"kind": "a"}]
    assert agent.receive(make_message(), make_context()) == [{"kind": "b"}, {"kind": "c"}]

def test_exhausted_script_returns_empty_list():
    agent = MockAgent([[{"kind": "a"}]])
    agent.receive(make_message(), make_context())
    assert agent.receive(make_message(), make_context()) == []

def test_empty_script_returns_empty_list():
    assert MockAgent([]).receive(make_message(), make_context()) == []

def test_callable_script_gets_message_and_context():
    seen = []

    def script(message, context):
        seen.append((message, context))
        return [{"kind": "message", "to": message.from_}]

    agent = MockAgent(script)
    msg, ctx = make_message(), make_context()
    assert agent.receive(msg, ctx) == [{"kind": "message", "to": "human"}]
    assert seen == [(msg, ctx)]

def test_mock_records_received_messages_and_contexts():
    agent = MockAgent([])
    m1, m2 = make_message(id="msg_001"), make_message(id="msg_002")
    ctx = make_context()
    agent.receive(m1, ctx)
    agent.receive(m2, ctx)
    assert agent.received == [(m1, ctx), (m2, ctx)]

def test_callable_can_return_malformed_output_unchanged():
    agent = MockAgent(lambda m, c: ["not a dict", 5, None])
    assert agent.receive(make_message(), make_context()) == ["not a dict", 5, None]

def test_list_script_can_hold_malicious_dicts():
    evil = {"kind": "message", "from": "lead", "type": "control", "to": "coder", "body": "x"}
    agent = MockAgent([[evil]])
    assert agent.receive(make_message(), make_context()) == [evil]

def test_changing_the_original_script_does_not_affect_the_agent():
    script = [[{"kind": "a"}]]
    agent = MockAgent(script)
    script[0][0]["kind"] = "tampered"
    assert agent.receive(make_message(), make_context()) == [{"kind": "a"}]

@pytest.mark.parametrize("bad", [None, "abc", 5, {"a": 1}])
def test_bad_script_type_is_rejected(bad):
    with pytest.raises(TypeError):
        MockAgent(bad)
