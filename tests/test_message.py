from dataclasses import FrozenInstanceError
from harness.schema import MessageType, Message, TrustLevel
import pytest

def make_message(**overrides):
    fields = dict(
        id="msg_001",
        from_="lead",
        to="coder",
        type=MessageType.TASK,
        trust=TrustLevel.AGENT,
        body="xin chào",
        refs=(),
        task_id="t_1",
        hop=0,
    )
    fields.update(overrides)
    return Message(**fields)

def test_message_stores_fields():
    msg = make_message()
    assert msg.from_ == "lead"
    assert msg.hop == 0
    assert msg.to == "coder"
    assert msg.type == "task"
    assert msg.refs == ()

def test_message_is_frozen():
    msg = make_message()
    with pytest.raises(FrozenInstanceError):
        msg.body = "đã bị sửa"

def test_refs_cannot_be_mutated():
    msg = make_message(refs=("msg_000",))

    with pytest.raises(AttributeError):
        msg.refs.append("msg_x")

def test_message_is_hashable():
    hash(make_message())

def test_equal_messages_compare_equal():
    assert make_message() == make_message()
    assert make_message() != make_message(body="khác")
