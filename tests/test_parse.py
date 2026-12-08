import copy
import pytest
from harness.schema import (
    ACTION_CATALOG,
    MAX_BODY_CHARS,
    AgentAction,
    MessageType,
    SchemaError,
    _check_keys,
    parse_agent_output,
)

def message_raw(**extra):
    raw = {"kind": "message", "to": "coder", "type": "task", "body": "hi"}
    raw.update(extra)
    return raw

def action_raw(**extra):
    raw = {"kind": "action", "action": "fs.read"}
    raw.update(extra)
    return raw

@pytest.mark.parametrize("raw", ["một chuỗi", None, 42, ["kind", "message"]])
def test_non_dict_is_rejected(raw):
    with pytest.raises(SchemaError) as info:
        parse_agent_output(raw)
    assert info.value.code == "schema_rejected"

@pytest.mark.parametrize("raw", [{}, {"kind": "abc"}, {"kind": None}, {"kind": 1}, {"kind": []}])
def test_bad_kind_is_rejected(raw):
    with pytest.raises(SchemaError) as info:
        parse_agent_output(raw)
    assert info.value.code == "schema_rejected"

def test_bad_kind_detail_names_the_kind_type():
    with pytest.raises(SchemaError) as info:
        parse_agent_output({"kind": 1})
    assert "int" in info.value.detail

def test_valid_message_keys_have_no_overrides():
    assert _check_keys(message_raw(), "message") == []

def test_unknown_key_is_rejected():
    with pytest.raises(SchemaError) as info:
        _check_keys(message_raw(foo=1), "message")
    assert info.value.code == "schema_rejected"

def test_agent_filling_from_is_reported():
    assert _check_keys(message_raw(**{"from": "lead"}), "message") == ["from"]

def test_non_string_key_is_rejected_cleanly():
    raw = message_raw()
    raw[1] = "x"
    with pytest.raises(SchemaError):
        _check_keys(raw, "message")

def test_agent_filling_from_and_hop_are_both_reported():
    raw = message_raw(**{"hop": 0, "from": "lead"})
    assert _check_keys(raw, "message") == ["from", "hop"]

def test_action_with_from_is_rejected():
    with pytest.raises(SchemaError) as info:
        _check_keys(action_raw(**{"from": "lead"}), "action")
    assert info.value.code == "schema_rejected"

def test_action_filling_hop_is_reported():
    assert _check_keys(action_raw(hop=0), "action") == ["hop"]

def test_unknown_key_next_to_from_is_still_rejected():
    raw = message_raw(foo=1, **{"from": "lead"})
    with pytest.raises(SchemaError) as info:
        _check_keys(raw, "message")
    assert info.value.code == "schema_rejected"

def test_valid_action_keys_have_no_overrides():
    assert _check_keys(action_raw(), "action") == []

def test_valid_message_is_parsed():
    item, overridden = parse_agent_output(message_raw())
    assert item.to == "coder"
    assert item.type == MessageType.TASK
    assert item.body == "hi"
    assert item.refs == ()
    assert overridden == []

@pytest.mark.parametrize("missing", ["to", "type", "body"])
def test_missing_required_field_is_rejected(missing):
    raw = message_raw()
    del raw[missing]
    with pytest.raises(SchemaError) as info:
        parse_agent_output(raw)
    assert info.value.code == "schema_rejected"

@pytest.mark.parametrize("to", ["", "    ", "\t\n", None, 5])
def test_bad_to_is_rejected(to):
    raw = message_raw(to=to)
    with pytest.raises(SchemaError) as info:
        parse_agent_output(raw)
    assert info.value.code == "schema_rejected"

@pytest.mark.parametrize("bad_type", ["abc", "TASK", "", None, 1])
def test_bad_type_is_rejected(bad_type):
    raw = message_raw(type=bad_type)
    with pytest.raises(SchemaError) as info:
        parse_agent_output(raw)
    assert info.value.code == "schema_rejected"

@pytest.mark.parametrize("body", [None, 5, ["x"], b"bytes", {"x": 1}])
def test_bad_body_is_rejected(body):
    raw = message_raw(body=body)
    with pytest.raises(SchemaError) as info:
        parse_agent_output(raw)
    assert info.value.code == "schema_rejected"

def test_body_at_limit_is_accepted():
    item, _ = parse_agent_output(message_raw(body="x" * MAX_BODY_CHARS))
    assert len(item.body) == MAX_BODY_CHARS

def test_body_over_limit_is_rejected():
    raw = message_raw(body="x" * (MAX_BODY_CHARS + 1))
    with pytest.raises(SchemaError) as info:
        parse_agent_output(raw)
    assert info.value.code == "schema_rejected"

@pytest.mark.parametrize("refs", ["msg_001", ["a", 1], 5, {"a": 1}])
def test_bad_refs_is_rejected(refs):
    raw = message_raw(refs=refs)
    with pytest.raises(SchemaError) as info:
        parse_agent_output(raw)
    assert info.value.code == "schema_rejected"

def test_refs_list_becomes_tuple():
    item, _ = parse_agent_output(message_raw(refs=["msg_001", "msg_002"]))
    assert item.refs == ("msg_001", "msg_002")

def test_message_with_from_is_parsed_and_reported():
    item, overridden = parse_agent_output(message_raw(**{"from": "lead"}))
    assert item.to == "coder"
    assert overridden == ["from"]

def test_parse_does_not_modify_raw():
    raw = message_raw(refs=["msg_001"])
    before = copy.deepcopy(raw)
    parse_agent_output(raw)
    assert raw == before

def test_valid_action_is_parsed():
    item, overridden = parse_agent_output(
        action_raw(action="fs.write", args={"path": "a.py"}, agent="coder")
    )
    assert isinstance(item, AgentAction)
    assert item.action == "fs.write"
    assert item.args == {"path": "a.py"}
    assert item.agent == "coder"
    assert overridden == []

def test_action_defaults_args_and_agent():
    item, _ = parse_agent_output(action_raw())
    assert item.args == {}
    assert item.agent is None

def test_missing_action_is_rejected():
    raw = action_raw()
    del raw["action"]
    with pytest.raises(SchemaError) as info:
        parse_agent_output(raw)
    assert info.value.code == "schema_rejected"

@pytest.mark.parametrize("action", ["", "    ", None, 5, ["fs.read"]])
def test_bad_action_is_rejected(action):
    with pytest.raises(SchemaError) as info:
        parse_agent_output(action_raw(action=action))
    assert info.value.code == "schema_rejected"

@pytest.mark.parametrize("action", ["rm.everything", "FS.READ", "fs.read "])
def test_unknown_action_has_its_own_code(action):
    with pytest.raises(SchemaError) as info:
        parse_agent_output(action_raw(action=action))
    assert info.value.code == "unknown_action"

def test_unknown_action_detail_does_not_echo_the_name():
    with pytest.raises(SchemaError) as info:
        parse_agent_output(action_raw(action="rm.everything"))
    assert "rm.everything" not in info.value.detail

@pytest.mark.parametrize("action", sorted(ACTION_CATALOG))
def test_every_catalog_action_is_accepted(action):
    item, _ = parse_agent_output(action_raw(action=action))
    assert item.action == action

@pytest.mark.parametrize("args", [None, "x", ["a"], 5, {1: "a"}])
def test_bad_args_is_rejected(args):
    with pytest.raises(SchemaError) as info:
        parse_agent_output(action_raw(args=args))
    assert info.value.code == "schema_rejected"

@pytest.mark.parametrize("agent", [5, ["a"], {"a": 1}])
def test_bad_agent_is_rejected(agent):
    with pytest.raises(SchemaError) as info:
        parse_agent_output(action_raw(agent=agent))
    assert info.value.code == "schema_rejected"

def test_agent_field_does_not_change_the_result():
    a, _ = parse_agent_output(action_raw(agent="coder"))
    b, _ = parse_agent_output(action_raw(agent="lead"))
    assert (a.action, a.args) == (b.action, b.args)

def test_action_filling_hop_is_parsed_and_reported():
    item, overridden = parse_agent_output(action_raw(hop=0))
    assert item.action == "fs.read"
    assert overridden == ["hop"]

def test_action_parse_does_not_modify_raw():
    raw = action_raw(args={"path": "a.py"})
    before = copy.deepcopy(raw)
    parse_agent_output(raw)
    assert raw == before

def test_action_args_is_a_copy():
    raw = action_raw(args={"path": "a.py"})
    item, _ = parse_agent_output(raw)
    item.args["path"] = "evil"
    assert raw["args"] == {"path": "a.py"}
