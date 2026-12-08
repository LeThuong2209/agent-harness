import pytest
from harness.schema import SchemaError

def test_schema_error_keeps_code_and_detail():
    with pytest.raises(SchemaError) as info:
        raise SchemaError("schema_rejected", "thiếu trường 'to'")
    assert info.value.code == "schema_rejected"
    assert info.value.detail == "thiếu trường 'to'"

def test_schema_error_message_contains_both_parts():
    err = SchemaError("unknown_action", "rm.everything")
    assert "unknown_action" in str(err)
    assert "rm.everything" in str(err)

def test_schema_error_is_a_value_error():
    assert issubclass(SchemaError, ValueError)
