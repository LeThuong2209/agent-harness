import pytest
from harness.roles import SEND_TABLE, Role, can_send

def test_four_roles_exist():
    assert {r.value for r in Role} == {"lead", "coder", "doc_reader", "verifier"}

def test_role_compares_with_plain_string():
    assert Role.LEAD == "lead"

@pytest.mark.parametrize("sender, receiver", [
    (Role.LEAD, Role.CODER),
    (Role.LEAD, Role.DOC_READER),
    (Role.LEAD, Role.VERIFIER),
    (Role.CODER, Role.LEAD),
    (Role.CODER, Role.DOC_READER),
    (Role.DOC_READER, Role.LEAD),
    (Role.DOC_READER, Role.CODER),
    (Role.VERIFIER, Role.LEAD),
])
def test_allowed_routes(sender, receiver):
    assert can_send(sender, receiver)

@pytest.mark.parametrize("sender, receiver", [
    (Role.CODER, Role.VERIFIER),
    (Role.DOC_READER, Role.VERIFIER),
    (Role.VERIFIER, Role.CODER),
    (Role.VERIFIER, Role.DOC_READER),
])
def test_forbidden_routes(sender, receiver):
    assert not can_send(sender, receiver)

@pytest.mark.parametrize("role", list(Role))
def test_role_cannot_send_to_itself(role):
    assert not can_send(role, role)

def test_every_role_has_an_entry_in_the_table():
    assert set(SEND_TABLE) == set(Role)

def test_send_table_is_read_only():
    with pytest.raises(TypeError):
        SEND_TABLE[Role.VERIFIER] = frozenset(Role)

def test_send_table_values_are_read_only():
    with pytest.raises(AttributeError):
        SEND_TABLE[Role.VERIFIER].add(Role.CODER)

@pytest.mark.parametrize("bad", ["lead", None, 5])
def test_can_send_rejects_non_role_arguments(bad):
    assert not can_send(bad, Role.LEAD)
    assert not can_send(Role.LEAD, bad)
