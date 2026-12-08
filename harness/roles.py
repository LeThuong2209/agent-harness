from enum import Enum
from types import MappingProxyType

class Role(str, Enum):
    LEAD = "lead"
    CODER = "coder"
    DOC_READER = "doc_reader"
    VERIFIER = "verifier"

# Bảng người nhận theo mục 6.2 của PLAN.md. Chỉ đọc: agent không sửa được.
SEND_TABLE = MappingProxyType({
    Role.LEAD: frozenset({Role.CODER, Role.DOC_READER, Role.VERIFIER}),
    Role.CODER: frozenset({Role.LEAD, Role.DOC_READER}),
    Role.DOC_READER: frozenset({Role.LEAD, Role.CODER}),
    Role.VERIFIER: frozenset({Role.LEAD}),
})

def can_send(sender, receiver):
    if not (isinstance(sender, Role) and isinstance(receiver, Role)):
        return False
    return receiver in SEND_TABLE[sender]
