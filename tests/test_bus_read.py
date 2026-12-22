import json
from types import SimpleNamespace
import pytest
from harness.approvals import RequestState
from harness.bus import HUMAN_ID, Bus, BusError, _result_body
from harness.gateway import Status, ToolResult
from harness.mock import MockAgent
from harness.policy_engine import Rule
from harness.roles import Role
from harness.schema import MAX_BODY_CHARS

# Bước H (#8): kết quả `fs.read` mang `meta` {offset, total_chars, sha256}; Bus thêm `offset`, `total_chars`, `sha256` và
# `next_offset` vào body gửi agent (`next_offset` là phần thực sự giao được sau khi đóng gói JSON và cắt, `null` khi hết file).
# Gateway thật nằm ở `test_gateway.py` và khối `#H` của `test_threat_model.py`; ở đây dùng Gateway giả biết cắt theo `offset`.

BASE_KEYS = {"action_id", "data", "error", "note", "rule", "status", "truncated"}
READ_KEYS = BASE_KEYS | {"offset", "total_chars", "sha256", "next_offset"}
HASH = "ab" * 32

def read_result(data, offset=0, total=None, sha=HASH, **kwargs):
    meta = {"offset": offset, "total_chars": offset + len(data) if total is None else total, "sha256": sha}
    return ToolResult(Status.EXECUTED, Rule.ALLOWED, "gw_1", data=data, trust="untrusted_data", meta=meta, **kwargs)

def body_of(result):
    return json.loads(_result_body(result))

class SlicingGateway:
    """Gateway giả: giữ một văn bản, trả `text[offset:]` kèm `meta` như Gateway thật."""
    def __init__(self, text):
        self.text = text
        self.calls = []

    def execute(self, context, action):
        self.calls.append(action.args)
        offset = action.args.get("offset", 0)
        return read_result(self.text[offset:], offset=offset, total=len(self.text))

    def task_tainted(self, task_id):
        return 0

    def agent_killed(self, agent_id):
        return {"cancelled": 0, "grants": 0}

    def task_killed(self, task_id):
        return {"cancelled": 0, "grants": 0}

class FixedGateway(SlicingGateway):
    def __init__(self, result):
        super().__init__("")
        self.result = result

    def execute(self, context, action):
        self.calls.append(action.args)
        return self.result

def act(**args):
    return {"kind": "action", "action": "fs.read", "args": {"path": "a.py", **args}}

def run_bus(log, gateway, script, max_hop=100):
    bus = Bus(log, gateway=gateway, max_hop=max_hop)
    coder = MockAgent(script)
    bus.register("coder_1", Role.CODER, coder)
    bus.register("lead_1", Role.LEAD, MockAgent([]))
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    return coder

def results_seen(coder):
    return [json.loads(item[0].body) for item in coder.received[1:]]

# ---------- body của kết quả ----------

def test_a_short_read_reports_offset_total_hash_and_no_next_offset():
    body = body_of(read_result("hello", offset=0))
    assert set(body) == READ_KEYS
    assert (body["offset"], body["total_chars"], body["sha256"]) == (0, 5, HASH)
    assert (body["next_offset"], body["truncated"], body["data"]) == (None, False, "hello")

def test_a_read_from_the_middle_reports_its_own_offset():
    body = body_of(read_result("llo", offset=2, total=5))
    assert (body["offset"], body["total_chars"], body["next_offset"], body["data"]) == (2, 5, None, "llo")

def test_a_read_at_the_very_end_is_empty_and_has_no_next_offset():
    body = body_of(read_result("", offset=5, total=5))
    assert (body["data"], body["offset"], body["next_offset"]) == ("", 5, None)

def test_a_result_without_meta_keeps_the_old_body():
    result = ToolResult(Status.EXECUTED, Rule.ALLOWED, "gw_1", data="hello", trust="untrusted_data")
    assert set(body_of(result)) == BASE_KEYS

@pytest.mark.parametrize("status", [Status.FAILED, Status.DENIED, Status.STUBBED, Status.RECORDED])
def test_a_result_that_is_not_a_successful_read_has_no_read_fields(status):
    result = ToolResult(status, Rule.ALLOWED, "gw_1", error="changed" if status is Status.FAILED else None)
    assert set(body_of(result)) == BASE_KEYS

# ---------- cắt và next_offset ----------

@pytest.mark.parametrize("char", ["a", '"', "\\", "\n", "é", "漢", "😀"])
@pytest.mark.parametrize("offset", [0, 1234])
def test_a_long_read_is_cut_to_the_limit_and_next_offset_is_exactly_what_was_delivered(char, offset):
    data = char * 30000
    text = _result_body(read_result(data, offset=offset))
    body = json.loads(text)
    assert len(text) <= MAX_BODY_CHARS
    assert body["truncated"] is True
    assert body["data"] == data[:len(body["data"])]
    assert 0 < len(body["data"]) < len(data)
    assert body["next_offset"] == offset + len(body["data"])
    assert body["total_chars"] == offset + len(data)

def test_the_cut_keeps_as_much_as_the_limit_allows():
    data = "a" * 30000
    delivered = len(body_of(read_result(data))["data"])
    assert len(_result_body(read_result(data[:delivered]))) <= MAX_BODY_CHARS
    assert body_of(read_result(data[:delivered]))["truncated"] is False
    assert body_of(read_result(data[:delivered + 1]))["truncated"] is True

def test_a_read_that_fits_exactly_is_not_cut_and_has_no_next_offset():
    low, high = 0, 25000
    while low < high:
        mid = (low + high + 1) // 2
        if len(_result_body(read_result("a" * mid))) <= MAX_BODY_CHARS and not body_of(read_result("a" * mid))["truncated"]:
            low = mid
        else:
            high = mid - 1
    body = body_of(read_result("a" * low))
    assert body["truncated"] is False and body["next_offset"] is None and len(body["data"]) == low
    over = body_of(read_result("a" * (low + 1)))
    assert over["truncated"] is True and over["next_offset"] == len(over["data"]) < low + 1

# ---------- đọc nối nhiều lượt ----------

TEXTS = {
    "ascii": ("line of text 0123456789\n" * 3000),
    "escapes": ('"quoted" \\ back \t tab \n' * 2500),
    "multibyte": ("héllo wörld ñ 漢字 こんにちは " * 2500),
    "astral": ("😀a😀b𝔘c" * 12000),
}

@pytest.mark.parametrize("name", sorted(TEXTS))
def test_reading_on_from_next_offset_rebuilds_the_whole_file(log, name):
    text = TEXTS[name]
    gateway = SlicingGateway(text)

    def coder(message, context):
        if message.from_ == "human":
            return [act()]
        body = json.loads(message.body)
        return [] if body["next_offset"] is None else [act(offset=body["next_offset"])]

    seen = results_seen(run_bus(log, gateway, coder))
    assert len(seen) >= 3
    assert "".join(body["data"] for body in seen) == text
    assert [body["offset"] for body in seen] == [0] + [body["next_offset"] for body in seen[:-1]]
    assert all(body["data"] for body in seen)
    assert seen[-1]["next_offset"] is None and all(body["next_offset"] is not None for body in seen[:-1])
    assert {body["sha256"] for body in seen} == {HASH}

def test_the_args_reach_the_gateway_unchanged(log):
    gateway = SlicingGateway("hello world")
    run_bus(log, gateway, lambda m, c: [act(offset=3, sha256=HASH)] if m.from_ == "human" else [])
    assert gateway.calls == [{"path": "a.py", "offset": 3, "sha256": HASH}]

# ---------- meta sai ----------

GOOD = {"offset": 0, "total_chars": 5, "sha256": HASH}

@pytest.mark.parametrize("meta", [
    [], "meta", 5, {}, {"offset": 0}, {**GOOD, "extra": 1}, {**GOOD, "offset": -1}, {**GOOD, "offset": True}, {**GOOD, "offset": "0"},
    {**GOOD, "offset": 1.0}, {**GOOD, "total_chars": True}, {**GOOD, "total_chars": -5}, {**GOOD, "total_chars": 6},
    {**GOOD, "total_chars": 4}, {**GOOD, "sha256": 5}, {**GOOD, "sha256": "xyz"}, {**GOOD, "sha256": "A" * 64},
])
def test_a_malformed_meta_is_a_gateway_error_and_the_agent_gets_nothing(log, alerts, meta):
    result = ToolResult(Status.EXECUTED, Rule.ALLOWED, "gw_1", data="hello", trust="untrusted_data", meta=meta)
    coder = run_bus(log, FixedGateway(result), lambda m, c: [act()] if m.from_ == "human" else [])
    assert len(coder.received) == 1
    assert [a["code"] for a in alerts("gateway_error")] == ["bad_result"]

# Mỗi ca dưới đây thỏa `offset + len(data) == total_chars`: chỉ một điều kiện của `meta` sai, để phép cộng không che nó.

class Hashish:
    def __str__(self):
        return HASH

BAD_METAS = {
    "status": (Status.FAILED, "hello", GOOD),
    "offset_bool": (Status.EXECUTED, "ello", {**GOOD, "offset": True}),
    "offset_negative": (Status.EXECUTED, "hello", {**GOOD, "offset": -1, "total_chars": 4}),
    "total_bool": (Status.EXECUTED, "a", {**GOOD, "offset": 0, "total_chars": True}),
    "sha_not_text": (Status.EXECUTED, "hello", {**GOOD, "sha256": Hashish()}),
    "sha_newline": (Status.EXECUTED, "hello", {**GOOD, "sha256": HASH + "\n"}),
    "data_none": (Status.EXECUTED, None, {**GOOD, "offset": 3, "total_chars": 3}),
}

@pytest.mark.parametrize("name", sorted(BAD_METAS))
def test_a_meta_with_exactly_one_wrong_part_is_a_gateway_error(log, alerts, name):
    status, data, meta = BAD_METAS[name]
    result = ToolResult(status, Rule.ALLOWED, "gw_1", data=data, trust="untrusted_data", meta=meta)
    coder = run_bus(log, FixedGateway(result), lambda m, c: [act()] if m.from_ == "human" else [])
    assert len(coder.received) == 1
    assert [a["code"] for a in alerts("gateway_error")] == ["bad_result"]

class ApprovalGateway(FixedGateway):
    def execute(self, context, action):
        return ToolResult(Status.PENDING, Rule.NEEDS_APPROVAL, "act_001")

    def approve(self, action_id, by):
        pass

    def resume(self, action_id, context, action):
        return self.result

    def request(self, action_id):
        return SimpleNamespace(state=RequestState.PENDING)

def approval_bus(log, result):
    bus = Bus(log, gateway=ApprovalGateway(result))
    coder = MockAgent(lambda m, c: [act()] if m.from_ == "human" else [])
    bus.register("coder_1", Role.CODER, coder)
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    return bus, coder

def test_an_approved_read_with_a_malformed_meta_is_a_bad_result_and_stays_waiting(log):
    bad = ToolResult(Status.EXECUTED, Rule.ALLOWED, "act_001", data="hello", trust="untrusted_data", meta={**GOOD, "total_chars": 9})
    bus, _ = approval_bus(log, bad)
    with pytest.raises(BusError) as info:
        bus.approve("act_001", HUMAN_ID)
    assert info.value.code == "bad_result"
    assert bus.pending_approvals() == ["act_001"]

def test_an_approved_read_with_a_good_meta_reaches_the_agent_with_the_read_fields(log):
    good = read_result("hello")
    bus, coder = approval_bus(log, good)
    bus.approve("act_001", HUMAN_ID)
    bus.run()
    body = results_seen(coder)[-1]
    assert (body["offset"], body["total_chars"], body["sha256"], body["next_offset"]) == (0, 5, HASH, None)

