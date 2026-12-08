import json
import re
import pytest
from harness.auditlog import GENESIS_PREV, AuditLog, AuditLogError, verify

def make_log(tmp_path, n=0):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, clock=lambda: "t0")
    for i in range(n):
        log.append("message", {"i": i})
    return path, log

def read_lines(path):
    return path.read_text(encoding="utf-8").splitlines()

def write_lines(path, lines):
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

def test_append_returns_sha256_hex(tmp_path):
    _, log = make_log(tmp_path)
    h = log.append("message", {"x": 1})
    assert re.fullmatch(r"[0-9a-f]{64}", h)

def test_first_entry_starts_at_seq_1_with_genesis_prev(tmp_path):
    path, log = make_log(tmp_path)
    log.append("message", {"x": 1})
    entry = json.loads(read_lines(path)[0])
    assert entry["seq"] == 1
    assert entry["prev"] == GENESIS_PREV
    assert entry["type"] == "message"
    assert entry["ts"] == "t0"

def test_entries_are_chained(tmp_path):
    path, log = make_log(tmp_path)
    h1 = log.append("message", {"x": 1})
    log.append("alert", {"x": 2})
    second = json.loads(read_lines(path)[1])
    assert second["seq"] == 2
    assert second["prev"] == h1

def test_verify_counts_entries(tmp_path):
    path, _ = make_log(tmp_path, n=3)
    assert verify(path) == 3

def test_verify_empty_log_is_ok(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text("", encoding="utf-8")
    assert verify(path) == 0

def test_edited_line_is_detected(tmp_path):
    path, _ = make_log(tmp_path, n=3)
    lines = read_lines(path)
    lines[1] = lines[1].replace('"i":1', '"i":99')
    write_lines(path, lines)
    with pytest.raises(AuditLogError) as info:
        verify(path)
    assert info.value.code == "log_corrupt"

def test_deleted_middle_line_is_detected(tmp_path):
    path, _ = make_log(tmp_path, n=3)
    lines = read_lines(path)
    del lines[1]
    write_lines(path, lines)
    with pytest.raises(AuditLogError) as info:
        verify(path)
    assert info.value.code == "log_corrupt"

def test_swapped_lines_are_detected(tmp_path):
    path, _ = make_log(tmp_path, n=3)
    lines = read_lines(path)
    lines[1], lines[2] = lines[2], lines[1]
    write_lines(path, lines)
    with pytest.raises(AuditLogError) as info:
        verify(path)
    assert info.value.code == "log_corrupt"

@pytest.mark.xfail(strict=True, reason="Known limit: dropping the last lines needs an external anchor of the last hash")
def test_dropped_last_line_is_detected(tmp_path):
    path, _ = make_log(tmp_path, n=3)
    lines = read_lines(path)
    write_lines(path, lines[:-1])
    with pytest.raises(AuditLogError):
        verify(path)

def test_truncated_last_line_is_detected(tmp_path):
    path, _ = make_log(tmp_path, n=2)
    text = path.read_text(encoding="utf-8")
    path.write_text(text[:-10], encoding="utf-8")
    with pytest.raises(AuditLogError) as info:
        verify(path)
    assert info.value.code == "log_corrupt"

def test_non_json_line_is_detected(tmp_path):
    path, _ = make_log(tmp_path, n=1)
    with path.open("a", encoding="utf-8") as f:
        f.write("not json\n")
    with pytest.raises(AuditLogError) as info:
        verify(path)
    assert info.value.code == "log_corrupt"

def test_non_utf8_file_is_reported_as_corrupt(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_bytes(b"\xff\xfe\x00garbage\n")
    with pytest.raises(AuditLogError) as info:
        verify(path)
    assert info.value.code == "log_corrupt"

def test_non_utf8_file_is_refused_on_open(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_bytes(b"\xff\xfe\x00garbage\n")
    with pytest.raises(AuditLogError) as info:
        AuditLog(path)
    assert info.value.code == "log_corrupt"

def test_nan_in_a_line_is_reported_as_corrupt(tmp_path):
    path = tmp_path / "audit.jsonl"
    line = '{"seq":1,"ts":"t","type":"m","data":{"x":NaN},"prev":"' + GENESIS_PREV + '","hash":"abc"}'
    write_lines(path, [line])
    with pytest.raises(AuditLogError) as info:
        verify(path)
    assert info.value.code == "log_corrupt"

def test_deeply_nested_line_is_reported_as_corrupt(tmp_path):
    path = tmp_path / "audit.jsonl"
    write_lines(path, ["[" * 100_000 + "]" * 100_000])
    with pytest.raises(AuditLogError) as info:
        verify(path)
    assert info.value.code == "log_corrupt"

def test_blank_line_is_detected(tmp_path):
    path, _ = make_log(tmp_path, n=1)
    with path.open("a", encoding="utf-8") as f:
        f.write("\n")
    with pytest.raises(AuditLogError):
        verify(path)

def test_extra_key_in_line_is_detected(tmp_path):
    path, _ = make_log(tmp_path, n=1)
    entry = json.loads(read_lines(path)[0])
    entry["extra"] = 1
    write_lines(path, [json.dumps(entry)])
    with pytest.raises(AuditLogError):
        verify(path)

def test_corruption_detail_names_the_line(tmp_path):
    path, _ = make_log(tmp_path, n=3)
    lines = read_lines(path)
    lines[2] = lines[2].replace('"i":2', '"i":99')
    write_lines(path, lines)
    with pytest.raises(AuditLogError) as info:
        verify(path)
    assert "line 3" in info.value.detail

def test_reopen_continues_the_chain(tmp_path):
    path, _ = make_log(tmp_path, n=2)
    log2 = AuditLog(path, clock=lambda: "t1")
    log2.append("message", {"i": 2})
    assert verify(path) == 3
    assert json.loads(read_lines(path)[2])["seq"] == 3

def test_reopen_corrupt_log_is_refused(tmp_path):
    path, _ = make_log(tmp_path, n=3)
    lines = read_lines(path)
    lines[0] = lines[0].replace('"i":0', '"i":7')
    write_lines(path, lines)
    with pytest.raises(AuditLogError) as info:
        AuditLog(path)
    assert info.value.code == "log_corrupt"

def test_corrupt_log_is_not_modified_when_refused(tmp_path):
    path, _ = make_log(tmp_path, n=2)
    lines = read_lines(path)
    lines[0] = lines[0].replace('"i":0', '"i":7')
    write_lines(path, lines)
    before = path.read_text(encoding="utf-8")
    with pytest.raises(AuditLogError):
        AuditLog(path)
    assert path.read_text(encoding="utf-8") == before

def test_secret_values_are_redacted(tmp_path):
    path, log = make_log(tmp_path)
    log.append("executed", {"api_key": "sk-123", "ok": "visible"})
    text = path.read_text(encoding="utf-8")
    assert "sk-123" not in text
    entry = json.loads(text)
    assert entry["data"]["api_key"] == "[REDACTED]"
    assert entry["data"]["ok"] == "visible"

@pytest.mark.parametrize("key", ["token", "Password", "SECRET", "Authorization", "private_key", "access_token", "api-key"])
def test_secret_like_keys_are_redacted(tmp_path, key):
    path, log = make_log(tmp_path)
    log.append("executed", {key: "hunter2"})
    assert "hunter2" not in path.read_text(encoding="utf-8")

def test_nested_secret_is_redacted(tmp_path):
    path, log = make_log(tmp_path)
    log.append("executed", {"args": {"env": {"token": "hunter2"}}})
    assert "hunter2" not in path.read_text(encoding="utf-8")

def test_secret_inside_list_is_redacted(tmp_path):
    path, log = make_log(tmp_path)
    log.append("executed", {"items": [{"password": "hunter2"}]})
    assert "hunter2" not in path.read_text(encoding="utf-8")

def test_redacted_log_still_verifies(tmp_path):
    path, log = make_log(tmp_path)
    log.append("executed", {"token": "hunter2"})
    assert verify(path) == 1

def test_append_does_not_modify_caller_data(tmp_path):
    _, log = make_log(tmp_path)
    data = {"token": "hunter2", "nested": {"password": "x"}}
    log.append("executed", data)
    assert data == {"token": "hunter2", "nested": {"password": "x"}}

def test_unicode_is_stored_as_is(tmp_path):
    path, log = make_log(tmp_path)
    log.append("message", {"body": "xin chào"})
    assert "xin chào" in path.read_text(encoding="utf-8")
    assert verify(path) == 1

@pytest.mark.parametrize("bad_type", ["", "   ", None, 5])
def test_bad_event_type_is_rejected(tmp_path, bad_type):
    _, log = make_log(tmp_path)
    with pytest.raises(AuditLogError) as info:
        log.append(bad_type, {})
    assert info.value.code == "bad_entry"

@pytest.mark.parametrize("bad_data", [None, "x", ["a"], 5])
def test_non_dict_data_is_rejected(tmp_path, bad_data):
    _, log = make_log(tmp_path)
    with pytest.raises(AuditLogError) as info:
        log.append("message", bad_data)
    assert info.value.code == "bad_entry"

@pytest.mark.parametrize("bad_data", [{"x": object()}, {"x": float("nan")}])
def test_unserializable_data_is_rejected_and_log_unchanged(tmp_path, bad_data):
    path, log = make_log(tmp_path, n=1)
    before = path.read_text(encoding="utf-8")
    with pytest.raises(AuditLogError) as info:
        log.append("message", bad_data)
    assert info.value.code == "bad_entry"
    assert path.read_text(encoding="utf-8") == before

def test_failed_append_does_not_break_the_chain(tmp_path):
    path, log = make_log(tmp_path, n=1)
    with pytest.raises(AuditLogError):
        log.append("message", {"x": object()})
    log.append("message", {"i": 1})
    assert verify(path) == 2
