import json
import re
import threading
import time
import pytest
from harness.auditlog import GENESIS_PREV, AuditLog, AuditLogError, chain_summary, parse_anchor, verify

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

# ---------- đa luồng (Bước 7: CLI chạy luồng đọc lệnh riêng) ----------

def slow_clock():
    """Đồng hồ chậm: kéo dài khoảng giữa lúc tính seq và lúc ghi, để khe đua lộ ra nếu không có khóa."""
    time.sleep(0.001)
    return "t0"

def run_threads(targets):
    threads = [threading.Thread(target=target) for target in targets]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not any(thread.is_alive() for thread in threads)

@pytest.mark.parametrize("workers", [2, 8])
def test_concurrent_appends_keep_the_chain_intact(tmp_path, workers):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, clock=slow_clock)
    per_worker = 20
    run_threads([lambda: [log.append("message", {"i": i}) for i in range(per_worker)] for _ in range(workers)])
    assert verify(path) == workers * per_worker

def test_concurrent_appends_return_distinct_digests(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl", clock=slow_clock)
    digests = []
    run_threads([lambda: digests.append(log.append("message", {"i": 1})) for _ in range(8)])
    assert len(set(digests)) == 8

def test_failed_append_in_one_thread_does_not_block_the_others(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, clock=slow_clock)

    def bad():
        with pytest.raises(AuditLogError):
            log.append("message", {"x": object()})

    run_threads([bad, bad, lambda: log.append("message", {"i": 1}), lambda: log.append("message", {"i": 2})])
    assert verify(path) == 2

def test_clock_error_does_not_leave_the_log_locked(tmp_path):
    calls = []

    def flaky_clock():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("clock broke")
        return "t0"

    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, clock=flaky_clock)
    with pytest.raises(RuntimeError):
        log.append("message", {"i": 0})
    run_threads([lambda: log.append("message", {"i": 1})])
    assert verify(path) == 1

# ---------- neo hash cuối (quyết định #1) ----------

def hashes(path):
    return [json.loads(line)["hash"] for line in read_lines(path)]

def test_head_of_a_new_log_is_zero_and_genesis(tmp_path):
    _, log = make_log(tmp_path)
    assert log.head == (0, GENESIS_PREV)

def test_head_is_the_seq_and_hash_of_the_last_append(tmp_path):
    _, log = make_log(tmp_path, n=2)
    h = log.append("message", {"x": 1})
    assert log.head == (3, h)

def test_head_of_a_reopened_log_is_its_last_entry(tmp_path):
    path, _ = make_log(tmp_path, n=3)
    assert AuditLog(path).head == (3, hashes(path)[-1])

def test_no_milestone_is_reported_before_entry_100(tmp_path):
    seen = []
    log = AuditLog(tmp_path / "a.jsonl", clock=lambda: "t0", on_milestone=lambda seq, h: seen.append((seq, h)))
    for i in range(99):
        log.append("message", {"i": i})
    assert seen == []

def test_milestones_are_reported_with_the_seq_and_hash_of_every_hundredth_entry(tmp_path):
    seen = []
    path = tmp_path / "a.jsonl"
    log = AuditLog(path, clock=lambda: "t0", on_milestone=lambda seq, h: seen.append((seq, h)))
    for i in range(201):
        log.append("message", {"i": i})
    all_hashes = hashes(path)
    assert seen == [(100, all_hashes[99]), (200, all_hashes[199])]

def test_a_reopened_log_keeps_counting_milestones_by_seq(tmp_path):
    path, _ = make_log(tmp_path, n=99)
    seen = []
    log = AuditLog(path, clock=lambda: "t0", on_milestone=lambda seq, h: seen.append(seq))
    log.append("message", {"i": 99})
    assert seen == [100]

def test_a_rejected_entry_reports_no_milestone(tmp_path):
    seen = []
    log = AuditLog(tmp_path / "a.jsonl", clock=lambda: "t0", on_milestone=lambda seq, h: seen.append(seq))
    for i in range(99):
        log.append("message", {"i": i})
    with pytest.raises(AuditLogError):
        log.append("", {})
    assert seen == []

def test_a_failing_milestone_callback_does_not_fail_the_append(tmp_path):
    def boom(seq, h):
        raise RuntimeError("callback failed")
    path = tmp_path / "a.jsonl"
    log = AuditLog(path, clock=lambda: "t0", on_milestone=boom)
    for i in range(100):
        log.append("message", {"i": i})
    assert log.head[0] == 100
    assert verify(path) == 100

def test_the_milestone_callback_runs_outside_the_log_lock(tmp_path):
    heads = []
    holder = {}
    def read_head(seq, h):
        heads.append(holder["log"].head)
    log = AuditLog(tmp_path / "a.jsonl", clock=lambda: "t0", on_milestone=read_head)
    holder["log"] = log
    def fill():
        for i in range(100):
            log.append("message", {"i": i})
    worker = threading.Thread(target=fill, daemon=True)
    worker.start()
    worker.join(timeout=5)
    assert not worker.is_alive()
    assert heads == [log.head]

def test_the_milestone_hash_is_that_of_its_own_append_even_if_another_thread_appends_meanwhile(tmp_path):
    seen = []
    holder = {}
    def on_milestone(seq, h):
        if seq == 100:
            holder["log"].append("message", {"late": True})
        seen.append((seq, h))
    path = tmp_path / "a.jsonl"
    log = AuditLog(path, clock=lambda: "t0", on_milestone=on_milestone)
    holder["log"] = log
    for i in range(100):
        log.append("message", {"i": i})
    assert seen == [(100, hashes(path)[99])]

def test_chain_summary_reports_count_and_last_hash(tmp_path):
    path, _ = make_log(tmp_path, n=3)
    summary = chain_summary(path)
    assert summary.count == 3
    assert summary.last_hash == hashes(path)[-1]
    assert summary.milestones == ()
    assert summary.after_anchor is None

def test_chain_summary_of_an_empty_log_is_zero_and_genesis(tmp_path):
    path, _ = make_log(tmp_path)
    summary = chain_summary(path, milestones=True)
    assert (summary.count, summary.last_hash, summary.milestones) == (0, GENESIS_PREV, ())

@pytest.mark.parametrize("n, expected", [(99, []), (100, [100]), (101, [100]), (200, [100, 200]), (250, [100, 200])])
def test_chain_summary_lists_the_milestones_when_asked(tmp_path, n, expected):
    path, _ = make_log(tmp_path, n=n)
    summary = chain_summary(path, milestones=True)
    assert [seq for seq, _ in summary.milestones] == expected
    assert all(h == hashes(path)[seq - 1] for seq, h in summary.milestones)

def test_chain_summary_without_the_flag_lists_no_milestones(tmp_path):
    path, _ = make_log(tmp_path, n=150)
    assert chain_summary(path).milestones == ()

def test_an_anchor_at_the_last_entry_matches_with_nothing_after_it(tmp_path):
    path, _ = make_log(tmp_path, n=5)
    summary = chain_summary(path, anchor=(5, hashes(path)[-1]))
    assert summary.after_anchor == 0

def test_an_anchor_before_the_end_matches_and_counts_the_entries_after_it(tmp_path):
    path, _ = make_log(tmp_path, n=5)
    summary = chain_summary(path, anchor=(3, hashes(path)[2]))
    assert (summary.count, summary.after_anchor) == (5, 2)

def test_an_anchor_hash_is_accepted_in_upper_case(tmp_path):
    path, _ = make_log(tmp_path, n=2)
    assert chain_summary(path, anchor=(2, hashes(path)[1].upper())).after_anchor == 0

def test_an_anchor_with_a_different_hash_is_a_mismatch(tmp_path):
    path, _ = make_log(tmp_path, n=3)
    other = tmp_path / "other.jsonl"
    log = AuditLog(other, clock=lambda: "t0")
    for i in range(3):
        log.append("message", {"i": i + 10})
    with pytest.raises(AuditLogError) as info:
        chain_summary(path, anchor=(3, hashes(other)[-1]))
    assert info.value.code == "anchor_mismatch"

def test_an_anchor_beyond_the_end_of_the_log_is_missing(tmp_path):
    path, _ = make_log(tmp_path, n=3)
    with pytest.raises(AuditLogError) as info:
        chain_summary(path, anchor=(4, "a" * 64))
    assert info.value.code == "anchor_missing"

def test_an_anchor_on_an_empty_log_is_missing(tmp_path):
    path, _ = make_log(tmp_path)
    with pytest.raises(AuditLogError) as info:
        chain_summary(path, anchor=(1, "a" * 64))
    assert info.value.code == "anchor_missing"

def test_a_log_cut_below_the_anchor_is_detected_while_plain_verify_accepts_it(tmp_path):
    path, _ = make_log(tmp_path, n=5)
    anchor = (5, hashes(path)[-1])
    write_lines(path, read_lines(path)[:4])
    assert verify(path) == 4
    with pytest.raises(AuditLogError) as info:
        verify(path, anchor=anchor)
    assert info.value.code == "anchor_missing"

def test_a_broken_chain_is_reported_before_the_anchor_even_when_the_break_is_after_it(tmp_path):
    path, _ = make_log(tmp_path, n=5)
    anchor = (2, hashes(path)[1])
    lines = read_lines(path)
    lines[4] = lines[4].replace('"i":4', '"i":9')
    write_lines(path, lines)
    with pytest.raises(AuditLogError) as info:
        chain_summary(path, anchor=anchor)
    assert info.value.code == "log_corrupt"

def test_anchor_errors_do_not_print_either_hash(tmp_path):
    path, _ = make_log(tmp_path, n=3)
    wrong = "b" * 64
    with pytest.raises(AuditLogError) as info:
        chain_summary(path, anchor=(3, wrong))
    text = str(info.value)
    assert wrong not in text
    assert hashes(path)[-1] not in text

def test_verify_with_an_anchor_still_returns_the_entry_count(tmp_path):
    path, _ = make_log(tmp_path, n=4)
    assert verify(path, anchor=(2, hashes(path)[1])) == 4

@pytest.mark.parametrize("text, n", [("5:" + "a" * 64, 5), ("12:" + "A" * 64, 12), ("1:" + "0123456789abcdef" * 4, 1)])
def test_parse_anchor_accepts_a_positive_decimal_and_a_64_hex_hash(text, n):
    assert parse_anchor(text) == (n, text.split(":")[1].lower())

@pytest.mark.parametrize("text", [
    "", "5", ":" + "a" * 64, "0:" + "a" * 64, "-1:" + "a" * 64, "+1:" + "a" * 64, "01:" + "a" * 64,
    " 1:" + "a" * 64, "1 :" + "a" * 64, "1: " + "a" * 64, "1;" + "a" * 64, "1:" + "a" * 63, "1:" + "a" * 65,
    "1:" + "g" * 64, "1:" + "a" * 64 + "\n", "1:" + "\u0661" * 1 + "a" * 63, "\u0661:" + "a" * 64,
    "1" * 40 + ":" + "a" * 64, "1:2:" + "a" * 64,
])
def test_parse_anchor_rejects_anything_else(text):
    with pytest.raises(AuditLogError) as info:
        parse_anchor(text)
    assert info.value.code == "bad_anchor"

# ---------- neo sai dạng ở API Python (sửa lỗi KeyError của #1) ----------

GOOD_HASH = "a" * 64

@pytest.mark.parametrize("anchor", [
    (0, GOOD_HASH), (-1, GOOD_HASH), ("1", GOOD_HASH), (1.0, GOOD_HASH), (True, GOOD_HASH),
    (1, "a" * 63), (1, "g" * 64), (1, 5), (1, None), (1,), (1, GOOD_HASH, GOOD_HASH), (), "1:" + GOOD_HASH, 5,
])
def test_a_malformed_anchor_tuple_is_a_bad_anchor_not_an_internal_error(tmp_path, anchor):
    path, _ = make_log(tmp_path, n=3)
    with pytest.raises(AuditLogError) as info:
        chain_summary(path, anchor=anchor)
    assert info.value.code == "bad_anchor"

def test_the_head_of_an_empty_log_is_a_bad_anchor_for_verify(tmp_path):
    path, log = make_log(tmp_path)
    with pytest.raises(AuditLogError) as info:
        verify(path, anchor=log.head)
    assert info.value.code == "bad_anchor"

def test_a_malformed_anchor_is_reported_even_when_the_log_is_corrupt(tmp_path):
    path, _ = make_log(tmp_path, n=2)
    path.write_text("not json\n", encoding="utf-8")
    with pytest.raises(AuditLogError) as info:
        chain_summary(path, anchor=(0, GOOD_HASH))
    assert info.value.code == "bad_anchor"

# ---------- token của adapter_call không bị che (quyết định #11) ----------

def logged_data(path):
    return json.loads(read_lines(path)[-1])["data"]

@pytest.mark.parametrize("value", [0, 1, 3113, 10**15, None])
def test_adapter_call_keeps_a_valid_token_count_or_null(tmp_path, value):
    path, log = make_log(tmp_path)
    log.append("adapter_call", {"agent": "coder_1", "input_tokens": value, "output_tokens": value})
    data = logged_data(path)
    assert (data["input_tokens"], data["output_tokens"]) == (value, value)
    assert data["agent"] == "coder_1"

def test_each_of_the_two_count_keys_is_kept_on_its_own(tmp_path):
    path, log = make_log(tmp_path)
    log.append("adapter_call", {"input_tokens": 5})
    assert logged_data(path) == {"input_tokens": 5}
    log.append("adapter_call", {"output_tokens": 6})
    assert logged_data(path) == {"output_tokens": 6}

@pytest.mark.parametrize("bad", [True, False, -1, 1.5, "7", "SECRET-MARKER-123", [1], {"a": 1}, (1,)])
def test_adapter_call_still_redacts_anything_that_is_not_a_plain_count(tmp_path, bad):
    path, log = make_log(tmp_path)
    log.append("adapter_call", {"input_tokens": bad, "output_tokens": bad})
    data = logged_data(path)
    assert (data["input_tokens"], data["output_tokens"]) == ("[REDACTED]", "[REDACTED]")
    assert "SECRET-MARKER-123" not in path.read_text(encoding="utf-8")

@pytest.mark.parametrize("type_", ["message", "control", "approval", "alert", "adapter_calls", "Adapter_Call", "executed"])
def test_other_event_types_still_redact_the_same_keys(tmp_path, type_):
    path, log = make_log(tmp_path)
    log.append(type_, {"input_tokens": 5, "output_tokens": 6})
    data = logged_data(path)
    assert (data["input_tokens"], data["output_tokens"]) == ("[REDACTED]", "[REDACTED]")

def test_a_nested_count_key_in_adapter_call_is_still_redacted(tmp_path):
    path, log = make_log(tmp_path)
    log.append("adapter_call", {"detail": {"input_tokens": 5}, "items": [{"output_tokens": 6}]})
    assert logged_data(path) == {"detail": {"input_tokens": "[REDACTED]"}, "items": [{"output_tokens": "[REDACTED]"}]}

@pytest.mark.parametrize("key", ["access_token", "tokens", "input_tokens_extra", "Input_Tokens", "INPUT_TOKENS", "total_tokens", "secret"])
def test_every_other_secret_looking_key_in_adapter_call_is_still_redacted(tmp_path, key):
    path, log = make_log(tmp_path)
    log.append("adapter_call", {key: 5})
    assert logged_data(path) == {key: "[REDACTED]"}

def test_the_exemption_does_not_change_the_input_dict(tmp_path):
    _, log = make_log(tmp_path)
    data = {"input_tokens": 5, "output_tokens": None, "api_key": "x"}
    log.append("adapter_call", data)
    assert data == {"input_tokens": 5, "output_tokens": None, "api_key": "x"}

def test_the_chain_stays_valid_with_the_exempted_counts(tmp_path):
    path, log = make_log(tmp_path)
    log.append("adapter_call", {"input_tokens": 5, "output_tokens": 6, "api_key": "x"})
    log.append("adapter_call", {"input_tokens": None, "output_tokens": None})
    assert verify(path) == 2
    assert logged_data(path) == {"input_tokens": None, "output_tokens": None}
