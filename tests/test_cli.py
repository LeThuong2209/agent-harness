import json
import subprocess
import sys
from pathlib import Path
import pytest
from harness.auditlog import GENESIS_PREV, AuditLog

ROOT = Path(__file__).resolve().parent.parent

def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "harness", *map(str, args)],
        cwd=ROOT, capture_output=True, text=True, timeout=30,
    )

def make_log(tmp_path, n=3):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, clock=lambda: "t0")
    for i in range(n):
        log.append("message", {"i": i})
    return path

def test_verify_intact_log_exits_0_and_reports_count(tmp_path):
    result = run_cli("verify", make_log(tmp_path, n=3))
    assert result.returncode == 0
    assert "3" in result.stdout

def test_verify_empty_log_exits_0(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text("", encoding="utf-8")
    result = run_cli("verify", path)
    assert result.returncode == 0
    assert "0" in result.stdout

def test_verify_tampered_log_exits_1_and_names_the_line(tmp_path):
    path = make_log(tmp_path)
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[1] = lines[1].replace('"i":1', '"i":99')
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = run_cli("verify", path)
    assert result.returncode == 1
    assert "log_corrupt" in result.stderr
    assert "line 2" in result.stderr
    assert result.stdout == ""

def test_verify_does_not_echo_log_content(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, clock=lambda: "t0")
    log.append("message", {"body": "VISIBLE-MARKER"})
    text = path.read_text(encoding="utf-8").replace("VISIBLE-MARKER", "CHANGED-MARKER")
    path.write_text(text, encoding="utf-8")
    result = run_cli("verify", path)
    assert result.returncode == 1
    assert "CHANGED-MARKER" not in result.stdout + result.stderr

def test_verify_binary_file_exits_1(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_bytes(b"\xff\xfe\x00garbage\n")
    result = run_cli("verify", path)
    assert result.returncode == 1
    assert "log_corrupt" in result.stderr

def test_verify_missing_file_exits_2(tmp_path):
    result = run_cli("verify", tmp_path / "nope.jsonl")
    assert result.returncode == 2
    assert "Traceback" not in result.stderr

def test_verify_directory_exits_2(tmp_path):
    result = run_cli("verify", tmp_path)
    assert result.returncode == 2
    assert "Traceback" not in result.stderr

def test_no_arguments_exits_2_with_usage():
    result = run_cli()
    assert result.returncode == 2
    assert "usage" in result.stderr.lower()

def test_unknown_command_exits_2(tmp_path):
    result = run_cli("delete", make_log(tmp_path))
    assert result.returncode == 2

def test_extra_arguments_exit_2(tmp_path):
    path = make_log(tmp_path)
    result = run_cli("verify", path, path)
    assert result.returncode == 2

def test_verify_without_path_exits_2():
    result = run_cli("verify")
    assert result.returncode == 2

# ---------- neo hash cuối (quyết định #1) ----------

def last_hashes(path):
    return [json.loads(line)["hash"] for line in path.read_text(encoding="utf-8").splitlines()]

def test_verify_prints_the_last_hash_after_the_ok_line(tmp_path):
    path = make_log(tmp_path, n=3)
    result = run_cli("verify", path)
    lines = result.stdout.splitlines()
    assert lines[0] == "ok: 3 entries, chain intact"
    assert lines[1] == "last_hash: " + last_hashes(path)[-1]

def test_verify_of_an_empty_log_prints_the_genesis_hash(tmp_path):
    path = make_log(tmp_path, n=0)
    result = run_cli("verify", path)
    assert result.returncode == 0
    assert "last_hash: " + GENESIS_PREV in result.stdout

def test_verify_with_a_matching_anchor_at_the_end_exits_0(tmp_path):
    path = make_log(tmp_path, n=4)
    result = run_cli("verify", path, "--anchor", "4:" + last_hashes(path)[-1])
    assert result.returncode == 0
    assert "anchor: ok, 4 matched, log ends at the anchor" in result.stdout

def test_verify_with_an_earlier_anchor_says_how_many_entries_are_not_covered(tmp_path):
    path = make_log(tmp_path, n=4)
    result = run_cli("verify", path, "--anchor", "3:" + last_hashes(path)[2])
    assert result.returncode == 0
    assert "anchor: ok, 3 matched, 1 entries after the anchor are not covered" in result.stdout

def test_verify_with_a_wrong_anchor_hash_exits_1_without_printing_hashes(tmp_path):
    path = make_log(tmp_path, n=3)
    wrong = "c" * 64
    result = run_cli("verify", path, "--anchor", "3:" + wrong)
    assert result.returncode == 1
    assert "anchor_mismatch" in result.stderr
    assert result.stdout == ""
    for text in (result.stdout, result.stderr):
        assert wrong not in text
        assert last_hashes(path)[-1] not in text

def test_verify_with_an_anchor_beyond_the_log_exits_1_as_missing(tmp_path):
    path = make_log(tmp_path, n=3)
    result = run_cli("verify", path, "--anchor", "4:" + "a" * 64)
    assert result.returncode == 1
    assert "anchor_missing" in result.stderr
    assert result.stdout == ""

def test_verify_reports_a_broken_chain_before_the_anchor_and_prints_no_partial_result(tmp_path):
    path = make_log(tmp_path, n=5)
    anchor = "2:" + last_hashes(path)[1]
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[4] = lines[4].replace('"i":4', '"i":9')
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = run_cli("verify", path, "--anchor", anchor, "--milestones")
    assert result.returncode == 1
    assert "log_corrupt" in result.stderr
    assert result.stdout == ""

def test_verify_lists_the_milestones_every_hundred_entries(tmp_path):
    path = make_log(tmp_path, n=201)
    result = run_cli("verify", path, "--milestones")
    hashes = last_hashes(path)
    assert result.returncode == 0
    assert f"milestone 100 {hashes[99]}" in result.stdout.splitlines()
    assert f"milestone 200 {hashes[199]}" in result.stdout.splitlines()
    assert "milestone 201" not in result.stdout

def test_verify_lists_no_milestone_for_a_short_log_or_without_the_flag(tmp_path):
    short = make_log(tmp_path, n=99)
    assert "milestone" not in run_cli("verify", short, "--milestones").stdout
    path = tmp_path / "long" / "audit.jsonl"
    path.parent.mkdir()
    log = AuditLog(path, clock=lambda: "t0")
    for i in range(100):
        log.append("message", {"i": i})
    assert "milestone" not in run_cli("verify", path).stdout

@pytest.mark.parametrize("flags_first", [True, False])
def test_verify_accepts_the_anchor_and_milestones_flags_in_either_order(tmp_path, flags_first):
    path = make_log(tmp_path, n=100)
    anchor = ["--anchor", "100:" + last_hashes(path)[-1]]
    args = (anchor + ["--milestones"]) if flags_first else (["--milestones"] + anchor)
    result = run_cli("verify", path, *args)
    assert result.returncode == 0
    assert "milestone 100 " in result.stdout
    assert "anchor: ok" in result.stdout

def test_verify_accepts_the_flags_before_the_path(tmp_path):
    path = make_log(tmp_path, n=2)
    result = run_cli("verify", "--anchor", "2:" + last_hashes(path)[-1], path)
    assert result.returncode == 0

def test_verify_accepts_an_upper_case_anchor_hash(tmp_path):
    path = make_log(tmp_path, n=2)
    result = run_cli("verify", path, "--anchor", "2:" + last_hashes(path)[-1].upper())
    assert result.returncode == 0

@pytest.mark.parametrize("extra", [
    ["--anchor"],
    ["--anchor", "0:" + "a" * 64],
    ["--anchor", "-1:" + "a" * 64],
    ["--anchor", "1:" + "a" * 63],
    ["--anchor", "1;" + "a" * 64],
    ["--anchor", "1:" + "a" * 64, "--anchor", "1:" + "a" * 64],
    ["--milestones", "--milestones"],
    ["--anchor", "--milestones"],
    ["--strict"],
])
def test_verify_with_malformed_flags_exits_2_with_usage(tmp_path, extra):
    path = make_log(tmp_path, n=2)
    result = run_cli("verify", path, *extra)
    assert result.returncode == 2
    assert "usage" in result.stderr
    assert result.stdout == ""
