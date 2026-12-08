import subprocess
import sys
from pathlib import Path
from harness.auditlog import AuditLog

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
