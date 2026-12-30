import fcntl
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
import pytest
from fake_docker import FakeDocker
from harness.__main__ import main
from harness.auditlog import AuditLog, AuditLogError, verify
from harness.sandbox import DockerSandbox, SandboxError

ROOT = Path(__file__).resolve().parents[1]
STATUS = "sandbox-status"
RECOVER = "sandbox-recover"
START = "sandbox_recover_started"
END = "sandbox_recover_finished"
HOST = "unix:///tmp/PRIVATE-ENDPOINT.sock"
OTHER = "unix:///tmp/OTHER-ENDPOINT.sock"
A, B, C = ("harness-sbx-" + suffix for suffix in "abc")

@pytest.fixture
def case(tmp_path, monkeypatch):
    policy = tmp_path / "default.yaml"
    policy.write_bytes((ROOT / "policy/default.yaml").read_bytes())
    fake = FakeDocker(tmp_path / "bin")
    monkeypatch.setenv("PATH", f"{fake.dir}{os.pathsep}{os.environ['PATH']}")
    config = tmp_path / "sandbox.yaml"
    config.write_text(f"image: sha256:{'c' * 64}\nprograms: {{pytest: /usr/local/bin/pytest}}\n"
                      f"docker: {fake.path}\ndocker_host: {HOST}\n", encoding="utf-8")
    config.chmod(0o600)
    ws = tmp_path / "ws"
    state = ws / ".harness/sandbox/state"
    state.mkdir(parents=True)
    monkeypatch.chdir(ws)
    return SimpleNamespace(ws=ws, policy=str(policy), config=config, fake=fake, state=state,
                           ledger=state / "sandbox-ledger.jsonl", log=ws / "audit/sandbox-recover.log")

def seed(case, entries, *, owned=True):
    lines = []
    containers = {}
    for name, fields in entries:
        lines.append(json.dumps({"name": name, "run": "r1", "state": "creating", **fields}))
        labels = {"harness-sandbox": "1", "harness-run": "r1" if owned else "other"}
        containers[name] = {"started": True, "killed": False, "labels": labels}
    case.ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
    (case.fake.dir / "state.json").write_text(json.dumps({"containers": containers}), encoding="utf-8")

def invoke(case, capsys, command, *options):
    code = main([command, case.policy, *map(str, options)])
    out, err = capsys.readouterr()
    for value in (HOST, OTHER, "MARKER"):
        assert value not in out + err
    return code, out, err

def events(path):
    raw = path.read_text(encoding="utf-8")
    assert HOST not in raw and OTHER not in raw and "MARKER" not in raw
    rows = [json.loads(line) for line in raw.splitlines()]
    assert verify(path) == len(rows)
    return rows

@pytest.mark.parametrize("command", [STATUS, RECOVER])
@pytest.mark.parametrize("args", [
    [], ["--workspace", "."], ["P", "P"], ["P", "--bad"], ["P", "--workspace"],
    ["P", "--workspace", "--bad"], ["P", "--workspace", ".", "--workspace", "."],
    ["P", "--scenario", "s"], ["P", "--sandbox"], ["P", "--log-content"],
])
def test_invalid_arguments_show_both_usage_lines_without_touching_docker(case, capsys, command, args):
    argv = [case.policy if arg == "P" else arg for arg in args]
    assert main([command, *argv]) == 2
    err = capsys.readouterr().err
    assert "usage:" in err and STATUS in err and RECOVER in err
    assert not case.log.exists() and not case.fake.calls()

@pytest.mark.parametrize("command,args", [
    (STATUS, ["--log", "log"]), (STATUS, ["--include-unknown"]), (RECOVER, ["--log"]),
    (RECOVER, ["--log", "--include-unknown"]), (RECOVER, ["--log", "a", "--log", "b"]),
    (RECOVER, ["--include-unknown", "--include-unknown"]), (RECOVER, ["--include-unknown", "true"]),
])
def test_command_specific_flags_are_strict(case, command, args, capsys):
    code, _, err = invoke(case, capsys, command, *args)
    assert code == 2 and "usage:" in err and command in err
    assert not case.fake.calls() and not case.log.exists()

@pytest.mark.parametrize("command", [STATUS, RECOVER])
@pytest.mark.parametrize("problem", ["policy", "config", "workspace"])
def test_bad_configuration_stops_before_docker_or_log(case, capsys, command, problem):
    workspace = case.ws
    if problem == "policy":
        Path(case.policy).unlink()
    elif problem == "config":
        case.config.write_text("bad: MARKER\n", encoding="utf-8")
    else:
        workspace = case.ws / "absent"
    code, _, err = invoke(case, capsys, command, "--workspace", workspace)
    assert code == 2 and err and "usage:" not in err
    assert not case.fake.calls() and not case.log.exists()

def test_status_reports_each_group_and_strays_without_modifying_the_ledger(case, capsys, monkeypatch):
    seed(case, [(A, {"host": HOST}), (B, {"host": OTHER}), (C, {})])
    before = case.ledger.read_bytes()
    case.fake.configure(extra_names=["harness-sbx-stray"], require_host=HOST)
    monkeypatch.chdir(case.ws.parent)
    code, out, err = invoke(case, capsys, STATUS, "--workspace", case.ws)
    assert code == 0
    assert "active run" in err
    assert out.split() == ["same", "1", A, "other", "1", B, "unknown", "1", C, "strays", "1", "harness-sbx-stray"]
    assert case.fake.subcommands() == ["ps"]
    assert case.ledger.read_bytes() == before and not case.log.exists()

def test_status_works_offline_and_distinguishes_unavailable_from_empty(case, capsys):
    seed(case, [(A, {"host": HOST})])
    case.fake.configure(require_host=OTHER)
    code, out, _ = invoke(case, capsys, STATUS)
    assert code == 0 and A in out and "strays unavailable" in out
    assert case.fake.subcommands() == ["ps"]

@pytest.mark.parametrize("control", ["\x1b", "\r", "\n", "\x00", "\u202e", "\u2028"])
def test_status_escapes_controls_in_ledger_names(case, capsys, control):
    seed(case, [("left" + control + "right", {})])
    code, out, _ = invoke(case, capsys, STATUS)
    assert code == 0 and "unknown 1" in out
    assert any("left" in line and "right" in line and line.isprintable() for line in out.splitlines())

def test_empty_recovery_appends_two_events_per_attempt(case, capsys):
    for _ in range(2):
        code, out, _ = invoke(case, capsys, RECOVER)
        assert code == 0 and out.split() == "resolved 0 same 0 other 0 unknown 0".split()
    assert [row["type"] for row in events(case.log)] == [START, END, START, END]
    assert not (case.ws / "audit/run.log").exists()

def test_recovery_uses_explicit_workspace_and_custom_log_without_an_image(case, capsys, monkeypatch):
    seed(case, [(A, {"host": HOST})])
    case.fake.configure(image_missing=True, require_host=HOST)
    monkeypatch.chdir(case.ws.parent)
    path = case.ws.parent / "logs/custom.log"
    code, out, _ = invoke(case, capsys, RECOVER, "--log", path, "--workspace", case.ws)
    assert code == 0 and "resolved 1" in out
    assert not case.fake.containers() and "image inspect" not in case.fake.subcommands()
    assert not case.log.exists()
    start, end = events(path)
    assert start["type"] == START and end["type"] == END
    assert start["data"]["same"] == 1 and end["data"]["same"] == 0
    assert end["data"]["resolved"] == [A] and end["data"]["error"] is None

@pytest.mark.parametrize("include", [False, True])
def test_recovery_never_touches_other_endpoints_and_audits_the_choice(case, capsys, include):
    seed(case, [(A, {"host": HOST}), (B, {"host": OTHER}), (C, {})])
    flags = ["--include-unknown"] if include else []
    code, out, err = invoke(case, capsys, RECOVER, *flags)
    assert code == 1 and "cleanup_pending" in err
    assert out.split() == f"resolved {1 + include} same 0 other 1 unknown {int(not include)}".split()
    assert case.fake.containers() == ([B] if include else [B, C])
    assert all(B not in argv for argv in case.fake.argvs())
    start, end = events(case.log)
    for data in (start["data"], end["data"]):
        assert data["include_unknown"] is include and data["other"] == 1
    assert start["data"]["unknown"] == 1 and end["data"]["unknown"] == int(not include)
    assert sorted(end["data"]["resolved"]) == ([A, C] if include else [A])
    assert end["data"]["error"] == "cleanup_pending"

def test_include_unknown_still_requires_matching_labels(case, capsys):
    seed(case, [(C, {})], owned=False)
    code, out, _ = invoke(case, capsys, RECOVER, "--include-unknown")
    assert code == 1 and "unknown 1" in out
    assert "inspect" in case.fake.subcommands() and "rm" not in case.fake.subcommands()
    assert case.fake.containers() == [C]

@pytest.mark.parametrize("reason", ["busy", "sandbox_unavailable"])
def test_backend_errors_leave_a_complete_audit_pair(case, capsys, reason):
    seed(case, [(A, {"host": HOST})])
    with (case.state / "sandbox.lock").open("a") as lock:
        if reason == "busy":
            fcntl.flock(lock, fcntl.LOCK_EX)
        else:
            case.fake.configure(info_exit=1)
        code, out, err = invoke(case, capsys, RECOVER)
    assert code == 1 and reason in err and "same 1" in out
    assert case.fake.containers() == [A]
    start, end = events(case.log)
    assert start["type"] == START and end["type"] == END
    assert end["data"]["error"] == reason and end["data"]["resolved"] == []

@pytest.mark.parametrize("problem", ["corrupt", "directory", "locked", "symlink"])
def test_unusable_or_locked_log_prevents_recovery(case, capsys, problem):
    seed(case, [(A, {"host": HOST})])
    case.log.parent.mkdir()
    with case.log.open("a") as lock:
        if problem == "locked":
            fcntl.flock(lock, fcntl.LOCK_EX)
        elif problem == "symlink":
            case.log.unlink()
            target = case.ws / "other.log"
            target.touch()
            case.log.symlink_to(target)
        elif problem == "directory":
            case.log.unlink()
            case.log.mkdir()
        else:
            case.log.write_text("MARKER\n", encoding="utf-8")
        code, _, err = invoke(case, capsys, RECOVER)
    assert code == 1 and err
    if problem == "locked":
        assert "busy" in err and case.log.read_bytes() == b""
    if problem == "symlink":
        assert target.read_bytes() == b""
    assert not case.fake.calls() and case.fake.containers() == [A]

@pytest.mark.parametrize("event", [START, END])
@pytest.mark.parametrize("exception", [OSError("MARKER"), AuditLogError("bad_entry", "MARKER")])
def test_append_failure_before_or_after_cleanup_is_reported(case, capsys, monkeypatch, event, exception):
    seed(case, [(A, {"host": HOST})])
    append = AuditLog.append

    def fail_at(log, type_, data):
        if type_ == event:
            raise exception
        return append(log, type_, data)

    monkeypatch.setattr(AuditLog, "append", fail_at)
    code, out, err = invoke(case, capsys, RECOVER)
    assert code == 1 and "log" in err
    if event == START:
        assert not case.fake.calls() and case.fake.containers() == [A]
    else:
        assert not case.fake.containers() and "after" in err and "resolved 1" in out
        assert "missing" in err
        assert [row["type"] for row in events(case.log)] == [START]

def test_partial_recovery_reports_the_difference_even_if_the_backend_raises(case, capsys, monkeypatch):
    seed(case, [(A, {"host": HOST}), (B, {"host": HOST})])

    def partial(self, *, include_unknown=False):
        self._append(A, "removed")
        raise SandboxError("sandbox_unavailable", "MARKER")

    monkeypatch.setattr(DockerSandbox, "recover", partial)
    code, out, err = invoke(case, capsys, RECOVER)
    assert code == 1 and "sandbox_unavailable" in err
    assert "resolved 1" in out and "same 1" in out
    start, end = events(case.log)
    assert start["data"]["same"] == 2
    assert end["data"]["resolved"] == [A] and end["data"]["same"] == 1
    assert end["data"]["error"] == "sandbox_unavailable"

def test_start_event_is_durable_and_log_stays_locked_during_cleanup(case, capsys, monkeypatch):
    seen = []

    def check(self, *, include_unknown=False):
        seen.append(events(case.log)[0]["type"])
        with case.log.open("a") as handle, pytest.raises(BlockingIOError):
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        raise SandboxError("busy", "MARKER")

    monkeypatch.setattr(DockerSandbox, "recover", check)
    code, _, err = invoke(case, capsys, RECOVER)
    assert code == 1 and "busy" in err and seen == [START]

@pytest.mark.parametrize("enabled,pending", [(True, True), (True, False), (False, True)])
def test_run_warns_only_for_pending_sandbox_entries_and_never_auto_recovers(case, enabled, pending):
    if pending:
        seed(case, [(A, {"host": HOST}), (B, {"host": OTHER}), (C, {})])
    scenario = case.ws.parent / "scenario.yaml"
    scenario.write_text("version: 1\nagents:\n  - {id: coder_1, role: coder, kind: mock}\n", encoding="utf-8")
    scenario.chmod(0o600)
    args = [sys.executable, "-B", "-m", "harness", "run", case.policy, "--scenario", str(scenario)]
    if enabled:
        args.append("--sandbox")
    result = subprocess.run(args, input="quit\n", capture_output=True, text=True, timeout=10,
                            env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert result.returncode == 0, result.stderr
    lines = [line for line in result.stderr.splitlines() if STATUS in line]
    if enabled and pending:
        assert len(lines) == 1 and "3" in lines[0] and HOST not in lines[0]
    else:
        assert not lines
    assert not case.fake.calls() and not case.log.exists()
