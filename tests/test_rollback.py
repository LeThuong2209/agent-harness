import io
import json
import os
import signal
import subprocess
import sys
from types import SimpleNamespace
import pytest
from harness import checkpoint as cp
from harness.auditlog import verify
from harness.checkpoint import CheckpointError
from harness.console import Console
from harness.gateway import GatewayError, Status
from harness.policy import parse_policy
from test_apply import B, T, code_of, data, worked
from test_checkpoint import EDIT, applied, case, create, folder, refuse, scan, state
from test_cli_run import POLICY, ROOT, Session, args_for, run_cli
from test_console import FakeBus, FakeLog
from test_draft import A, NEW, content, dgw, policy
from test_gateway import FlakyLog, ctx, delete, make, outside, policy_data, read, write, ws

# Bước G: liệt kê, rollback một checkpoint hoặc cả task, xóa checkpoint, và rollback ngoài phiên.

def push(gw, task, *actions):
    """Làm trong bản nháp rồi áp dụng; trả về mã checkpoint."""
    for action in actions:
        assert gw.execute(ctx(task=task), action).status is Status.EXECUTED
    return gw.apply_changes(task, gw.changes(task).digest, "human").checkpoint

def put_journal(ws, name, value):
    (ws / ".harness/checkpoints" / name / "journal").write_text(json.dumps({"state": value}) + "\n")

# ---------- module: thứ tự ----------

def again(case):
    """Áp dụng một lần nữa lên cùng tệp EDIT: bản cũ là bản hiện tại của workspace."""
    from_, to = (case.ws / EDIT).read_bytes(), b"third"
    mode = (case.ws / EDIT).stat().st_mode & 0o777
    change = cp.Change(EDIT, "modified", cp._sha(from_), cp._sha(to), mode, mode)
    made = cp.create(case.fd, "task_2", SimpleNamespace(base="b", changes=(change,), hash=cp._diff_hash("b", (change,))), lambda path: to, ())
    cp.apply(case.fd, made.id)
    return made

def test_a_newer_checkpoint_on_the_same_file_goes_first(case):
    first = applied(case)
    second = again(case)
    before = scan(case.ws)
    assert refuse("newer_first", cp.restore, case.fd, first.id).checkpoints == (second.id,)
    assert scan(case.ws) == before and state(case, first) == "applied"
    cp.restore(case.fd, second.id)
    cp.restore(case.fd, first.id)
    assert scan(case.ws) == case.before

def test_the_order_holds_even_when_the_content_happens_to_match(case):
    first, second = applied(case), again(case)
    (case.ws / EDIT).write_bytes(case.read(EDIT))
    refuse("newer_first", cp.restore, case.fd, first.id)

def test_a_newer_checkpoint_that_is_only_prepared_does_not_block(case):
    first = applied(case)
    data_ = (case.ws / EDIT).read_bytes()
    change = cp.Change(EDIT, "modified", cp._sha(data_), cp._sha(b"z"), 0o755, 0o755)
    cp.create(case.fd, "t", SimpleNamespace(base="b", changes=(change,), hash=cp._diff_hash("b", (change,))), lambda path: b"z", ())
    cp.restore(case.fd, first.id)
    assert scan(case.ws) == case.before

def test_a_newer_damaged_checkpoint_blocks_because_its_files_are_unknown(case):
    first, second = applied(case), again(case)
    folder(case, f"{second.id}/manifest.json").write_text("{}")
    assert refuse("newer_first", cp.restore, case.fd, first.id).checkpoints == (second.id,)

def test_names_that_differ_only_in_case_are_the_same_file(case):
    first = applied(case)
    path = EDIT.upper()
    change = cp.Change(path, "modified", "a" * 64, "b" * 64, 0o644, 0o644)
    second = cp.Checkpoint("cp_0002", "t", "b", "d", (change,), "applied")
    assert cp._blockers([cp.load(case.fd, first.id), second], first.id) == ["cp_0002"]

# ---------- module: xóa ----------

@pytest.mark.parametrize("prepare", [create, applied])
def test_drop_removes_the_whole_checkpoint(case, prepare):
    made = prepare(case)
    before = scan(case.ws)
    cp.drop(case.fd, made.id)
    assert cp.list_all(case.fd) == [] and scan(case.ws) == before
    assert not [n for n in os.listdir(folder(case)) if n.startswith((".tmp-", "cp_"))]
    refuse("unknown_checkpoint", cp.restore, case.fd, made.id)

@pytest.mark.parametrize("value", ["applying", "restoring"])
@pytest.mark.parametrize("damaged", [False, True])
def test_an_unfinished_checkpoint_cannot_be_dropped(case, value, damaged):
    made = applied(case)
    folder(case, f"{made.id}/journal").write_text(json.dumps({"state": value}))
    if damaged:
        folder(case, f"{made.id}/manifest.json").write_text("{}")
    refuse("unfinished", cp.drop, case.fd, made.id)
    assert folder(case, f"{made.id}/old").exists()

def test_a_damaged_checkpoint_that_had_finished_can_be_dropped(case):
    made = applied(case)
    folder(case, f"{made.id}/manifest.json").write_text("{}")
    cp.drop(case.fd, made.id)
    assert cp.list_all(case.fd) == []

@pytest.mark.parametrize("name", ["cp_0009", "../x", "", None])
def test_only_a_known_checkpoint_can_be_dropped(case, name):
    applied(case)
    refuse("unknown_checkpoint", cp.drop, case.fd, name)

def test_an_id_is_never_used_again(case):
    applied(case)
    cp.drop(case.fd, create_after_restore(case).id)
    assert create(case).id == "cp_0003"

def create_after_restore(case):
    cp.restore(case.fd, "cp_0001")
    return create(case)

@pytest.mark.parametrize("value", ["", "x", "-5", "9" * 40])
def test_a_damaged_counter_is_refused_instead_of_reusing_an_id(case, value):
    made = create(case)
    cp.drop(case.fd, made.id)
    folder(case, "last").write_text(value)
    refuse("tampered", create, case)

def test_a_drop_that_fails_can_be_repeated_and_the_rest_is_cleaned(case, monkeypatch):
    made = applied(case)
    real = cp.shutil.rmtree
    monkeypatch.setattr(cp.shutil, "rmtree", lambda *args, **kwargs: None)
    cp.drop(case.fd, made.id)
    monkeypatch.setattr(cp.shutil, "rmtree", real)
    assert cp.list_all(case.fd) == []
    (case.ws / EDIT).write_text("old edit")
    (case.ws / EDIT).chmod(0o640)
    (case.ws / "src/gone.py").write_text("old gone")
    (case.ws / "src/gone.py").chmod(0o640)
    (case.ws / "src/new.py").unlink()
    create(case)
    assert not [n for n in os.listdir(folder(case)) if n.startswith(".tmp-")]

# ---------- Gateway ----------

def test_the_list_shows_every_checkpoint_with_its_size(dgw):
    first = push(dgw, "task_1", write(A, "x" * 9000))
    second = push(dgw, "task_2", write(NEW))
    items = dgw.checkpoints()
    assert [(c.id, c.task_id, len(c.changes), c.state) for c, _ in items] == [(first, "task_1", 1, "applied"), (second, "task_2", 1, "applied")]
    assert all(size > 0 for _, size in items)

def test_listing_creates_nothing(make, ws):
    assert make(policy=policy()).checkpoints() == () and not (ws / ".harness").exists()

def test_rollback_brings_the_workspace_back_and_is_logged(dgw, ws, events):
    before = content(ws)
    worked(dgw)
    made = dgw.apply_changes("task_1", dgw.changes("task_1").digest, "human").checkpoint
    assert dgw.rollback(made, "human") == 3 and content(ws) == before
    assert data(events, "rollback_started") == [{"checkpoint": made, "task_id": "task_1", "by": "human"}]
    assert data(events, "rolled_back") == [{"checkpoint": made, "task_id": "task_1", "by": "human", "files": 3}]

def test_rolling_back_twice_changes_nothing_more(dgw, ws):
    made = push(dgw, "task_1", write(A))
    dgw.rollback(made, "human")
    (ws / A).write_text("owner")
    assert dgw.rollback(made, "human") == 0 and (ws / A).read_text() == "owner"

def test_an_edit_of_the_owner_is_never_lost(dgw, ws, events, alerts):
    made = push(dgw, "task_1", write(A), write(NEW))
    (ws / A).write_text("owner")
    before = content(ws)
    with pytest.raises(CheckpointError) as caught:
        dgw.rollback(made, "human")
    assert caught.value.code == "conflict" and caught.value.paths == (A,) and content(ws) == before
    assert data(events, "rollback_failed")[0]["error"] == "conflict" and alerts("restore_needed") == [] and not dgw.halted

def test_two_tasks_in_turn_are_rolled_back_in_order(dgw, ws):
    before = content(ws)
    first = push(dgw, "task_1", write(A, "one"))
    second = push(dgw, "task_2", write(A, "two"))
    assert code_of(dgw.rollback, first, "human") == "newer_first"
    dgw.rollback(second, "human")
    assert (ws / A).read_text() == "one"
    dgw.rollback(first, "human")
    assert content(ws) == before

def test_tasks_on_different_files_need_no_order(dgw, ws):
    first = push(dgw, "task_1", write(A, "one"))
    push(dgw, "task_2", write(NEW))
    dgw.rollback(first, "human")
    assert (ws / A).read_text() == "old" and (ws / NEW).exists()

def test_a_partial_rollback_is_reported_and_can_be_finished(dgw, ws, alerts, monkeypatch):
    before = content(ws)
    worked(dgw)
    made = dgw.apply_changes("task_1", dgw.changes("task_1").digest, "human").checkpoint
    real, seen = os.replace, []

    def replace(*args, **kwargs):
        raise OSError("disk")

    monkeypatch.setattr(os, "replace", replace)
    assert code_of(dgw.rollback, made, "human") == "io_error"
    assert alerts("restore_needed")[0]["checkpoint"] == made and dgw.leftovers().checkpoints == (made,)
    monkeypatch.setattr(os, "replace", real)
    dgw.rollback(made, "human")
    assert content(ws) == before and dgw.leftovers().checkpoints == ()

def test_a_stopped_apply_can_be_undone_and_unblocks_the_next(dgw, ws):
    made = push(dgw, "task_1", write(A))
    put_journal(ws, made, "applying")
    dgw.execute(ctx(task="task_2"), write(NEW))
    assert code_of(dgw.apply_changes, "task_2", dgw.changes("task_2").digest, "human") == "unfinished"
    dgw.rollback(made, "human")
    assert (ws / A).read_text() == "old"
    assert dgw.apply_changes("task_2", dgw.changes("task_2").digest, "human").files == 1

def test_an_open_draft_is_left_alone(dgw):
    made = push(dgw, "task_1", write(A))
    dgw.execute(ctx(), write(NEW))
    draft = dgw.draft("task_1")
    dgw.rollback(made, "human")
    assert dgw.draft("task_1") == draft and (draft.root / NEW).exists()

def test_a_path_in_a_forbidden_zone_is_never_written(make, ws, monkeypatch):
    gw = make(policy=policy(), drafts=True)
    made = push(gw, "task_1", write(A))
    strict = make(policy=parse_policy(policy_data(approval=(), forbidden=("policy/**", "secrets/**", ".harness/**", "audit/**", "workspace/src/a.py"))))
    assert code_of(strict.rollback, made, "human") == "unsafe_path" and (ws / A).read_text() == "new"

@pytest.mark.parametrize("name", ["rollback", "drop_checkpoint"])
def test_someone_must_be_named_and_the_checkpoint_known(dgw, name):
    made = push(dgw, "task_1", write(A))
    assert code_of(getattr(dgw, name), made, " ") == "bad_approver"
    assert code_of(getattr(dgw, name), "cp_0099", "human") == "unknown_checkpoint"

def test_nothing_is_written_when_the_rollback_cannot_be_logged(make, log, ws):
    flaky = FlakyLog(log)
    gw = make(policy=policy(), drafts=True, audit=flaky)
    made = push(gw, "task_1", write(A))
    flaky.fail_types.add("rollback_started")
    assert code_of(gw.rollback, made, "human") == "log_failed" and (ws / A).read_text() == "new"

def test_a_rollback_that_cannot_be_logged_stops_the_gateway(make, log, ws):
    flaky = FlakyLog(log)
    gw = make(policy=policy(), drafts=True, audit=flaky)
    made = push(gw, "task_1", write(A))
    flaky.fail_types.add("rolled_back")
    assert code_of(gw.rollback, made, "human") == "effect_unlogged" and gw.halted
    assert code_of(gw.checkpoints) == "halted"

def test_dropping_is_logged_first_and_after(dgw, events, ws):
    made = push(dgw, "task_1", write(A))
    dgw.drop_checkpoint(made, "human")
    assert dgw.checkpoints() == () and (ws / A).read_text() == "new"
    assert data(events, "checkpoint_drop_started") == data(events, "checkpoint_dropped") == [{"checkpoint": made, "by": "human"}]

def test_an_unfinished_checkpoint_is_not_dropped(dgw, ws):
    made = push(dgw, "task_1", write(A))
    put_journal(ws, made, "applying")
    assert code_of(dgw.drop_checkpoint, made, "human") == "unfinished" and len(dgw.checkpoints()) == 1

def test_the_checkpoints_of_a_task_come_newest_first(dgw):
    ids = [push(dgw, "task_1", write(A, "one")), push(dgw, "task_2", write(NEW)), push(dgw, "task_1", write(A, "two"))]
    assert dgw.task_checkpoints("task_1") == (ids[2], ids[0])
    dgw.rollback(ids[2], "human")
    assert dgw.task_checkpoints("task_1") == (ids[0],) and dgw.task_checkpoints("task_9") == ()

# ---------- console ----------

@pytest.fixture
def typed(dgw):
    def run(line, gateway=None):
        out = io.StringIO()
        Console(FakeBus(), gateway or dgw, FakeLog(), out).handle(line)
        return out.getvalue().splitlines()
    return run

def test_the_console_lists_checkpoints(typed, dgw):
    assert typed("checkpoints") == ["no checkpoints"]
    made = push(dgw, "task_1", write(A))
    line, = typed("checkpoints")
    assert line.startswith(f"{made} task=task_1 files=1 state=applied size=")

def test_the_console_shows_a_damaged_checkpoint(typed, dgw, ws):
    made = push(dgw, "task_1", write(A))
    (ws / ".harness/checkpoints" / made / "manifest.json").write_text("{}")
    line, = typed("checkpoints")
    assert line.startswith(f"{made} task=? files=? state=damaged")

def test_the_console_rolls_back_one(typed, dgw, ws):
    made = push(dgw, "task_1", write(A))
    assert typed(f"rollback {made}") == [f"ok rollback {made} files=1"] and (ws / A).read_text() == "old"
    assert typed(f"rollback {made}") == [f"ok rollback {made} files=0"]

def test_the_console_names_what_must_go_first(typed, dgw):
    first, second = push(dgw, "task_1", write(A, "one")), push(dgw, "task_2", write(A, "two"))
    assert typed(f"rollback {first}") == ["error newer_first", f"  roll back or drop {second} first"]

def test_the_console_rolls_back_a_whole_task(typed, dgw, ws):
    before = content(ws)
    ids = [push(dgw, "task_1", write(A, "one")), push(dgw, "task_1", write(A, "two"), write(NEW))]
    assert typed("rollback-task task_1") == [
        f"ok rollback {ids[1]} files=2", f"ok rollback {ids[0]} files=1", "ok rollback-task task_1 done=2/2"]
    assert content(ws) == before
    assert typed("rollback-task task_1") == ["nothing to roll back in task_1"]

def test_a_task_rollback_stops_at_the_first_problem_and_says_how_far_it_got(typed, dgw, ws):
    ids = [push(dgw, "task_1", write(A, "one")), push(dgw, "task_1", write(NEW))]
    (ws / A).write_text("owner")
    assert typed("rollback-task task_1") == [
        f"ok rollback {ids[1]} files=1", f"stopped at {ids[0]} done=1/2", "error conflict", f"  {A}"]
    assert (ws / A).read_text() == "owner" and not (ws / NEW).exists()

def test_the_console_drops_a_checkpoint(typed, dgw):
    made = push(dgw, "task_1", write(A))
    assert typed(f"drop-checkpoint {made}") == [f"ok drop-checkpoint {made}"] and typed("checkpoints") == ["no checkpoints"]

@pytest.mark.parametrize("line", ["checkpoints x", "rollback", "rollback a b", "rollback-task", "drop-checkpoint", "drop-checkpoint a/b"])
def test_wrong_arguments_are_refused(typed, line):
    assert typed(line) == ["error bad_arguments"]

# ---------- ngoài phiên ----------

@pytest.fixture
def outer(tmp_path, make, ws):
    gw = make(policy=policy(), drafts=True)
    before = content(ws)
    made = push(gw, "task_1", write(A), write(NEW))
    log = tmp_path / "rollback.log"
    return SimpleNamespace(gw=gw, before=before, made=made, log=log, args=("rollback", POLICY, made, "--workspace", ws, "--log", log))

def logged(path):
    assert verify(path) > 0
    return [json.loads(line)["type"] for line in path.read_text(encoding="utf-8").splitlines()]

@pytest.mark.parametrize("value", ["applied", "applying", "restoring"])
def test_another_process_can_roll_back(outer, ws, value):
    put_journal(ws, outer.made, value)
    result = run_cli(*outer.args)
    assert (result.returncode, result.stdout) == (0, f"ok rollback {outer.made} files=2\n"), result.stderr
    assert content(ws) == outer.before and logged(outer.log) == ["rollback_started", "rolled_back"]

def test_the_command_reports_a_conflict(outer, ws):
    (ws / A).write_text("owner")
    result = run_cli(*outer.args)
    assert result.returncode == 1 and result.stderr.splitlines() == ["error conflict", f"  {A}"]
    assert (ws / A).read_text() == "owner" and logged(outer.log) == ["rollback_started", "rollback_failed"]

@pytest.mark.parametrize("change", [lambda a: a[:2], lambda a: (*a, "x"), lambda a: (*a, "--log", "y"), lambda a: (*a, "--draft"), lambda a: a[:-1]])
def test_a_wrong_command_line_shows_the_usage(outer, ws, change):
    result = run_cli(*change(outer.args))
    assert result.returncode == 2 and "harness rollback <policy> <checkpoint>" in result.stderr
    assert (ws / A).read_text() == "new" and not outer.log.exists()

def test_an_unusable_log_stops_the_command_first(outer, ws):
    outer.log.write_text("garbage\n")
    assert run_cli(*outer.args).returncode == 1 and (ws / A).read_text() == "new"

def test_an_unknown_policy_stops_the_command_first(outer, ws, tmp_path):
    result = run_cli("rollback", tmp_path / "none.yaml", *outer.args[2:])
    assert result.returncode == 2 and (ws / A).read_text() == "new" and not outer.log.exists()

KILLED = """
import os, signal, sys
from harness import checkpoint as cp
real, seen = getattr(os, sys.argv[3]), []
def wrapped(*args, **kwargs):
    if len(seen) == int(sys.argv[4]):
        os.kill(os.getpid(), signal.SIGKILL)
    seen.append(1)
    return real(*args, **kwargs)
fd = os.open(sys.argv[1], os.O_RDONLY)
setattr(os, sys.argv[3], wrapped)
cp.restore(fd, sys.argv[2])
"""

@pytest.mark.parametrize("name, after", [("replace", 0), ("unlink", 0), ("fsync", 1), ("fsync", 3)])
def test_a_rollback_that_was_really_killed_is_finished_by_another_process(outer, ws, name, after):
    dead = subprocess.run([sys.executable, "-c", KILLED, str(ws), outer.made, name, str(after)], cwd=ROOT, timeout=60)
    assert dead.returncode == -signal.SIGKILL
    result = run_cli(*outer.args)
    assert result.returncode == 0, result.stderr
    assert content(ws) == outer.before

def test_a_failed_drop_is_logged(dgw, ws, events):
    made = push(dgw, "task_1", write(A))
    put_journal(ws, made, "applying")
    assert code_of(dgw.drop_checkpoint, made, "human") == "unfinished"
    assert data(events, "checkpoint_drop_failed") == [{"checkpoint": made, "by": "human", "error": "unfinished"}]

def test_something_that_is_not_a_checkpoint_does_not_break_the_list(dgw, ws):
    made = push(dgw, "task_1", write(A))
    (ws / ".harness/checkpoints/cp_0007").write_text("x")
    assert [(c.id, c.state) for c, _ in dgw.checkpoints()] == [(made, "applied"), ("cp_0007", "damaged")]

def test_an_unknown_name_never_reaches_the_log(dgw, log_path):
    push(dgw, "task_1", write(A))
    for call in (dgw.rollback, dgw.drop_checkpoint):
        assert code_of(call, "MARKER", "human") == "unknown_checkpoint"
    assert "MARKER" not in log_path.read_text(encoding="utf-8")

def test_a_counter_left_half_written_is_cleaned_by_the_next_checkpoint(case):
    create(case)
    folder(case, ".tmp-0123").write_text("1")
    assert create(case).id == "cp_0002" and not folder(case, ".tmp-0123").exists()

# ---------- sau rà soát của Codex (CX-117) ----------

@pytest.mark.parametrize("path", [A, NEW])
def test_a_direct_write_of_another_session_is_never_overwritten(dgw, make, ws, monkeypatch, path):
    # Phiên kia không bật nháp nên ghi thẳng; nó tới đúng giữa lần so cuối và lúc rollback thay tệp.
    made = push(dgw, "task_1", write(A), write(NEW))
    other, results, real = make(policy=policy()), [], cp._look

    def look(parent, leaf):
        found = real(parent, leaf)
        if leaf == path.rsplit("/", 1)[1]:
            results.append(other.execute(ctx(task="task_2"), write(path, "agent")))
        return found

    monkeypatch.setattr(cp, "_look", look)
    dgw.rollback(made, "human")
    assert results and all((r.status, r.error) == (Status.FAILED, "busy") for r in results)
    monkeypatch.undo()
    assert other.execute(ctx(task="task_2"), write(path, "agent")).status is Status.EXECUTED

def test_a_direct_write_in_progress_makes_the_rollback_wait_for_another_try(dgw, make, ws, monkeypatch):
    made = push(dgw, "task_1", write(A))
    other, codes = make(policy=policy()), []
    real = other._write

    def slow(*args):
        codes.append(code_of(dgw.rollback, made, "human"))
        return real(*args)

    monkeypatch.setattr(other, "_write", slow)
    assert other.execute(ctx(task="task_2"), write(A, "agent")).status is Status.EXECUTED
    assert codes == ["busy"] and (ws / A).read_text() == "agent"
    assert code_of(dgw.rollback, made, "human") == "conflict"

def test_direct_reads_and_drafts_need_no_lock(dgw, make, ws):
    fd = os.open(ws, os.O_RDONLY)
    cp.fcntl.flock(fd, cp.fcntl.LOCK_EX)
    assert make(policy=policy()).execute(ctx(), read(A)).status is Status.EXECUTED
    assert dgw.execute(ctx(), write(A)).status is Status.EXECUTED
    os.close(fd)

def test_a_drop_whose_last_sync_fails_is_still_a_drop(dgw, monkeypatch, ws):
    made = push(dgw, "task_1", write(A))
    real, gone = os.fsync, ws / ".harness/checkpoints" / made

    def fsync(fd):
        if not gone.exists():
            raise OSError("disk")
        return real(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    cp_fd = os.open(ws, os.O_RDONLY)
    cp.drop(cp_fd, made)
    os.close(cp_fd)
    monkeypatch.undo()
    assert dgw.checkpoints() == ()

def test_a_very_long_journal_still_tells_the_last_state(case):
    made = applied(case)
    with open(folder(case, f"{made.id}/journal"), "ab") as handle:
        handle.write(b"\n" * (cp._MAX_MANIFEST_BYTES + 10) + b'{"state": "applied"}\n')
    assert state(case, made) == "applied"
    cp.restore(case.fd, made.id)
    assert state(case, made) == "restored" and scan(case.ws) == case.before

def test_a_log_used_by_a_session_is_refused(outer, ws, tmp_path):
    fd = os.open(outer.log, os.O_RDWR | os.O_CREAT, 0o600)
    cp.fcntl.flock(fd, cp.fcntl.LOCK_EX)
    scenario = tmp_path / "s.yaml"
    scenario.write_text("version: 1\nagents:\n  - {id: coder_1, role: coder, kind: mock}\n")
    scenario.chmod(0o600)
    env = {"scenario": scenario, "log": outer.log, "workspace": ws}
    for args in (outer.args, args_for(env)):
        result = run_cli(*args, stdin="quit\n")
        assert result.returncode != 0 and "busy" in result.stderr
    os.close(fd)
    assert (ws / A).read_text() == "new" and outer.log.read_text() == ""
    assert run_cli(*args_for(env), stdin="quit\n").returncode == 0

def test_a_running_session_holds_its_log(outer, ws, tmp_path):
    scenario = tmp_path / "s.yaml"
    scenario.write_text("version: 1\nagents:\n  - {id: coder_1, role: coder, kind: mock}\n")
    scenario.chmod(0o600)
    run = Session(args_for({"scenario": scenario, "log": outer.log, "workspace": ws}))
    run.send("state none")
    run.wait_for(lambda line: line.startswith("error"))
    result = run_cli(*outer.args)
    assert result.returncode == 1 and "busy" in result.stderr and (ws / A).read_text() == "new"
    run.send("quit")
    assert run.close() == 0 and verify(outer.log) > 0

def test_the_workspace_lock_is_released_even_while_the_folder_stays_open(case):
    applied(case)
    refuse("bad_state", cp.apply, case.fd, "cp_0001")
    other = os.open(case.ws, os.O_RDONLY)
    cp.fcntl.flock(other, cp.fcntl.LOCK_EX | cp.fcntl.LOCK_NB)
    os.close(other)
