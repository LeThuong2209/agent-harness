import os
import shutil
import stat
import pytest
from harness import checkpoint as cp
from harness import draft as draft_module
from harness import gateway as gateway_module
from harness import sandbox as sb
from harness import snapshot as snap
from harness.schema import AgentAction
from harness.bus import Bus, BusError
from harness.checkpoint import CheckpointError
from harness.gateway import GatewayError, Status
from harness.mock import MockAgent
from harness.policy import parse_policy
from harness.roles import Role
from test_draft import A, NEW, content, dgw, drafts_dir, policy
from test_gateway import FlakyLog, ShellProbe, c2_command, ctx, delete, make, outside, policy_data, read, write, ws

# Bước F: `changes`, `apply_changes`, `discard`. Chỉ chủ dự án gọi. Áp dụng đúng bản vừa xem, một lần, qua checkpoint.

B = "workspace/src/b.py"
T = "workspace/tests/t.py"
ZERO = "0" * 64

def code_of(func, *args):
    with pytest.raises(ValueError) as caught:
        func(*args)
    return caught.value.code

def worked(gw, task="task_1"):
    """Coder sửa A, tạo NEW, xóa B trong bản nháp."""
    for action in (write(A), write(NEW), delete(B)):
        assert gw.execute(ctx(task=task), action).status is Status.EXECUTED

def data(events, type_):
    return [e["data"] for e in events(type_)]

def root_fd(ws):
    return os.open(ws, os.O_RDONLY | os.O_DIRECTORY)

def states(ws):
    fd = root_fd(ws)
    try:
        return [c.state for c in cp.list_all(fd)]
    finally:
        os.close(fd)

# ---------- xem ----------

def test_changes_shows_every_file_with_both_versions(dgw):
    worked(dgw)
    review = dgw.changes("task_1")
    assert [(c.path, c.kind, old, new) for c, old, new in review.files] == [
        (A, "modified", b"old", b"new"), (B, "deleted", review.files[1][1], None), (NEW, "created", None, b"new")]
    assert review.files[1][1] is not None and len(review.digest) == 64 and review.draft == dgw.draft("task_1")

def test_looking_changes_nothing(dgw, ws):
    worked(dgw)
    before = content(ws)
    first = dgw.changes("task_1")
    assert dgw.changes("task_1") == first and content(ws) == before and not (ws / ".harness/checkpoints").exists()

def test_a_draft_without_changes_has_nothing_to_apply(dgw):
    dgw.execute(ctx(), read(A))
    review = dgw.changes("task_1")
    assert review.files == () and code_of(dgw.apply_changes, "task_1", review.digest, "human") == "no_changes"

@pytest.mark.parametrize("name", ["changes", "apply", "discard"])
def test_a_task_without_a_draft_is_refused(dgw, name):
    call = {"changes": lambda: dgw.changes("task_9"), "apply": lambda: dgw.apply_changes("task_9", ZERO, "human"),
            "discard": lambda: dgw.discard("task_9", "human")}[name]
    assert code_of(call) == "no_draft"

def test_a_draft_that_was_replaced_is_not_shown(dgw, outside):
    worked(dgw)
    root = dgw.draft("task_1").root
    root.rename(root.parent / "moved")
    shutil.copytree(root.parent / "moved", root)
    assert code_of(dgw.changes, "task_1") == "root_changed"

def test_a_change_outside_every_write_zone_is_not_shown(make):
    # Chỉ một chương trình khác trên máy làm được việc này; agent không ghi được vào đây.
    gw = make(policy=policy(), drafts=True)
    worked(gw)
    (gw.draft("task_1").root / "workspace/other.txt").write_text("planted")
    assert code_of(gw.changes, "task_1") == "unsafe_path"

def test_a_file_changed_while_it_is_shown_is_refused(dgw, monkeypatch):
    worked(dgw)
    real = snap.compute_diff

    def compute(store, base, work, **kwargs):
        diff = real(store, base, work, **kwargs)
        (work / A).write_text("later")
        return diff

    monkeypatch.setattr(snap, "compute_diff", compute)
    assert code_of(dgw.changes, "task_1") == "source_changed"

# ---------- áp dụng ----------

def test_apply_brings_the_whole_change_into_the_workspace(dgw, ws, events):
    worked(dgw)
    draft, before = dgw.draft("task_1"), content(ws)
    digest = dgw.changes("task_1").digest
    done = dgw.apply_changes("task_1", digest, "human")
    assert (done.checkpoint, done.files, done.passed, done.cleaned) == ("cp_0001", 3, False, True)
    now = content(ws)
    assert now[A][0] == b"new" and now[NEW][0] == b"new" and B not in now
    assert {p: v for p, v in now.items() if p not in (A, NEW)} == {p: v for p, v in before.items() if p not in (A, B)}
    started, = data(events, "apply_started")
    applied, = data(events, "applied")
    assert started == {"task_id": "task_1", "draft": draft.id, "diff": digest, "files": 3, "passed": False, "by": "human"}
    assert applied == {**started, "checkpoint": "cp_0001"}

def test_the_checkpoint_can_bring_the_workspace_back(dgw, ws):
    worked(dgw)
    before = content(ws)
    dgw.apply_changes("task_1", dgw.changes("task_1").digest, "human")
    fd = root_fd(ws)
    cp.restore(fd, "cp_0001")
    os.close(fd)
    assert content(ws) == before

def test_apply_closes_the_draft_and_the_next_action_starts_from_the_workspace(dgw, ws):
    worked(dgw)
    old = dgw.draft("task_1")
    dgw.apply_changes("task_1", dgw.changes("task_1").digest, "human")
    assert dgw.draft("task_1") is None and not old.root.parent.exists()
    (ws / A).write_text("owner")
    assert dgw.execute(ctx(), read(A)).data == "owner" and dgw.draft("task_1").id != old.id

def test_nothing_is_applied_without_looking_first(dgw, ws):
    worked(dgw)
    before, draft = content(ws), dgw.draft("task_1")
    digest = snap.compute_diff(draft.store, draft.base_id, draft.root).hash
    assert code_of(dgw.apply_changes, "task_1", digest, "human") == "not_reviewed"
    assert content(ws) == before

@pytest.mark.parametrize("digest", [ZERO, "", None, 5])
def test_another_hash_is_refused(dgw, ws, digest):
    worked(dgw)
    before = content(ws)
    dgw.changes("task_1")
    assert code_of(dgw.apply_changes, "task_1", digest, "human") == "not_reviewed" and content(ws) == before

def test_a_change_after_looking_is_refused_until_it_is_seen(dgw, ws):
    worked(dgw)
    before, digest = content(ws), dgw.changes("task_1").digest
    dgw.execute(ctx(), write(A, "sneaky"))
    assert code_of(dgw.apply_changes, "task_1", digest, "human") == "draft_changed"
    assert content(ws) == before and states(ws) == []
    dgw.apply_changes("task_1", dgw.changes("task_1").digest, "human")
    assert (ws / A).read_text() == "sneaky"

def test_the_hash_of_another_task_is_refused(dgw):
    worked(dgw)
    dgw.execute(ctx(task="task_2"), write(A, "two"))
    digest = dgw.changes("task_1").digest
    dgw.changes("task_2")
    assert code_of(dgw.apply_changes, "task_2", digest, "human") == "not_reviewed"

def test_a_review_is_used_up_by_a_failed_apply(dgw, ws):
    worked(dgw)
    digest = dgw.changes("task_1").digest
    (ws / A).write_text("owner")
    assert code_of(dgw.apply_changes, "task_1", digest, "human") == "conflict"
    assert code_of(dgw.apply_changes, "task_1", digest, "human") == "not_reviewed"

def test_an_applied_hash_cannot_be_used_again(dgw):
    worked(dgw)
    digest = dgw.changes("task_1").digest
    dgw.apply_changes("task_1", digest, "human")
    worked_again = dgw.execute(ctx(), read(A))
    assert worked_again.data == "new" and code_of(dgw.apply_changes, "task_1", digest, "human") == "not_reviewed"

def test_a_conflict_names_the_file_keeps_the_draft_and_writes_nothing(dgw, ws, events):
    worked(dgw)
    digest = dgw.changes("task_1").digest
    (ws / A).write_text("owner")
    before = content(ws)
    with pytest.raises(CheckpointError) as caught:
        dgw.apply_changes("task_1", digest, "human")
    assert caught.value.code == "conflict" and caught.value.paths == (A,)
    assert content(ws) == before and dgw.draft("task_1") is not None
    failed, = data(events, "apply_failed")
    assert failed["error"] == "conflict" and failed["checkpoint"] is None and data(events, "applied") == []

def test_two_tasks_that_touch_different_files_can_both_be_applied(dgw, ws):
    dgw.execute(ctx(), write(A, "one"))
    dgw.execute(ctx(task="task_2"), write(NEW, "two"))
    for task in ("task_1", "task_2"):
        dgw.apply_changes(task, dgw.changes(task).digest, "human")
    assert (ws / A).read_text() == "one" and (ws / NEW).read_text() == "two"

def test_a_failure_while_writing_undoes_everything_and_says_so(dgw, ws, events, monkeypatch):
    worked(dgw)
    before, digest = content(ws), dgw.changes("task_1").digest
    real, seen = os.replace, []

    def replace(*args, **kwargs):
        seen.append(args)
        if len(seen) == 1:
            raise OSError("disk")
        return real(*args, **kwargs)

    monkeypatch.setattr(os, "replace", replace)
    assert code_of(dgw.apply_changes, "task_1", digest, "human") == "apply_failed"
    assert content(ws) == before and dgw.draft("task_1") is not None and not dgw.halted
    assert data(events, "apply_failed")[0]["checkpoint"] == "cp_0001"

def test_an_unfinished_apply_raises_an_alert_and_blocks_the_next(dgw, ws, alerts, monkeypatch):
    worked(dgw)
    digest = dgw.changes("task_1").digest

    def apply(fd, checkpoint_id):
        folder = os.open(ws / ".harness/checkpoints" / checkpoint_id, os.O_RDONLY)
        cp._journal(folder, "applying")
        os.close(folder)
        raise CheckpointError("restore_needed", "x", (A,))

    with monkeypatch.context() as patch:
        patch.setattr(cp, "apply", apply)
        assert code_of(dgw.apply_changes, "task_1", digest, "human") == "restore_needed"
    assert alerts("restore_needed")[0]["checkpoint"] == "cp_0001"
    assert code_of(dgw.apply_changes, "task_1", dgw.changes("task_1").digest, "human") == "unfinished"

@pytest.mark.parametrize("by", ["", " ", None])
def test_someone_must_be_named(dgw, by):
    worked(dgw)
    digest = dgw.changes("task_1").digest
    assert code_of(dgw.apply_changes, "task_1", digest, by) == "bad_approver"
    assert code_of(dgw.discard, "task_1", by) == "bad_approver" and dgw.draft("task_1") is not None

def test_a_file_mode_is_applied_too(dgw, ws):
    (ws / A).chmod(0o755)
    dgw.execute(ctx(), write(A))
    dgw.apply_changes("task_1", dgw.changes("task_1").digest, "human")
    assert stat.S_IMODE((ws / A).stat().st_mode) == stat.S_IMODE((ws / A).lstat().st_mode) == 0o755

# ---------- log ----------

def test_nothing_is_written_when_the_start_cannot_be_logged(make, log, ws):
    flaky = FlakyLog(log)
    gw = make(policy=policy(), drafts=True, audit=flaky)
    worked(gw)
    before, digest = content(ws), gw.changes("task_1").digest
    flaky.fail_types.add("apply_started")
    assert code_of(gw.apply_changes, "task_1", digest, "human") == "log_failed"
    assert content(ws) == before and states(ws) == []

def test_an_apply_that_cannot_be_logged_stops_the_gateway(make, log, ws):
    flaky = FlakyLog(log)
    gw = make(policy=policy(), drafts=True, audit=flaky)
    worked(gw)
    digest = gw.changes("task_1").digest
    flaky.fail_types.add("applied")
    assert code_of(gw.apply_changes, "task_1", digest, "human") == "effect_unlogged"
    assert gw.halted and (ws / A).read_text() == "new"
    for call in (lambda: gw.changes("task_1"), lambda: gw.apply_changes("task_1", digest, "human"), lambda: gw.discard("task_1", "human")):
        assert code_of(call) == "halted"

def test_log_entries_never_hold_content_or_paths(dgw, log_path):
    dgw.execute(ctx(), write("workspace/src/MARKERNAME.py", "MARKERBODY"))
    seen = log_path.read_text(encoding="utf-8")
    dgw.apply_changes("task_1", dgw.changes("task_1").digest, "human")
    later = log_path.read_text(encoding="utf-8")[len(seen):]
    assert "applied" in later and "MARKER" not in later

# ---------- lệnh đã chạy trên đúng bản này chưa ----------

@pytest.fixture
def boxed(make, ws):
    probe = ShellProbe(ws)
    return make(policy=policy(), drafts=True, sandbox=probe), probe

def runs(gw):
    return [(r.command, r.exit_code) for r in gw.changes("task_1").runs]

def test_a_run_on_this_version_is_shown_and_counts(boxed, events):
    gw, _ = boxed
    worked(gw)
    gw.execute(ctx(), c2_command("-q"))
    review = gw.changes("task_1")
    assert [(r.command, r.exit_code) for r in review.runs] == [(("pytest", "-q"), 0)]
    assert gw.apply_changes("task_1", review.digest, "human").passed is True
    assert data(events, "applied")[0]["passed"] is True

def test_a_run_before_the_last_edit_does_not_count(boxed):
    gw, _ = boxed
    worked(gw)
    gw.execute(ctx(), c2_command("-q"))
    gw.execute(ctx(), write(A, "after the test"))
    assert runs(gw) == []

def test_undoing_an_edit_makes_the_run_count_again(boxed):
    gw, _ = boxed
    worked(gw)
    gw.execute(ctx(), c2_command("-q"))
    gw.execute(ctx(), write(A, "x"))
    gw.execute(ctx(), write(A))
    assert len(runs(gw)) == 1

def test_the_last_run_decides_and_every_run_is_shown(boxed):
    gw, probe = boxed
    worked(gw)
    gw.execute(ctx(), c2_command("-q"))
    probe.result = sb.SandboxResult(1, "failed", False, 0.25)
    gw.execute(ctx(), c2_command("-q", T))
    review = gw.changes("task_1")
    assert [r.exit_code for r in review.runs] == [0, 1]
    assert gw.apply_changes("task_1", review.digest, "human").passed is False

def test_a_run_that_did_not_finish_is_shown_but_does_not_pass(boxed):
    gw, probe = boxed
    worked(gw)
    probe.failure = sb.SandboxError("timeout", "x")
    gw.execute(ctx(), c2_command("-q"))
    review = gw.changes("task_1")
    assert [(r.exit_code, r.error) for r in review.runs] == [(None, "timeout")]
    assert gw.apply_changes("task_1", review.digest, "human").passed is False

def test_a_command_that_never_started_is_not_a_run(boxed, monkeypatch):
    gw, probe = boxed
    worked(gw)
    monkeypatch.setattr(gateway_module, "_valid_state", lambda *args: False)
    assert gw.execute(ctx(), c2_command("-q")).status is Status.FAILED and probe.calls == [] and runs(gw) == []

def test_a_run_by_a_role_that_cannot_see_the_change_does_not_count(make, ws):
    probe = ShellProbe(ws)
    rules = policy_data(approval=())
    rules["roles"]["verifier"]["fs_read"] = ["workspace/tests/**"]
    rules["roles"]["verifier"]["shell_allow"] = [{"program": "pytest", "rest": ["-q"]}]
    gw = make(policy=parse_policy(rules), drafts=True, sandbox=probe)
    worked(gw)
    assert gw.execute(ctx(Role.VERIFIER), c2_command("-q")).status is Status.EXECUTED
    assert set(probe.calls[0].files) == {T} and gw.changes("task_1").runs == ()

def test_runs_of_another_task_do_not_count(boxed):
    gw, _ = boxed
    worked(gw)
    worked(gw, "task_2")
    gw.execute(ctx(task="task_2"), c2_command("-q"))
    assert runs(gw) == []

def test_runs_are_forgotten_with_the_draft(boxed, ws):
    gw, _ = boxed
    gw.execute(ctx(), c2_command("-q"))
    gw.discard("task_1", "human")
    gw.execute(ctx(), read(A))
    assert runs(gw) == []

# ---------- bỏ bản nháp ----------

def test_discard_removes_the_draft_and_leaves_the_workspace(dgw, ws, events):
    worked(dgw)
    before, draft = content(ws), dgw.draft("task_1")
    done = dgw.discard("task_1", "human")
    assert (done.removed, done.cleaned) == (1, True)
    assert content(ws) == before and dgw.draft("task_1") is None and not draft.root.parent.exists()
    assert data(events, "draft_discarded") == [{"task_id": "task_1", "removed": 1, "cleaned": True, "by": "human"}]
    assert dgw.execute(ctx(), read(A)).data == "old"

def test_discard_makes_an_earlier_review_useless(dgw):
    worked(dgw)
    digest = dgw.changes("task_1").digest
    dgw.discard("task_1", "human")
    worked(dgw)
    assert code_of(dgw.apply_changes, "task_1", digest, "human") == "not_reviewed"

def test_a_replaced_draft_can_be_discarded_but_foreign_files_stay(dgw, outside, alerts):
    worked(dgw)
    root = dgw.draft("task_1").root
    root.rename(root.parent / "moved")
    root.mkdir()
    (root / "mine").write_text("owner")
    assert dgw.discard("task_1", "human").cleaned is False
    assert (root / "mine").read_text() == "owner" and dgw.draft("task_1") is None
    assert len(alerts("cleanup_pending")) == 1

def test_an_apply_that_cannot_remove_the_draft_still_counts(dgw, ws, alerts, monkeypatch):
    worked(dgw)
    digest = dgw.changes("task_1").digest
    monkeypatch.setattr(gateway_module, "remove_draft", lambda *args: False)
    assert dgw.apply_changes("task_1", digest, "human").cleaned is False
    assert (ws / A).read_text() == "new" and dgw.draft("task_1") is None and len(alerts("cleanup_pending")) == 1

# ---------- bản nháp của phiên cũ ----------

def end(gw):
    """Phiên kết thúc: khóa của nó được nhả (thoát tiến trình cũng vậy)."""
    gw.close()

def test_drafts_of_an_ended_session_are_listed_and_discarded(make, ws):
    old = make(policy=policy(), drafts=True)
    worked(old)
    worked(old, "task_2")
    end(old)
    gw = make(policy=policy(), drafts=True)
    assert gw.leftovers().drafts == ("task_1", "task_2")
    assert gw.discard("task_1", "human").removed == 1
    assert gw.leftovers().drafts == ("task_2",) and not old.draft("task_1").root.exists() and old.draft("task_2").root.exists()

def test_a_running_session_is_never_touched(make):
    other = make(policy=policy(), drafts=True)
    worked(other)
    gw = make(policy=policy(), drafts=True)
    assert gw.leftovers().drafts == () and code_of(gw.discard, "task_1", "human") == "no_draft"
    assert other.draft("task_1").root.exists()

def test_the_draft_of_this_session_goes_first(make):
    old = make(policy=policy(), drafts=True)
    worked(old)
    end(old)
    gw = make(policy=policy(), drafts=True)
    worked(gw)
    gw.discard("task_1", "human")
    assert old.draft("task_1").root.exists() and gw.draft("task_1") is None
    gw.discard("task_1", "human")
    assert not old.draft("task_1").root.exists()

def test_old_drafts_can_be_discarded_without_draft_mode(make):
    old = make(policy=policy(), drafts=True)
    worked(old)
    end(old)
    assert make(policy=policy()).discard("task_1", "human").removed == 1

def test_old_drafts_are_never_shown_or_applied(make):
    old = make(policy=policy(), drafts=True)
    worked(old)
    digest = old.changes("task_1").digest
    end(old)
    gw = make(policy=policy(), drafts=True)
    assert code_of(gw.changes, "task_1") == "no_draft" and code_of(gw.apply_changes, "task_1", digest, "human") == "no_draft"

def test_looking_for_leftovers_creates_nothing(make, ws):
    left = make(policy=policy()).leftovers()
    assert (left.drafts, left.unknown, left.checkpoints) == ((), 0, ()) and not (ws / ".harness").exists()

def test_a_draft_without_a_name_is_only_counted(make, ws):
    folder = ws / ".harness/drafts/0123abcd/0123456789abcdef"
    folder.mkdir(parents=True)
    left = make(policy=policy()).leftovers()
    assert (left.drafts, left.unknown) == ((), 1) and folder.exists()

def test_links_in_the_drafts_folder_are_not_followed(make, ws, outside):
    folder = ws / ".harness/drafts"
    folder.mkdir(parents=True)
    victim = outside / "0123456789abcdef"
    victim.mkdir()
    (victim / "task").write_text("task_1")
    (folder / "0123abcd").symlink_to(outside)
    gw = make(policy=policy())
    assert gw.leftovers().drafts == () and code_of(gw.discard, "task_1", "human") == "no_draft" and (victim / "task").exists()

def test_an_unfinished_checkpoint_is_reported(dgw, make, ws):
    worked(dgw)
    dgw.apply_changes("task_1", dgw.changes("task_1").digest, "human")
    assert make(policy=policy()).leftovers().checkpoints == ()
    (ws / ".harness/checkpoints/cp_0001/journal").write_text('{"state": "applying"}\n')
    assert make(policy=policy()).leftovers().checkpoints == ("cp_0001",)

# ---------- E0: danh tính thư mục nháp, báo khi không dọn được (CX-114) ----------

@pytest.mark.parametrize("which", ["work", "folder"])
def test_a_draft_folder_swapped_while_it_is_made_is_refused(dgw, ws, monkeypatch, which):
    real = draft_module._fill

    def fill(work, *args):
        real(work, *args)
        target = work if which == "work" else work.parent
        target.rename(target.parent / "moved")
        shutil.copytree(target.parent / "moved", target)

    monkeypatch.setattr(draft_module, "_fill", fill)
    result = dgw.execute(ctx(), read(A))
    assert (result.status, result.error) == (Status.FAILED, "root_changed") and dgw.draft("task_1") is None

def test_a_failed_draft_that_cannot_be_removed_is_reported(dgw, monkeypatch, alerts):
    def fill(*args):
        raise OSError("disk")

    def rmtree(*args, **kwargs):
        if not kwargs.get("ignore_errors"):
            raise OSError("disk")

    monkeypatch.setattr(draft_module, "_fill", fill)
    monkeypatch.setattr(shutil, "rmtree", rmtree)
    assert dgw.execute(ctx(), read(A)).error == "draft_failed"
    assert len(alerts("draft_failed")) == 1 and len(alerts("cleanup_pending")) == 1

def test_a_failed_draft_that_is_removed_raises_no_cleanup_alert(dgw, monkeypatch, alerts):
    monkeypatch.setattr(draft_module, "_fill", lambda *args: (_ for _ in ()).throw(OSError("disk")))
    dgw.execute(ctx(), read(A))
    assert len(alerts("draft_failed")) == 1 and alerts("cleanup_pending") == []

# ---------- qua bus: task còn việc thì từ chối ----------

def act(name, **args):
    return {"kind": "action", "action": name, "args": args}

@pytest.fixture
def bused(make, log):
    def build(*scripts, approval=()):
        gw = make(policy=policy(approval=approval), drafts=True)
        bus = Bus(log, gateway=gw)
        bus.register("coder_1", Role.CODER, MockAgent(list(scripts)))
        return bus, gw
    return build

def test_the_bus_applies_and_discards_when_the_task_is_quiet(bused, ws):
    bus, gw = bused([act("fs.write", path=A, content="new")], [], [act("fs.write", path=A, content="two")])
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    assert bus.apply_changes("task_1", gw.changes("task_1").digest, "human").files == 1 and (ws / A).read_text() == "new"
    bus.post_human("coder_1", "again", "task_1")
    bus.run()
    assert bus.discard_draft("task_1", "human").removed == 1 and (ws / A).read_text() == "new"

@pytest.mark.parametrize("held", [False, True])
def test_a_task_with_messages_to_deliver_is_busy(bused, ws, held):
    bus, gw = bused([act("fs.write", path=A, content="new")])
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    digest = gw.changes("task_1").digest
    if held:
        bus.pause("coder_1")
    bus.post_human("coder_1", "more", "task_1")
    if held:
        bus.run()
        assert bus.held == 1
    assert code_of(bus.apply_changes, "task_1", digest, "human") == "task_busy"
    assert code_of(bus.discard_draft, "task_1", "human") == "task_busy" and (ws / A).read_text() == "old"

def test_messages_of_another_task_do_not_matter(bused):
    bus, gw = bused([act("fs.write", path=A, content="new")])
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    bus.post_human("coder_1", "go", "task_2")
    assert bus.apply_changes("task_1", gw.changes("task_1").digest, "human").files == 1

def test_a_request_waiting_for_approval_blocks_both(bused, ws):
    bus, gw = bused([act("fs.write", path=A, content="new"), act("fs.delete", path=B)], approval=("fs.delete",))
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    action_id, = bus.pending_approvals()
    digest = gw.changes("task_1").digest
    assert code_of(bus.apply_changes, "task_1", digest, "human") == "approval_waiting"
    assert code_of(bus.discard_draft, "task_1", "human") == "approval_waiting"
    bus.deny(action_id, "human")
    bus.run()
    assert bus.apply_changes("task_1", digest, "human").files == 1

def test_the_work_of_a_killed_task_can_still_be_applied(bused, ws):
    bus, gw = bused([act("fs.write", path=A, content="new")])
    bus.post_human("coder_1", "go", "task_1")
    bus.run()
    bus.post_human("coder_1", "more", "task_1")
    bus.kill_task("task_1")
    assert bus.apply_changes("task_1", gw.changes("task_1").digest, "human").files == 1 and (ws / A).read_text() == "new"

@pytest.mark.parametrize("name", ["draft.apply", "changes.apply", "apply", "discard"])
def test_an_agent_has_no_action_for_this(dgw, name):
    worked(dgw)
    assert dgw.execute(ctx(), AgentAction(action=name, args={})).status is Status.DENIED

# ---------- các đường ít gặp ----------

def test_a_failed_look_cancels_the_earlier_one(dgw, monkeypatch):
    worked(dgw)
    digest = dgw.changes("task_1").digest

    def compute(*args, **kwargs):
        raise snap.SnapshotError("source_changed", "x")

    with monkeypatch.context() as patch:
        patch.setattr(snap, "compute_diff", compute)
        assert code_of(dgw.changes, "task_1") == "source_changed"
    assert code_of(dgw.apply_changes, "task_1", digest, "human") == "not_reviewed"

def test_a_draft_swapped_while_it_is_shown_is_refused(dgw, monkeypatch):
    worked(dgw)
    root, real = dgw.draft("task_1").root, snap.compute_diff

    def compute(*args, **kwargs):
        diff = real(*args, **kwargs)
        root.rename(root.parent / "moved")
        shutil.copytree(root.parent / "moved", root)
        return diff

    monkeypatch.setattr(snap, "compute_diff", compute)
    assert code_of(dgw.changes, "task_1") == "root_changed"

def test_an_empty_apply_is_not_logged_as_started(dgw, events):
    dgw.execute(ctx(), read(A))
    assert code_of(dgw.apply_changes, "task_1", dgw.changes("task_1").digest, "human") == "no_changes"
    assert data(events, "apply_started") == []

def test_the_checkpoint_gets_the_forbidden_zones_and_the_free_space_limit(make, monkeypatch):
    gw = make(policy=policy(), drafts=True, min_free_bytes=12345)
    worked(gw)
    seen, real = [], cp.create

    def create(fd, task_id, diff, read_new, forbidden, **kwargs):
        seen.append((forbidden, kwargs))
        return real(fd, task_id, diff, read_new, forbidden, **kwargs)

    monkeypatch.setattr(cp, "create", create)
    gw.apply_changes("task_1", gw.changes("task_1").digest, "human")
    (forbidden, kwargs), = seen
    assert {"policy/**", "secrets/**", ".harness/**", "**/.git/**"} <= set(forbidden) and kwargs == {"folders": (), "min_free_bytes": 12345}

def test_a_partial_apply_that_cannot_be_logged_says_there_was_an_effect(make, log, monkeypatch):
    flaky = FlakyLog(log)
    gw = make(policy=policy(), drafts=True, audit=flaky)
    worked(gw)
    digest = gw.changes("task_1").digest

    def apply(*args):
        raise CheckpointError("restore_needed", "x")

    monkeypatch.setattr(cp, "apply", apply)
    flaky.fail_types.add("apply_failed")
    assert code_of(gw.apply_changes, "task_1", digest, "human") == "effect_unlogged" and gw.halted

def test_an_old_draft_that_cannot_be_removed_is_reported(make, monkeypatch, alerts):
    old = make(policy=policy(), drafts=True)
    worked(old)
    end(old)
    gw = make(policy=policy())
    monkeypatch.setattr(draft_module, "_remove", lambda *args: False)
    done = gw.discard("task_1", "human")
    assert (done.removed, done.cleaned) == (0, False) and len(alerts("cleanup_pending")) == 1

def test_an_unlogged_draft_that_cannot_be_removed_is_reported(make, log, monkeypatch, alerts):
    flaky = FlakyLog(log)
    gw = make(policy=policy(), drafts=True, audit=flaky)
    flaky.fail_types.add("draft_opened")
    monkeypatch.setattr(gateway_module, "remove_draft", lambda *args: False)
    assert code_of(gw.execute, ctx(), read(A)) == "log_failed" and len(alerts("cleanup_pending")) == 1

def test_only_the_last_runs_are_kept(boxed):
    gw, _ = boxed
    for _ in range(25):
        gw.execute(ctx(), c2_command("-q"))
    assert len(runs(gw)) == 20

@pytest.mark.parametrize("path, text", [
    ("0123abcd/0123456789abcdef", "bad name\x1b"), ("0123abcd/0123456789abcdef", "x" * 65), ("notarun/0123456789abcdef", "task_1"), ("0123abcd/other", "task_1")])
def test_only_folders_made_by_the_harness_are_taken_as_drafts(make, ws, path, text):
    folder = ws / ".harness/drafts" / path
    folder.mkdir(parents=True)
    (folder / "task").write_text(text)
    gw = make(policy=policy())
    assert gw.leftovers().drafts == () and code_of(gw.discard, "task_1", "human") == "no_draft" and folder.exists()

def test_a_request_of_another_task_does_not_block(bused):
    bus, gw = bused([act("fs.write", path=A, content="new")], [act("fs.delete", path=B)], approval=("fs.delete",))
    for task in ("task_1", "task_2"):
        bus.post_human("coder_1", "go", task)
    bus.run()
    assert len(bus.pending_approvals()) == 1
    assert bus.apply_changes("task_1", gw.changes("task_1").digest, "human").files == 1

# ---------- sau rà soát của Codex (CX-116) ----------

@pytest.mark.parametrize("which", ["work", "folder"])
def test_a_failed_start_never_removes_a_folder_that_took_its_place(dgw, monkeypatch, alerts, which):
    seen = []

    def fill(work, *args):
        target = work if which == "work" else work.parent
        target.rename(target.parent / "moved")
        target.mkdir()
        (target / "mine").write_text("owner")
        seen.append(target / "mine")
        raise OSError("disk")

    monkeypatch.setattr(draft_module, "_fill", fill)
    assert dgw.execute(ctx(), read(A)).error == "draft_failed"
    assert seen[0].read_text() == "owner" and len(alerts("cleanup_pending")) == 1

@pytest.mark.parametrize("extra", ["file", "folder", "work is a file", "base is a link"])
def test_an_old_folder_with_anything_else_in_it_is_not_a_draft(make, ws, outside, extra):
    folder = ws / ".harness/drafts/0123abcd/0123456789abcdef"
    folder.mkdir(parents=True)
    (folder / "task").write_text("task_1")
    if extra == "file":
        (folder / "notes.txt").write_text("owner")
    elif extra == "folder":
        (folder / "notes").mkdir()
    elif extra == "work is a file":
        (folder / "work").write_text("owner")
    else:
        (folder / "base").symlink_to(outside)
    gw = make(policy=policy())
    left = gw.leftovers()
    assert (left.drafts, left.unknown) == ((), 1)
    assert code_of(gw.discard, "task_1", "human") == "no_draft" and (folder / "task").exists()

def test_a_draft_that_died_while_it_was_made_can_be_discarded(make, ws):
    folder = ws / ".harness/drafts/0123abcd/0123456789abcdef"
    folder.mkdir(parents=True)
    (folder / "task").write_text("task_1")
    assert make(policy=policy()).discard("task_1", "human").removed == 1 and not folder.exists()

def test_two_old_drafts_of_one_task_are_both_counted(make):
    for _ in range(2):
        old = make(policy=policy(), drafts=True)
        worked(old)
        end(old)
    gw = make(policy=policy())
    assert gw.leftovers().drafts == ("task_1", "task_1") and gw.discard("task_1", "human").removed == 2

def test_a_closed_gateway_does_nothing_more(dgw):
    worked(dgw)
    dgw.close()
    assert code_of(dgw.execute, ctx(), read(A)) == "halted" and code_of(dgw.discard, "task_1", "human") == "halted"

@pytest.mark.parametrize("code", ["timeout", "cancelled", "output_limit"])
def test_a_later_run_that_did_not_finish_hides_no_earlier_success(boxed, code):
    gw, probe = boxed
    worked(gw)
    gw.execute(ctx(), c2_command("-q"))
    probe.failure = sb.SandboxError(code, "x")
    gw.execute(ctx(), c2_command("-q"))
    review = gw.changes("task_1")
    assert [(r.exit_code, r.error) for r in review.runs] == [(0, None), (None, code)]
    assert gw.apply_changes("task_1", review.digest, "human").passed is False

def test_a_failed_run_after_looking_must_be_seen_first(boxed, ws):
    gw, probe = boxed
    worked(gw)
    gw.execute(ctx(), c2_command("-q"))
    digest = gw.changes("task_1").digest
    probe.result = sb.SandboxResult(1, "failed", False, 0.25)
    gw.execute(ctx(), c2_command("-q"))
    assert code_of(gw.apply_changes, "task_1", digest, "human") == "runs_changed" and (ws / A).read_text() == "old"
    gw.apply_changes("task_1", gw.changes("task_1").digest, "human")

def test_a_good_run_after_looking_needs_no_new_look(boxed):
    gw, _ = boxed
    worked(gw)
    digest = gw.changes("task_1").digest
    gw.execute(ctx(), c2_command("-q"))
    assert gw.apply_changes("task_1", digest, "human").passed is True

def test_the_log_ties_the_checkpoint_to_the_change_before_the_first_write(dgw, events, monkeypatch):
    worked(dgw)
    digest, real, seen = dgw.changes("task_1").digest, cp.apply, []

    def apply(*args):
        seen.extend(data(events, "checkpoint_created"))
        return real(*args)

    monkeypatch.setattr(cp, "apply", apply)
    dgw.apply_changes("task_1", digest, "human")
    assert [(e["checkpoint"], e["diff"], e["task_id"]) for e in seen] == [("cp_0001", digest, "task_1")]

def test_nothing_is_written_when_the_checkpoint_cannot_be_logged(make, log, ws):
    flaky = FlakyLog(log)
    gw = make(policy=policy(), drafts=True, audit=flaky)
    worked(gw)
    before, digest = content(ws), gw.changes("task_1").digest
    flaky.fail_types.add("checkpoint_created")
    assert code_of(gw.apply_changes, "task_1", digest, "human") == "log_failed" and content(ws) == before

def test_a_discard_is_logged_before_anything_is_removed(make, log, ws):
    flaky = FlakyLog(log)
    gw = make(policy=policy(), drafts=True, audit=flaky)
    worked(gw)
    flaky.fail_types.add("discard_started")
    assert code_of(gw.discard, "task_1", "human") == "log_failed" and gw.draft("task_1").root.exists()

def test_a_discard_that_breaks_off_still_logs_what_it_removed(make, monkeypatch, events):
    for _ in range(2):
        old = make(policy=policy(), drafts=True)
        worked(old)
        end(old)
    gw = make(policy=policy())
    real, seen = draft_module._task_of, []

    def task_of(*args):
        seen.append(args)
        # Hai lần đầu là liệt kê, lần ba xóa bản thứ nhất.
        if len(seen) > 3:
            raise OSError("disk")
        return real(*args)

    monkeypatch.setattr(draft_module, "_task_of", task_of)
    done = gw.discard("task_1", "human")
    assert (done.removed, done.cleaned) == (1, False) and data(events, "draft_discarded")[0]["removed"] == 1

def test_a_draft_that_stays_is_not_counted_as_removed(dgw):
    worked(dgw)
    root = dgw.draft("task_1").root
    root.rename(root.parent / "moved")
    assert dgw.discard("task_1", "human").removed == 0

def replace_work(work, outside):
    """Thay `work` bằng thư mục khác mà không để lại dấu vết nào khác trong thư mục nháp."""
    work.rename(outside / "stolen")
    work.mkdir()
    (work / "mine").write_text("owner")
    return work / "mine"

def test_a_replaced_work_folder_is_never_removed_by_a_discard(dgw, outside):
    worked(dgw)
    mine = replace_work(dgw.draft("task_1").root, outside)
    assert dgw.discard("task_1", "human").cleaned is False and mine.read_text() == "owner"

def test_a_replaced_work_folder_is_never_removed_by_a_failed_start(dgw, outside, monkeypatch, alerts):
    seen = []

    def fill(work, *args):
        seen.append(replace_work(work, outside))
        raise OSError("disk")

    monkeypatch.setattr(draft_module, "_fill", fill)
    assert dgw.execute(ctx(), read(A)).error == "draft_failed"
    assert seen[0].read_text() == "owner" and len(alerts("cleanup_pending")) == 1

def test_a_file_the_owner_put_next_to_the_draft_is_kept(dgw):
    worked(dgw)
    note = dgw.draft("task_1").root.parent / "notes.txt"
    note.write_text("owner")
    assert dgw.discard("task_1", "human").cleaned is False and note.read_text() == "owner"

# ---------- sau rà soát lần hai của Codex (CX-117) ----------

def test_only_the_drafts_seen_at_the_start_are_discarded(make, monkeypatch):
    first, second = (make(policy=policy(), drafts=True) for _ in range(2))
    worked(first)
    worked(second)
    end(first)
    gw = make(policy=policy())
    real = gw._append

    def append(type_, entry):
        real(type_, entry)
        if type_ == "discard_started":
            end(second)

    monkeypatch.setattr(gw, "_append", append)
    assert gw.discard("task_1", "human").removed == 1
    assert not first.draft("task_1").root.exists() and second.draft("task_1").root.exists()

@pytest.mark.parametrize("change", ["note", "swapped", "running"])
def test_an_old_draft_that_changed_since_it_was_seen_is_kept_and_reported(make, monkeypatch, alerts, change):
    old = make(policy=policy(), drafts=True)
    worked(old)
    end(old)
    folder, gw = old.draft("task_1").root.parent, make(policy=policy())
    real, held = gw._append, []

    def append(type_, entry):
        real(type_, entry)
        if type_ != "discard_started":
            return
        if change == "note":
            (folder / "notes.txt").write_text("owner")
        elif change == "swapped":
            folder.rename(folder.parent / "moved")
            shutil.copytree(folder.parent / "moved", folder)
        else:
            held.append(os.open(folder.parent, os.O_RDONLY))
            draft_module.fcntl.flock(held[0], draft_module.fcntl.LOCK_EX)

    monkeypatch.setattr(gw, "_append", append)
    done = gw.discard("task_1", "human")
    for fd in held:
        os.close(fd)
    assert (done.removed, done.cleaned) == (0, False) and folder.exists() and len(alerts("cleanup_pending")) == 1

@pytest.mark.parametrize("base", [None, "empty", "odd"])
def test_a_work_folder_without_a_real_base_is_not_a_draft(make, ws, base):
    folder = ws / ".harness/drafts/0123abcd/0123456789abcdef"
    (folder / "work").mkdir(parents=True)
    (folder / "task").write_text("task_1")
    (folder / "work/mine").write_text("owner")
    if base:
        (folder / "base").mkdir()
    if base == "odd":
        (folder / "base/photos").mkdir()
    gw = make(policy=policy())
    assert gw.leftovers().unknown == 1 and code_of(gw.discard, "task_1", "human") == "no_draft" and (folder / "work/mine").exists()

@pytest.mark.parametrize("inside, known", [(".tmp-0123", True), ("a" * 64, True), ("photos", False)])
def test_a_draft_that_died_before_its_work_folder_is_known_by_its_base(make, ws, inside, known):
    folder = ws / ".harness/drafts/0123abcd/0123456789abcdef"
    (folder / "base" / inside).mkdir(parents=True)
    (folder / "task").write_text("task_1")
    assert make(policy=policy()).leftovers().drafts == (("task_1",) if known else ())

@pytest.mark.parametrize("kind", ["file", "link"])
def test_an_old_draft_whose_work_is_not_a_folder_is_kept(make, outside, kind):
    old = make(policy=policy(), drafts=True)
    worked(old)
    end(old)
    work = old.draft("task_1").root
    work.rename(outside / "work")
    work.write_text("owner") if kind == "file" else work.symlink_to(outside / "work")
    gw = make(policy=policy())
    assert gw.leftovers().unknown == 1 and code_of(gw.discard, "task_1", "human") == "no_draft"
