import os
import stat
from types import SimpleNamespace
import pytest
from harness import draft as draft_module
from harness import snapshot as snap
from harness.gateway import GatewayError, Status
from harness.policy import parse_policy
from harness.roles import Role
from test_gateway import FlakyLog, ShellProbe, c2_command, ctx, delete, make, msg, outside, policy_data, read, stub_action, write, ws

# Bước E0: `ToolGateway(drafts=True)`. Mỗi task có một bản nháp trong `.harness/drafts/<run_id>/<id>/` (`base/` là snapshot
# bất biến của workspace chính, `work/` là chỗ agent ghi). `fs.*` và `shell.run` chạy trên `work/`; workspace chính đứng yên.

A = "workspace/src/a.py"
NEW = "workspace/src/new.py"

def policy(**kwargs):
    data = policy_data(**{"approval": (), **kwargs})
    data["roles"]["lead"]["fs_read"] = ["workspace/**"]
    return parse_policy(data)

@pytest.fixture
def dgw(make):
    return make(policy=policy(), drafts=True)

def content(root):
    """Mọi tệp ngoài `.harness`: đường dẫn -> (nội dung, quyền)."""
    return {p.relative_to(root).as_posix(): (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
            for p in root.rglob("*") if p.is_file() and ".harness" not in p.relative_to(root).parts}

def drafts_dir(ws, gw):
    return ws / ".harness/drafts" / gw.run_id

def nothing_left(ws, gw):
    folder = drafts_dir(ws, gw)
    return not folder.exists() or os.listdir(folder) == []

# ---------- bật, tắt ----------

def test_without_the_option_writes_still_go_to_the_workspace(make, ws):
    gw = make(policy=policy())
    assert gw.execute(ctx(), write(A)).status is Status.EXECUTED
    assert (ws / A).read_text() == "new" and not (ws / ".harness/drafts").exists()

@pytest.mark.parametrize("value", [0, 1, "yes", None])
def test_the_option_must_be_a_bool(make, value):
    with pytest.raises(GatewayError) as caught:
        make(drafts=value)
    assert caught.value.code == "bad_config"

# ---------- ghi vào bản nháp, không vào workspace chính ----------

@pytest.mark.parametrize("action, path, expected", [(write(A), A, "new"), (write(NEW), NEW, "new"), (delete(A), A, None)])
def test_changes_go_to_the_draft_and_the_workspace_stays_the_same(dgw, ws, action, path, expected):
    before = content(ws)
    assert dgw.execute(ctx(), action).status is Status.EXECUTED
    target = dgw.draft("task_1").root / path
    assert (target.read_text() if target.exists() else None) == expected
    assert content(ws) == before

def test_an_absolute_path_of_the_workspace_means_the_same_file_of_the_draft(dgw, ws):
    assert dgw.execute(ctx(), write(str(ws / A))).status is Status.EXECUTED
    assert (dgw.draft("task_1").root / A).read_text() == "new" and (ws / A).read_text() == "old"

def test_every_role_of_the_task_reads_what_the_coder_wrote(dgw):
    dgw.execute(ctx(), write(A))
    assert dgw.execute(ctx(), read(A)).data == "new"
    assert dgw.execute(ctx(Role.LEAD), read(A)).data == "new"

def test_the_lead_still_cannot_write_in_the_draft(dgw):
    dgw.execute(ctx(), read(A))
    assert dgw.execute(ctx(Role.LEAD), write(A)).status is Status.DENIED
    assert (dgw.draft("task_1").root / A).read_text() == "old"

def test_tasks_do_not_see_each_other(dgw):
    dgw.execute(ctx(), write(A))
    assert dgw.execute(ctx(task="task_2"), read(A)).data == "old"
    assert dgw.draft("task_1").root != dgw.draft("task_2").root

def test_a_task_keeps_one_draft(dgw, events):
    dgw.execute(ctx(), read(A))
    first = dgw.draft("task_1")
    dgw.execute(ctx(), write(A))
    dgw.execute(ctx(Role.LEAD), read(A))
    assert dgw.draft("task_1") == first and len(events("draft_opened")) == 1

def test_an_edit_of_the_owner_after_the_start_is_not_seen_in_the_draft(dgw, ws):
    dgw.execute(ctx(), read(A))
    (ws / A).write_text("owner")
    assert dgw.execute(ctx(), read(A)).data == "old"
    assert dgw.execute(ctx(), write(A)).status is Status.EXECUTED
    assert (ws / A).read_text() == "owner"

def test_two_gateways_use_separate_folders(make):
    first, second = make(policy=policy(), drafts=True), make(policy=policy(), drafts=True)
    first.execute(ctx(), write(A))
    assert second.execute(ctx(), read(A)).data == "old"

# ---------- khi nào mở bản nháp ----------

def test_there_is_no_draft_before_the_first_file_action(dgw):
    assert dgw.draft("task_1") is None

@pytest.mark.parametrize("role, action", [
    (Role.CODER, msg()), (Role.CODER, write("policy/default.yaml")), (Role.LEAD, write(A)),
    (Role.CODER, stub_action("git.commit", {"message": "fix"})), (Role.CODER, c2_command("-q")),
])
def test_actions_that_touch_no_file_open_no_draft(dgw, ws, role, action):
    dgw.execute(ctx(role), action)
    assert dgw.draft("task_1") is None and nothing_left(ws, dgw)

def test_a_pending_action_opens_the_draft_only_after_approval(make, ws):
    gw = make(policy=policy(approval=("fs.delete",)), drafts=True)
    pending = gw.execute(ctx(), delete(A))
    assert pending.status is Status.PENDING and gw.draft("task_1") is None
    gw.approve(pending.action_id, "owner")
    assert gw.resume(pending.action_id, ctx(), delete(A)).status is Status.EXECUTED
    assert not (gw.draft("task_1").root / A).exists() and (ws / A).exists()

# ---------- nội dung bản nháp ----------

def test_the_draft_holds_only_files_some_role_may_touch(dgw, ws):
    for path in ("notes.txt", "secrets/key", "workspace/.git/config", "audit/run.log", "workspace/src/keep.py"):
        (ws / path).parent.mkdir(parents=True, exist_ok=True)
        (ws / path).write_text("MARKER")
    dgw.execute(ctx(), read(A))
    found = set(content(dgw.draft("task_1").root))
    assert "workspace/src/keep.py" in found
    assert not found & {"notes.txt", "secrets/key", "workspace/.git/config", "audit/run.log", "policy/default.yaml"}

def test_empty_folders_are_kept_so_new_files_can_be_written(dgw, ws):
    (ws / "workspace/src/empty/deep").mkdir(parents=True)
    result = dgw.execute(ctx(), write("workspace/src/empty/deep/x.py"))
    assert result.status is Status.EXECUTED, result.error
    assert os.listdir(ws / "workspace/src/empty/deep") == []

def test_forbidden_and_unreachable_folders_are_not_created(dgw, ws):
    (ws / "secrets/deep").mkdir(parents=True)
    (ws / "private/deep").mkdir(parents=True)
    dgw.execute(ctx(), read(A))
    root = dgw.draft("task_1").root
    assert not any((root / name).exists() for name in ("secrets", "private", "policy", ".harness"))

def test_forbidden_folders_inside_a_readable_zone_are_not_created_whatever_their_case(make, ws):
    (ws / "workspace/src/Private/deep").mkdir(parents=True)
    gw = make(policy=policy(forbidden=("workspace/src/private/**",)), drafts=True)
    gw.execute(ctx(), read(A))
    assert not (gw.draft("task_1").root / "workspace/src/Private").exists()

def test_zones_that_a_role_may_only_write_are_in_the_draft_too(make):
    data = policy_data(approval=(), fs_read=("workspace/src/a.py",), fs_write=("workspace/tests/**",))
    gw = make(policy=parse_policy(data), drafts=True)
    gw.execute(ctx(), read(A))
    assert set(content(gw.draft("task_1").root)) == {A, "workspace/tests/t.py", "reports/r.md"}

def test_file_modes_are_kept(dgw, ws):
    (ws / A).chmod(0o755)
    dgw.execute(ctx(), write(A))
    root = dgw.draft("task_1").root
    assert stat.S_IMODE((root / A).stat().st_mode) == 0o755
    assert stat.S_IMODE((root / "workspace/src/b.py").stat().st_mode) == stat.S_IMODE((ws / "workspace/src/b.py").stat().st_mode)

def test_the_draft_folders_are_private(dgw, ws):
    dgw.execute(ctx(), read(A))
    root = dgw.draft("task_1").root
    for folder in (ws / ".harness/drafts", drafts_dir(ws, dgw), root.parent, root):
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700

def test_the_diff_against_the_base_is_exactly_what_the_agent_did(dgw):
    dgw.execute(ctx(), read(A))
    draft = dgw.draft("task_1")
    assert snap.compute_diff(draft.store, draft.base_id, draft.root).changes == ()
    dgw.execute(ctx(), write(A))
    dgw.execute(ctx(), write(NEW))
    dgw.execute(ctx(), delete("workspace/src/b.py"))
    changes = snap.compute_diff(draft.store, draft.base_id, draft.root).changes
    assert [(c.path, c.kind) for c in changes] == [(A, "modified"), ("workspace/src/b.py", "deleted"), (NEW, "created")]

def test_the_base_is_a_valid_snapshot_of_the_workspace(dgw, ws):
    dgw.execute(ctx(), write(A))
    draft = dgw.draft("task_1")
    base = snap.verify_snapshot(draft.store, draft.base_id)
    assert {f.path for f in base.files} == {path for path in content(ws) if path.startswith("workspace/")}
    assert snap.read_snapshot_file(draft.store, draft.base_id, A) == b"old"

# ---------- không tạo được thì dừng, không bao giờ ghi vào workspace chính ----------

@pytest.mark.parametrize("problem, code", [("symlink", "unsafe_path"), ("hardlink", "not_regular")])
def test_an_unsafe_workspace_opens_no_draft(dgw, ws, outside, events, problem, code):
    if problem == "symlink":
        (ws / "workspace/src/link").symlink_to(outside)
    else:
        os.link(ws / "workspace/src/b.py", ws / "workspace/src/hard.py")
    result = dgw.execute(ctx(), write(A))
    assert (result.status, result.error) == (Status.FAILED, code)
    assert (ws / A).read_text() == "old" and dgw.draft("task_1") is None and nothing_left(ws, dgw)
    assert [e["data"]["reason"] for e in events("alert")] == ["draft_failed"]

def test_too_little_space_opens_no_draft(make, ws):
    gw = make(policy=policy(), drafts=True, min_free_bytes=2 ** 62)
    result = gw.execute(ctx(), write(A))
    assert (result.status, result.error) == (Status.FAILED, "no_space")
    assert (ws / A).read_text() == "old" and nothing_left(ws, gw)

def test_space_for_only_one_copy_is_not_enough(dgw, ws, monkeypatch):
    # Bản nháp cần hai bản: `base` và `work`. Lần hỏi đầu (snapshot) còn chỗ, lần sau thì hết.
    real, seen = os.statvfs, []

    def statvfs(path):
        seen.append(path)
        return real(path) if len(seen) == 1 else SimpleNamespace(f_frsize=1, f_bavail=0)

    monkeypatch.setattr(os, "statvfs", statvfs)
    result = dgw.execute(ctx(), read(A))
    assert (result.status, result.error) == (Status.FAILED, "no_space") and len(seen) == 2
    assert nothing_left(ws, dgw)

def test_a_copy_that_differs_from_its_base_is_thrown_away(dgw, ws, monkeypatch):
    real = draft_module._fill

    def fill(work, *args):
        real(work, *args)
        (work / A).write_text("damaged")

    monkeypatch.setattr(draft_module, "_fill", fill)
    result = dgw.execute(ctx(), read(A))
    assert (result.status, result.error) == (Status.FAILED, "source_changed")
    assert dgw.draft("task_1") is None and nothing_left(ws, dgw)

@pytest.mark.parametrize("kind, code", [("file", "draft_failed"), ("symlink", "unsafe_path")])
def test_an_unusable_drafts_folder_is_refused(dgw, ws, outside, kind, code):
    (ws / ".harness").mkdir()
    if kind == "file":
        (ws / ".harness/drafts").write_text("x")
    else:
        (ws / ".harness/drafts").symlink_to(outside, target_is_directory=True)
    before = sorted(os.listdir(outside))
    result = dgw.execute(ctx(), write(A))
    assert (result.status, result.error) == (Status.FAILED, code)
    assert (ws / A).read_text() == "old" and sorted(os.listdir(outside)) == before

def test_a_failed_start_can_be_tried_again(dgw, ws, outside):
    link = ws / "workspace/src/link"
    link.symlink_to(outside)
    assert dgw.execute(ctx(), write(A)).status is Status.FAILED
    link.unlink()
    assert dgw.execute(ctx(), write(A)).status is Status.EXECUTED

# ---------- bản nháp bị đụng vào từ ngoài ----------

@pytest.mark.parametrize("swap", ["symlink", "symlink to itself", "other folder", "missing"])
def test_a_replaced_draft_folder_is_refused_and_never_made_again(dgw, ws, outside, swap):
    dgw.execute(ctx(), read(A))
    root = dgw.draft("task_1").root
    root.rename(root.parent / "moved")
    if swap == "symlink":
        (outside / "workspace/src").mkdir(parents=True)
        root.symlink_to(outside, target_is_directory=True)
    elif swap == "symlink to itself":
        root.symlink_to(root.parent / "moved", target_is_directory=True)
    elif swap == "other folder":
        (root / "workspace/src").mkdir(parents=True)
    result = dgw.execute(ctx(), write(NEW))
    assert (result.status, result.error) == (Status.FAILED, "root_changed")
    assert not (outside / NEW).exists() and not (ws / NEW).exists()

def test_a_symlink_inside_the_draft_is_not_followed(dgw, outside):
    dgw.execute(ctx(), read(A))
    target = dgw.draft("task_1").root / A
    target.unlink()
    target.symlink_to(outside / "secret.txt")
    result = dgw.execute(ctx(), read(A))
    assert result.status is Status.FAILED and result.data is None

def test_agents_cannot_reach_the_draft_folder_by_its_real_path(dgw, ws):
    dgw.execute(ctx(), read(A))
    path = (dgw.draft("task_1").root / A).relative_to(ws).as_posix()
    assert dgw.execute(ctx(), read(path)).status is Status.DENIED

# ---------- shell.run ----------

def test_shell_run_sees_the_draft(make, ws):
    probe = ShellProbe(ws)
    gw = make(policy=policy(), drafts=True, sandbox=probe)
    gw.execute(ctx(), write(A))
    assert gw.execute(ctx(), c2_command("-q")).status is Status.EXECUTED
    call, = probe.calls
    assert call.files[A] == b"new" and call.files["workspace/tests/t.py"] == b"test"

def test_shell_run_can_be_the_first_action_of_a_task(make, ws):
    probe = ShellProbe(ws)
    gw = make(policy=policy(), drafts=True, sandbox=probe)
    assert gw.execute(ctx(), c2_command("-q")).status is Status.EXECUTED
    assert gw.draft("task_1") is not None and probe.calls[0].files[A] == b"old"

def test_a_draft_replaced_while_it_is_copied_for_shell_run_is_refused(make, ws, monkeypatch):
    probe = ShellProbe(ws)
    gw = make(policy=policy(), drafts=True, sandbox=probe)
    gw.execute(ctx(), read(A))
    root = gw.draft("task_1").root
    real = snap.take_snapshot

    def take(source, *args, **kwargs):
        result = real(source, *args, **kwargs)
        root.rename(root.parent / "moved")
        return result

    monkeypatch.setattr(snap, "take_snapshot", take)
    result = gw.execute(ctx(), c2_command("-q"))
    assert (result.status, result.error) == (Status.FAILED, "root_changed") and probe.calls == []

def test_shell_run_without_a_draft_never_starts(make, ws, outside, events):
    probe = ShellProbe(ws)
    (ws / "workspace/src/link").symlink_to(outside)
    result = make(policy=policy(), drafts=True, sandbox=probe).execute(ctx(), c2_command("-q"))
    assert (result.status, result.error) == (Status.FAILED, "unsafe_path") and probe.calls == []
    assert [e["data"]["reason"] for e in events("alert")] == ["draft_failed"]

# ---------- log, undo, task bị hủy, taint ----------

def test_the_log_names_the_draft_before_the_first_effect(dgw, events):
    dgw.execute(ctx(), write(A, "MARKER"))
    draft = dgw.draft("task_1")
    assert [e["type"] for e in events()] == ["decided", "draft_opened", "executed"]
    opened, = events("draft_opened")
    executed, = events("executed")
    assert opened["data"] == {"action_id": executed["data"]["action_id"], "agent_id": "coder_1", "task_id": "task_1",
                              "draft": draft.id, "base": draft.base_id, "files": 6}
    assert executed["data"]["draft"] == draft.id
    assert "MARKER" not in str(events())

def test_a_draft_that_cannot_be_logged_is_removed(make, log, ws):
    audit = FlakyLog(log)
    audit.fail_types.add("draft_opened")
    gw = make(policy=policy(), audit=audit, drafts=True)
    with pytest.raises(GatewayError) as caught:
        gw.execute(ctx(), write(A))
    assert caught.value.code == "log_failed"
    assert gw.draft("task_1") is None and nothing_left(ws, gw) and (ws / A).read_text() == "old"

def test_the_undo_copy_is_that_of_the_draft(dgw, ws):
    dgw.execute(ctx(), write(A, "first"))
    result = dgw.execute(ctx(), write(A, "second"))
    folder = ws / ".harness/undo" / dgw.run_id / result.action_id
    assert (folder / "old").read_text() == "first"

def test_a_killed_task_keeps_its_draft_but_cannot_use_it(dgw):
    dgw.execute(ctx(), write(A))
    dgw.task_killed("task_1")
    assert dgw.execute(ctx(), write(A, "late")).error == "task_killed"
    assert (dgw.draft("task_1").root / A).read_text() == "new"

def test_reading_a_tainted_zone_in_the_draft_still_taints(make):
    gw = make(policy=policy(taint_on_read=("workspace/other/**",)), drafts=True)
    assert gw.execute(ctx(), read("workspace/other/x.py")).taints is True
    assert gw.execute(ctx(), read(A)).taints is False

# ---------- bản nháp còn thay đổi lúc thoát ----------

@pytest.mark.parametrize("action", [write(A), write(NEW), delete(A)])
def test_a_draft_with_changes_is_listed_as_unapplied(dgw, action):
    assert dgw.unapplied() == ()
    dgw.execute(ctx(), action)
    assert dgw.unapplied() == (("task_1", dgw.draft("task_1").root),)

def test_nothing_is_unapplied_when_drafts_are_off(make):
    gw = make(policy=policy())
    gw.execute(ctx(), write(A))
    assert gw.unapplied() == ()

def test_a_draft_that_was_only_read_is_not_listed(dgw):
    dgw.execute(ctx(), read(A))
    assert dgw.draft("task_1") is not None and dgw.unapplied() == ()

def test_a_refused_write_does_not_list_the_draft(dgw):
    dgw.execute(ctx(), read(A))
    assert dgw.execute(ctx(), delete("workspace/src/missing.py")).status is not Status.EXECUTED
    assert dgw.unapplied() == ()

@pytest.mark.parametrize("error", [KeyboardInterrupt, OSError])
@pytest.mark.parametrize("call, action", [("replace", write(A)), ("unlink", delete(A))])
def test_a_change_that_is_cut_off_right_after_it_happened_is_still_listed(dgw, monkeypatch, call, action, error):
    dgw.execute(ctx(), read(A))
    target, real, hit = dgw.draft("task_1").root / A, getattr(os, call), []

    def cut_off(*args, **kwargs):
        real(*args, **kwargs)
        if not hit and (not target.exists() or target.read_text() != "old"):
            hit.append(call)
            raise error()

    monkeypatch.setattr(os, call, cut_off)
    if error is KeyboardInterrupt:
        with pytest.raises(KeyboardInterrupt):
            dgw.execute(ctx(), action)
    else:
        assert dgw.execute(ctx(), action).error == "io_error"
    assert hit == [call] and [task for task, _ in dgw.unapplied()] == ["task_1"]

def test_unapplied_drafts_are_sorted_by_task(dgw):
    for task in ("task_2", "task_1"):
        dgw.execute(ctx(task=task), write(A))
    assert [task for task, _ in dgw.unapplied()] == ["task_1", "task_2"]

@pytest.mark.parametrize("finish", ["apply", "discard"])
def test_a_finished_draft_is_no_longer_listed(dgw, finish):
    dgw.execute(ctx(), write(A))
    if finish == "apply":
        dgw.apply_changes("task_1", dgw.changes("task_1").digest, "human")
    else:
        dgw.discard("task_1", "human")
    assert dgw.unapplied() == ()
    dgw.execute(ctx(), read(A))
    assert dgw.unapplied() == ()

def test_unapplied_works_after_the_gateway_stopped(dgw):
    dgw.execute(ctx(), write(A))
    dgw.close()
    assert len(dgw.unapplied()) == 1
