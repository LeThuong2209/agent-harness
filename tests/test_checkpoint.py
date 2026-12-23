import fcntl
import json
import os
import stat
from types import SimpleNamespace
import pytest
from harness import checkpoint as cp
from harness import snapshot as snap
from harness.snapshot import Change, Diff

# Bước E: `harness/checkpoint.py`. Một checkpoint cho một lần áp dụng trọn bộ thay đổi: `create` lưu bản cũ và bản mới trước lần
# ghi đầu, `apply` ghi vào workspace, `restore` đưa về bản cũ. Tệp khác cả bản cũ lẫn bản mới thì không bao giờ bị ghi đè.

EDIT, GONE, NEW, KEEP = "src/edit.py", "src/gone.py", "src/new.py", "src/keep.py"

class Crash(BaseException):
    """Tiến trình chết giữa chừng: không nhánh `except Exception` nào được chạy."""

def scan(root):
    return {p.relative_to(root).as_posix(): (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
            for p in root.rglob("*") if p.is_file() and not p.is_symlink() and ".harness" not in p.relative_to(root).parts}

@pytest.fixture
def case(tmp_path):
    """`ws` là workspace chính, `work` là bản nháp đã sửa: một tệp đổi (cả quyền), một tệp xóa, một tệp mới."""
    ws, work = tmp_path / "ws", tmp_path / "work"
    for root in (ws, work):
        (root / "src").mkdir(parents=True)
        for path, text in ((EDIT, "old edit"), (GONE, "old gone"), (KEEP, "keep")):
            (root / path).write_text(text)
            (root / path).chmod(0o640)
    base = snap.take_snapshot(ws, tmp_path / "store", ())
    (work / EDIT).write_text("new edit")
    (work / EDIT).chmod(0o755)
    (work / GONE).unlink()
    (work / NEW).write_text("new file")
    (work / NEW).chmod(0o600)
    diff = snap.compute_diff(tmp_path / "store", base.id, work)
    fd = os.open(ws, os.O_RDONLY | os.O_DIRECTORY)
    yield SimpleNamespace(ws=ws, work=work, diff=diff, fd=fd, before=scan(ws), after=scan(work), read=lambda path: (work / path).read_bytes())
    os.close(fd)

def create(case, **kwargs):
    return cp.create(case.fd, "task_1", kwargs.pop("diff", case.diff), kwargs.pop("read", case.read), kwargs.pop("forbidden", ("secrets/**",)), **kwargs)

def applied(case):
    made = create(case)
    cp.apply(case.fd, made.id)
    return made

def refuse(code, function, *args, **kwargs):
    with pytest.raises(cp.CheckpointError) as info:
        function(*args, **kwargs)
    assert info.value.code == code, info.value
    return info.value

def folder(case, name=""):
    return case.ws / ".harness/checkpoints" / name

def state(case, made):
    return cp.load(case.fd, made.id).state

def crash_after(monkeypatch, function, count):
    """`os.<function>` chạy thật `count` lần rồi làm chết tiến trình ở lần kế tiếp."""
    real, seen = getattr(os, function), []

    def wrapped(*args, **kwargs):
        if len(seen) == count:
            raise Crash()
        seen.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(os, function, wrapped)

# ---------- tạo ----------

def test_create_changes_nothing_in_the_workspace(case):
    made = create(case)
    assert scan(case.ws) == case.before and state(case, made) == "prepared"

def test_a_checkpoint_remembers_what_it_is_for(case):
    made = create(case)
    assert (made.id, made.task_id, made.base, made.diff) == ("cp_0001", "task_1", case.diff.base, case.diff.hash)
    assert made.changes == case.diff.changes and cp.load(case.fd, made.id) == made

def test_ids_count_up(case):
    applied(case)
    cp.restore(case.fd, "cp_0001")
    assert create(case).id == "cp_0002" and [c.id for c in cp.list_all(case.fd)] == ["cp_0001", "cp_0002"]

def test_a_checkpoint_is_private(case):
    made = create(case)
    for path in [folder(case), folder(case, made.id), *folder(case, made.id).rglob("*")]:
        assert stat.S_IMODE(path.stat().st_mode) & 0o077 == 0

@pytest.mark.parametrize("path, change", [
    (EDIT, lambda p: p.write_text("owner")), (EDIT, lambda p: p.chmod(0o600)), (EDIT, lambda p: p.unlink()),
    (GONE, lambda p: p.write_text("owner")), (GONE, lambda p: p.unlink()), (NEW, lambda p: p.write_text("owner")),
    (NEW, lambda p: p.mkdir()), (NEW, lambda p: p.symlink_to("keep.py")), (EDIT, lambda p: os.link(p, p.parent / "hard")),
    (EDIT, lambda p: (p.unlink(), p.symlink_to("keep.py"))),
])
def test_a_file_that_is_no_longer_the_base_is_a_conflict(case, path, change):
    change(case.ws / path)
    before = scan(case.ws)
    error = refuse("conflict", create, case)
    assert error.paths == (path,)
    assert scan(case.ws) == before and cp.list_all(case.fd) == []

def test_all_conflicts_are_named_at_once(case):
    for path in (NEW, EDIT, GONE):
        (case.ws / path).write_text("owner")
    assert refuse("conflict", create, case).paths == (EDIT, GONE, NEW)

def test_a_missing_folder_is_a_conflict_not_created(case):
    (case.ws / "src").rename(case.ws / "moved")
    assert refuse("conflict", create, case).paths == (EDIT, GONE, NEW)
    assert not (case.ws / "src").exists()

def test_a_folder_replaced_by_a_symlink_is_a_conflict(case):
    (case.ws / "src").rename(case.ws / "moved")
    (case.ws / "src").symlink_to("moved")
    refuse("conflict", create, case)

def test_edits_of_files_outside_the_change_do_not_matter(case):
    (case.ws / KEEP).write_text("owner")
    applied(case)
    assert (case.ws / KEEP).read_text() == "owner"

def test_new_content_must_match_the_approved_hash(case):
    refuse("tampered", create, case, read=lambda path: b"something else")
    assert cp.list_all(case.fd) == [] and scan(case.ws) == case.before

def test_a_reader_that_fails_leaves_nothing(case):
    def read(path):
        raise OSError("gone")
    refuse("io_error", create, case, read=read)
    assert cp.list_all(case.fd) == [] and not [n for n in os.listdir(folder(case)) if n != "lock"]

def test_an_empty_change_is_refused(case):
    refuse("no_changes", create, case, diff=Diff("0" * 64, (), "0" * 64))

@pytest.mark.parametrize("path", ["../x", "/etc/x", "src/../x", "", "src//x", "secrets/key", "Secrets/key", ".harness/x", ".HARNESS/x"])
def test_unsafe_paths_are_refused(case, path):
    change = Change(path, "created", None, snap._sha(b"x"), None, 0o600)
    refuse("unsafe_path", create, case, diff=Diff("0" * 64, (change,), "0" * 64), read=lambda _: b"x")

# ---------- dung lượng ----------

def test_too_little_free_space_is_refused_before_anything_is_stored(case):
    refuse("no_space", create, case, min_free_bytes=2 ** 62)
    assert cp.list_all(case.fd) == [] and scan(case.ws) == case.before

def test_the_total_of_all_checkpoints_is_limited_and_old_ones_are_never_deleted(case):
    applied(case)
    cp.restore(case.fd, "cp_0001")
    used = cp.usage(case.fd)
    refuse("quota_exceeded", create, case, max_total_bytes=used + 10)
    assert [c.id for c in cp.list_all(case.fd)] == ["cp_0001"]
    assert create(case, max_total_bytes=used * 4).id == "cp_0002"

# ---------- áp dụng ----------

def test_apply_makes_the_workspace_equal_to_the_draft(case):
    made = applied(case)
    assert scan(case.ws) == case.after and state(case, made) == "applied"

def test_apply_uses_the_stored_copy_not_the_draft(case):
    made = create(case)
    (case.work / EDIT).write_text("changed after approval")
    cp.apply(case.fd, made.id)
    assert scan(case.ws) == case.after

def test_a_checkpoint_is_applied_once(case):
    made = applied(case)
    refuse("bad_state", cp.apply, case.fd, made.id)
    cp.restore(case.fd, made.id)
    refuse("bad_state", cp.apply, case.fd, made.id)
    assert scan(case.ws) == case.before

def test_apply_checks_every_file_again_before_the_first_write(case):
    made = create(case)
    (case.ws / NEW).write_text("owner")
    before = scan(case.ws)
    assert refuse("conflict", cp.apply, case.fd, made.id).paths == (NEW,)
    assert scan(case.ws) == before and state(case, made) == "prepared"

@pytest.mark.parametrize("kind", ["old", "new"])
def test_a_damaged_stored_copy_stops_before_the_first_write(case, kind):
    made = create(case)
    target = sorted(folder(case, f"{made.id}/{kind}").iterdir())[-1]
    target.write_bytes(b"x")
    refuse("tampered", cp.apply, case.fd, made.id)
    assert scan(case.ws) == case.before

def test_the_new_copies_are_removed_after_the_apply_and_the_old_ones_stay(case):
    made = applied(case)
    assert not folder(case, f"{made.id}/new").exists() and len(list(folder(case, f"{made.id}/old").iterdir())) == 2

def test_no_temporary_file_is_left_in_the_workspace(case):
    applied(case)
    assert set(scan(case.ws)) == {EDIT, NEW, KEEP}

@pytest.mark.parametrize("function, count", [("replace", 0), ("link", 0), ("unlink", 0), ("unlink", 1)])
def test_an_error_during_the_apply_restores_everything(case, monkeypatch, function, count):
    made = create(case)
    real, seen = getattr(os, function), []

    def failing(*args, **kwargs):
        seen.append(args)
        if len(seen) == count + 1:
            raise OSError("disk")
        return real(*args, **kwargs)

    monkeypatch.setattr(os, function, failing)
    refuse("apply_failed", cp.apply, case.fd, made.id)
    assert scan(case.ws) == case.before and state(case, made) == "restored"

def test_a_file_changed_during_the_apply_is_kept_and_the_rest_is_restored(case, monkeypatch):
    made = create(case)
    real = os.replace

    def replace(*args, **kwargs):
        real(*args, **kwargs)
        monkeypatch.setattr(os, "replace", real)
        (case.ws / EDIT).write_text("owner")
        (case.ws / GONE).write_text("owner too")

    monkeypatch.setattr(os, "replace", replace)
    error = refuse("restore_needed", cp.apply, case.fd, made.id)
    assert error.paths == (EDIT, GONE)
    assert (case.ws / EDIT).read_text() == "owner" and (case.ws / GONE).read_text() == "owner too"
    assert not (case.ws / NEW).exists() and state(case, made) == "restoring"

def test_nothing_is_written_when_the_journal_cannot_be_written(case, monkeypatch):
    made = create(case)
    def broken(*args):
        raise OSError("disk")
    monkeypatch.setattr(cp, "_journal", broken)
    refuse("io_error", cp.apply, case.fd, made.id)
    assert scan(case.ws) == case.before

# ---------- khôi phục ----------

def test_restore_brings_back_content_and_modes(case):
    made = applied(case)
    assert cp.restore(case.fd, made.id) == (EDIT, GONE, NEW)
    assert scan(case.ws) == case.before and state(case, made) == "restored"

def test_restoring_twice_changes_nothing(case):
    made = applied(case)
    cp.restore(case.fd, made.id)
    (case.ws / EDIT).write_text("later work")
    assert cp.restore(case.fd, made.id) == ()
    assert (case.ws / EDIT).read_text() == "later work"

@pytest.mark.parametrize("path, change", [
    (EDIT, lambda p: p.write_text("owner")), (EDIT, lambda p: p.chmod(0o600)), (EDIT, lambda p: p.unlink()),
    (GONE, lambda p: p.write_text("owner")), (NEW, lambda p: p.write_text("owner")),
    (NEW, lambda p: (p.unlink(), p.symlink_to("keep.py"))),
])
def test_a_file_edited_after_the_apply_stops_the_whole_restore(case, path, change):
    made = applied(case)
    change(case.ws / path)
    before = scan(case.ws)
    assert refuse("conflict", cp.restore, case.fd, made.id).paths == (path,)
    assert scan(case.ws) == before and state(case, made) == "applied"

def test_files_already_back_to_the_old_content_are_fine(case):
    made = applied(case)
    (case.ws / NEW).unlink()
    assert cp.restore(case.fd, made.id) == (EDIT, GONE)
    assert scan(case.ws) == case.before

def test_a_damaged_old_copy_stops_the_restore_before_any_write(case):
    made = applied(case)
    sorted(folder(case, f"{made.id}/old").iterdir())[-1].write_bytes(b"x")
    refuse("tampered", cp.restore, case.fd, made.id)
    assert scan(case.ws) == case.after

def test_a_checkpoint_that_was_never_applied_cannot_be_restored(case):
    refuse("bad_state", cp.restore, case.fd, create(case).id)

# ---------- chết giữa chừng ----------

@pytest.mark.parametrize("function, count", [("replace", 0), ("link", 0), ("unlink", 0), ("unlink", 1)])
def test_a_crash_during_the_apply_is_recovered_by_restore(case, function, count):
    made = create(case)
    with pytest.MonkeyPatch.context() as patch:
        crash_after(patch, function, count)
        with pytest.raises(Crash):
            cp.apply(case.fd, made.id)
    assert state(case, made) == "applying"
    cp.restore(case.fd, made.id)
    assert scan(case.ws) == case.before and state(case, made) == "restored"

@pytest.mark.parametrize("function, count", [("replace", 0), ("link", 0), ("unlink", 0), ("unlink", 1)])
def test_a_crash_during_the_restore_can_be_restored_again(case, function, count):
    made = applied(case)
    with pytest.MonkeyPatch.context() as patch:
        crash_after(patch, function, count)
        with pytest.raises(Crash):
            cp.restore(case.fd, made.id)
    assert state(case, made) == "restoring"
    cp.restore(case.fd, made.id)
    assert scan(case.ws) == case.before and state(case, made) == "restored"

def test_a_crash_after_the_last_write_but_before_the_journal(case, monkeypatch):
    made = create(case)
    real = cp._journal

    def journal(fd, value):
        if value == "applied":
            raise Crash()
        real(fd, value)

    monkeypatch.setattr(cp, "_journal", journal)
    with pytest.raises(Crash):
        cp.apply(case.fd, made.id)
    monkeypatch.setattr(cp, "_journal", real)
    assert scan(case.ws) == case.after and state(case, made) == "applying"
    cp.restore(case.fd, made.id)
    assert scan(case.ws) == case.before

@pytest.mark.parametrize("tail", [b'{"sta', b"\xff\xfe\n", b'{"state": "unknown"}\n', b"[]\n"])
def test_a_torn_journal_line_means_unfinished(case, tail):
    made = applied(case)
    with open(folder(case, f"{made.id}/journal"), "ab") as handle:
        handle.write(tail)
    assert state(case, made) == "applying"
    cp.restore(case.fd, made.id)
    assert scan(case.ws) == case.before and state(case, made) == "restored"

def test_a_new_checkpoint_waits_for_the_unfinished_one(case):
    made = create(case)
    with pytest.MonkeyPatch.context() as patch:
        crash_after(patch, "replace", 0)
        with pytest.raises(Crash):
            cp.apply(case.fd, made.id)
    refuse("unfinished", create, case)
    cp.restore(case.fd, made.id)
    assert create(case).id == "cp_0002"

def test_a_prepared_checkpoint_does_not_block_a_new_one_but_only_one_apply_runs(case):
    first, second = create(case), create(case)
    cp.apply(case.fd, second.id)
    refuse("conflict", cp.apply, case.fd, first.id)
    assert scan(case.ws) == case.after

def test_a_crash_while_a_checkpoint_is_stored_leaves_no_checkpoint(case):
    with pytest.MonkeyPatch.context() as patch:
        crash_after(patch, "rename", 0)
        with pytest.raises(Crash):
            create(case)
    assert cp.list_all(case.fd) == [] and create(case).id == "cp_0001"

# ---------- đọc, khóa, dữ liệu hỏng ----------

@pytest.mark.parametrize("name", ["cp_9999", "../x", "", "cp_1/..", None, 5, "lock"])
def test_an_unknown_id_is_refused(case, name):
    create(case)
    for function in (cp.load, cp.apply, cp.restore):
        refuse("unknown_checkpoint", function, case.fd, name)

def test_reading_works_when_there_is_no_checkpoint_yet(case):
    assert cp.list_all(case.fd) == [] and not (case.ws / ".harness").exists()

@pytest.mark.parametrize("damage", [
    lambda m: m.write_text("{"), lambda m: m.unlink(), lambda m: m.write_text("[]"),
    lambda m: m.write_text(json.dumps({**json.loads(m.read_text()), "extra": 1})),
    lambda m: m.write_text(m.read_text().replace(EDIT, "../edit.py")),
    lambda m: m.write_text(m.read_text().replace(EDIT, "secrets/a")),
    lambda m: m.write_text(m.read_text().replace('"created"', '"modified"')),
])
def test_a_damaged_manifest_is_listed_blocks_new_ones_and_is_never_used(case, damage):
    made = applied(case)
    damage(folder(case, f"{made.id}/manifest.json"))
    refuse("tampered", cp.load, case.fd, made.id)
    refuse("tampered", cp.restore, case.fd, made.id)
    assert [(c.id, c.state) for c in cp.list_all(case.fd)] == [(made.id, "damaged")]
    refuse("unfinished", create, case)
    assert scan(case.ws) == case.after

def test_only_one_process_writes_at_a_time(case):
    made = create(case)
    with open(folder(case, "lock"), "a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        refuse("busy", create, case)
        refuse("busy", cp.apply, case.fd, made.id)
        refuse("busy", cp.restore, case.fd, made.id)
        assert len(cp.list_all(case.fd)) == 1
    assert scan(case.ws) == case.before

@pytest.mark.parametrize("name", [".harness", ".harness/checkpoints"])
def test_a_symlinked_checkpoint_folder_is_refused(case, tmp_path, name):
    outside = tmp_path / "outside"
    outside.mkdir()
    (case.ws / name).parent.mkdir(exist_ok=True)
    (case.ws / name).symlink_to(outside)
    refuse("unsafe_path", create, case)
    assert os.listdir(outside) == []

def test_errors_never_show_file_content(case):
    (case.ws / EDIT).write_text("MARKER")
    error = refuse("conflict", create, case)
    assert "MARKER" not in str(error) and EDIT not in str(error)

# ---------- tệp bị sửa đúng lúc đang ghi, và các đường ít gặp ----------

def on_journal(monkeypatch, wanted, action):
    """Chạy `action` ngay sau khi nhật ký ghi `wanted`: sau lần kiểm tra toàn bộ, trước tệp đầu tiên."""
    real = cp._journal

    def journal(folder, state):
        real(folder, state)
        if state == wanted:
            action()

    monkeypatch.setattr(cp, "_journal", journal)

def temps(case):
    return [p.name for p in case.ws.rglob(".hw-*")]

def test_an_edit_between_the_check_and_the_write_is_never_overwritten(case, monkeypatch):
    made = create(case)
    on_journal(monkeypatch, "applying", lambda: (case.ws / EDIT).write_text("owner"))
    assert refuse("restore_needed", cp.apply, case.fd, made.id).paths == (EDIT,)
    assert (case.ws / EDIT).read_text() == "owner" and (case.ws / GONE).exists() and temps(case) == []

def test_an_edit_between_the_check_and_the_restore_is_never_overwritten(case, monkeypatch):
    made = applied(case)
    on_journal(monkeypatch, "restoring", lambda: (case.ws / EDIT).write_text("owner"))
    assert refuse("conflict", cp.restore, case.fd, made.id).paths == (EDIT,)
    assert (case.ws / EDIT).read_text() == "owner" and state(case, made) == "restoring"
    assert (case.ws / GONE).read_text() == "old gone" and not (case.ws / NEW).exists() and temps(case) == []

def test_a_folder_moved_away_during_the_apply_names_every_file(case, monkeypatch):
    made = create(case)
    on_journal(monkeypatch, "applying", lambda: (case.ws / "src").rename(case.ws / "moved"))
    assert refuse("restore_needed", cp.apply, case.fd, made.id).paths == (EDIT, GONE, NEW)
    assert (case.ws / "moved/edit.py").read_text() == "old edit"

def test_an_undo_that_cannot_write_leaves_the_checkpoint_unfinished(case, monkeypatch):
    made = create(case)
    real, seen = os.replace, []

    def replace(*args, **kwargs):
        seen.append(args)
        if len(seen) > 1:
            raise OSError("disk")
        return real(*args, **kwargs)

    def link(*args, **kwargs):
        raise OSError("disk")

    monkeypatch.setattr(os, "replace", replace)
    monkeypatch.setattr(os, "link", link)
    refuse("restore_needed", cp.apply, case.fd, made.id)
    assert state(case, made) == "restoring"
    monkeypatch.undo()
    cp.restore(case.fd, made.id)
    assert scan(case.ws) == case.before

def test_a_symlink_to_the_same_content_is_still_a_conflict(case):
    (case.ws / EDIT).rename(case.ws / "copy.py")
    (case.ws / EDIT).symlink_to(case.ws / "copy.py")
    assert refuse("conflict", create, case).paths == (EDIT,)

def test_a_pipe_is_not_an_empty_file(case):
    os.mkfifo(case.ws / "pipe", 0o600)
    assert cp._look(case.fd, "pipe") == (None, cp._OTHER)

def test_changes_that_do_not_match_their_hash_are_refused(case):
    refuse("tampered", create, case, diff=Diff(case.diff.base, case.diff.changes[:1], case.diff.hash))
    assert cp.list_all(case.fd) == []

def test_a_prepared_checkpoint_waits_for_an_unfinished_one(case):
    first, second = create(case), create(case)
    with pytest.MonkeyPatch.context() as patch:
        crash_after(patch, "replace", 0)
        with pytest.raises(Crash):
            cp.apply(case.fd, second.id)
    refuse("unfinished", cp.apply, case.fd, first.id)

def test_a_restore_that_died_blocks_new_checkpoints(case):
    made = applied(case)
    with pytest.MonkeyPatch.context() as patch:
        crash_after(patch, "replace", 0)
        with pytest.raises(Crash):
            cp.restore(case.fd, made.id)
    refuse("unfinished", create, case)

def test_a_journal_that_is_not_a_file_means_unfinished(case):
    made = applied(case)
    path = folder(case, f"{made.id}/journal")
    path.unlink()
    path.mkdir()
    assert state(case, made) == "applying"

@pytest.mark.parametrize("field, value", [("version", 2), ("task_id", 5)])
def test_a_manifest_of_another_shape_is_refused(case, field, value):
    made = create(case)
    path = folder(case, f"{made.id}/manifest.json")
    path.write_text(json.dumps({**json.loads(path.read_text()), field: value}))
    refuse("tampered", cp.load, case.fd, made.id)

def test_ids_keep_their_order_past_four_digits(case):
    create(case)
    folder(case, "cp_0001").rename(folder(case, "cp_9999"))
    assert [create(case).id, create(case).id] == ["cp_10000", "cp_10001"]
    assert [c.id for c in cp.list_all(case.fd)] == ["cp_9999", "cp_10000", "cp_10001"]

def test_leftovers_of_a_store_that_died_are_cleaned_by_the_next_one(case):
    with pytest.MonkeyPatch.context() as patch:
        crash_after(patch, "rename", 0)
        with pytest.raises(Crash):
            create(case)
    create(case)
    assert sorted(os.listdir(folder(case))) == ["cp_0001", "lock"]

def test_a_store_that_fails_leaves_nothing(case, monkeypatch):
    def rename(*args, **kwargs):
        raise OSError("disk")
    monkeypatch.setattr(os, "rename", rename)
    refuse("io_error", create, case)
    assert os.listdir(folder(case)) == ["lock"]

def test_the_total_limit_counts_what_is_already_stored(case):
    create(case)
    refuse("quota_exceeded", create, case, max_total_bytes=cp.usage(case.fd) * 3 // 2)

def test_a_restore_that_cannot_write_leaves_no_temporary_file_and_can_be_repeated(case, monkeypatch):
    made = applied(case)
    real = os.replace

    def replace(*args, **kwargs):
        raise OSError("disk")

    monkeypatch.setattr(os, "replace", replace)
    refuse("io_error", cp.restore, case.fd, made.id)
    assert temps(case) == [] and state(case, made) == "restoring"
    monkeypatch.setattr(os, "replace", real)
    cp.restore(case.fd, made.id)
    assert scan(case.ws) == case.before

# ---------- sau rà soát của Codex (CX-115) ----------

def test_a_file_of_the_owner_with_any_temporary_name_is_never_touched(case, monkeypatch):
    made = create(case)
    names = [f"src/.hw-{made.id}-{index}.tmp" for index in range(3)]
    for name in names:
        (case.ws / name).write_text("owner")
    on_journal(monkeypatch, "applying", lambda: (case.ws / NEW).write_text("owner"))
    refuse("restore_needed", cp.apply, case.fd, made.id)
    (case.ws / NEW).unlink()
    cp.restore(case.fd, made.id)
    assert [(case.ws / name).read_text() for name in names] == ["owner"] * 3

def test_no_temporary_file_is_ever_in_the_workspace(case, monkeypatch):
    made, seen = create(case), []
    for name in ("replace", "link", "unlink"):
        real = getattr(os, name)
        def wrapped(*args, _real=real, **kwargs):
            seen.append(sorted(p.name for p in (case.ws / "src").iterdir()))
            return _real(*args, **kwargs)
        monkeypatch.setattr(os, name, wrapped)
    cp.apply(case.fd, made.id)
    cp.restore(case.fd, made.id)
    assert seen and all(set(names) <= {"edit.py", "gone.py", "new.py", "keep.py"} for names in seen)

def test_a_new_file_never_replaces_one_that_appears_at_the_last_moment(case, monkeypatch):
    made = create(case)
    real = os.link

    def link(*args, **kwargs):
        (case.ws / NEW).write_text("owner")
        return real(*args, **kwargs)

    monkeypatch.setattr(os, "link", link)
    assert refuse("restore_needed", cp.apply, case.fd, made.id).paths == (NEW,)
    assert (case.ws / NEW).read_text() == "owner" and (case.ws / EDIT).read_text() == "old edit"

def fail_after_writing(monkeypatch, wanted):
    """Dòng nhật ký `wanted` đã nằm trong tệp nhưng `fsync` báo lỗi."""
    real = cp._journal

    def journal(folder, state):
        real(folder, state)
        if state == wanted:
            raise OSError("disk")

    monkeypatch.setattr(cp, "_journal", journal)

def test_an_undo_after_an_unsure_applied_line_that_dies_is_still_unfinished(case, monkeypatch):
    made = create(case)
    fail_after_writing(monkeypatch, "applied")
    with pytest.MonkeyPatch.context() as patch:
        crash_after(patch, "replace", 1)
        with pytest.raises(Crash):
            cp.apply(case.fd, made.id)
    monkeypatch.undo()
    assert state(case, made) == "restoring"
    refuse("unfinished", create, case)
    cp.restore(case.fd, made.id)
    assert scan(case.ws) == case.before

def test_an_unsure_applied_line_is_undone(case, monkeypatch):
    made = create(case)
    fail_after_writing(monkeypatch, "applied")
    refuse("apply_failed", cp.apply, case.fd, made.id)
    assert scan(case.ws) == case.before and state(case, made) == "restored"

def test_nothing_is_undone_when_that_cannot_be_recorded(case, monkeypatch):
    made = create(case)
    real = cp._journal

    def journal(folder, value):
        if value in ("applied", "restoring"):
            raise OSError("disk")
        real(folder, value)

    monkeypatch.setattr(cp, "_journal", journal)
    refuse("restore_needed", cp.apply, case.fd, made.id)
    assert scan(case.ws) == case.after and state(case, made) == "applying"

def test_a_lost_journal_can_still_be_restored(case):
    made = applied(case)
    folder(case, f"{made.id}/journal").unlink()
    assert state(case, made) == "applying"
    cp.restore(case.fd, made.id)
    assert scan(case.ws) == case.before

def test_restoring_again_removes_new_copies_left_by_a_crash(case):
    made = applied(case)
    cp.restore(case.fd, made.id)
    folder(case, f"{made.id}/new").mkdir()
    assert cp.restore(case.fd, made.id) == () and not folder(case, f"{made.id}/new").exists()

@pytest.mark.parametrize("value", [None, "text"])
def test_a_reader_must_return_bytes(case, value):
    refuse("tampered", create, case, read=lambda path: value)
    assert cp.list_all(case.fd) == []

def test_a_file_swapped_while_it_is_read_is_not_trusted(case, monkeypatch):
    real = cp._read_all

    def read(fd, limit):
        data = real(fd, limit)
        (case.ws / "other").write_text("old edit")
        (case.ws / "other").chmod(0o640)
        os.rename(case.ws / "other", case.ws / EDIT)
        return data

    monkeypatch.setattr(cp, "_read_all", read)
    assert cp._look_at(case.fd, EDIT) == (None, cp._OTHER)

def test_a_deleted_file_is_not_put_back_over_one_that_appears_at_the_last_moment(case, monkeypatch):
    made = applied(case)
    real = os.link

    def link(*args, **kwargs):
        (case.ws / GONE).write_text("owner")
        return real(*args, **kwargs)

    monkeypatch.setattr(os, "link", link)
    assert refuse("conflict", cp.restore, case.fd, made.id).paths == (GONE,)
    assert (case.ws / GONE).read_text() == "owner" and state(case, made) == "restoring"
