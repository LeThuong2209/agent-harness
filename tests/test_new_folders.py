import io
import json
import os
import stat
from types import SimpleNamespace
import pytest
from harness import __main__ as main
from harness import checkpoint as cp
from harness import snapshot as snap
from harness.console import Console
from harness.gateway import Status
from test_checkpoint import Crash, crash_after, folder, refuse, scan, state
from test_console import FakeBus, FakeLog
from test_draft import A, content, dgw, policy
from test_gateway import ctx, delete, make, outside, policy_data, read, write, ws
from test_rollback import push

# Bước 3.63: agent ghi được tệp vào thư mục chưa có. Thư mục chỉ tạo trong bản nháp; `apply` tạo lại đúng các thư mục đó,
# `rollback` xóa chúng khi đã rỗng.

SRC = "workspace/src"
CSS, DEEP = f"{SRC}/css/base.css", f"{SRC}/css/parts/card.css"
FOLDERS = (f"{SRC}/css", f"{SRC}/css/parts")

def folders_of(root):
    return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_dir() and ".harness" not in p.relative_to(root).parts}

def nested(levels):
    """Đường dẫn có đúng `levels` cấp, tính cả tên tệp."""
    return "/".join([SRC, *["d"] * (levels - 3), "x.py"])

# ---------- ghi trong bản nháp ----------

@pytest.mark.parametrize("path, made", [(CSS, FOLDERS[:1]), (DEEP, FOLDERS)])
def test_a_write_makes_the_missing_folders_in_the_draft_only(dgw, ws, path, made):
    before = folders_of(ws)
    result = dgw.execute(ctx(), write(path))
    draft = dgw.draft("task_1")
    assert result.status is Status.EXECUTED and (draft.root / path).read_bytes() == b"new"
    assert draft.folders == set(made) and folders_of(ws) == before

def test_the_new_folders_are_private(dgw):
    dgw.execute(ctx(), write(DEEP))
    assert [stat.S_IMODE((dgw.draft("task_1").root / name).stat().st_mode) for name in FOLDERS] == [0o700, 0o700]

def test_a_second_file_uses_the_same_folder(dgw):
    for path in (CSS, f"{SRC}/css/theme.css"):
        assert dgw.execute(ctx(), write(path)).status is Status.EXECUTED
    assert dgw.draft("task_1").folders == {FOLDERS[0]}

def test_writing_into_a_known_folder_makes_nothing(dgw):
    dgw.execute(ctx(), write(A))
    assert dgw.draft("task_1").folders == set()

@pytest.mark.parametrize("action", [read, delete])
def test_reading_or_deleting_never_makes_a_folder(dgw, action):
    dgw.execute(ctx(), read(A))
    dgw.execute(ctx(), action(CSS))
    assert not (dgw.draft("task_1").root / FOLDERS[0]).exists()

def test_without_drafts_a_missing_folder_is_still_refused(make, ws):
    result = make(policy=policy()).execute(ctx(), write(CSS))
    assert (result.status, result.error) == (Status.FAILED, "not_found") and not (ws / FOLDERS[0]).exists()

def test_a_file_in_the_place_of_a_folder_is_refused(dgw):
    result = dgw.execute(ctx(), write(f"{A}/x.py"))
    assert (result.status, result.error) == (Status.FAILED, "not_found")

@pytest.mark.parametrize("path", ["workspace/other/x.py", "secrets/new/x.py", ".harness/new/x.py", "../new/x.py"])
def test_a_folder_outside_the_write_zones_is_never_made(dgw, ws, path):
    before = folders_of(ws)
    dgw.execute(ctx(), read(A))
    in_draft = folders_of(dgw.draft("task_1").root)
    assert dgw.execute(ctx(), write(path)).status is not Status.EXECUTED
    assert folders_of(ws) == before and folders_of(dgw.draft("task_1").root) == in_draft

def test_the_deepest_path_allowed_can_be_reviewed(dgw):
    assert dgw.execute(ctx(), write(nested(20))).status is Status.EXECUTED
    assert [c.path for c, _, _ in dgw.changes("task_1").files] == [nested(20)]

def test_a_deeper_path_is_refused_and_makes_nothing(dgw):
    result = dgw.execute(ctx(), write(nested(21)))
    assert (result.status, result.error) == (Status.FAILED, "unsafe_path")
    assert not (dgw.draft("task_1").root / SRC / "d").exists()

@pytest.mark.parametrize("name", ["a\nb", "a\x1bb", "a\x7f"])
def test_a_folder_name_that_cannot_be_reviewed_is_refused(dgw, name):
    dgw.execute(ctx(), read(A))
    result = dgw.execute(ctx(), write(f"{SRC}/{name}/x.py"))
    assert (result.status, result.error) == (Status.FAILED, "unsafe_path")
    assert dgw.changes("task_1").files == ()

@pytest.mark.parametrize("name", ["a\nb.py", "a\x1bb.py", "a\x7f"])
def test_a_file_name_that_cannot_be_reviewed_never_blocks_the_draft(dgw, name):
    dgw.execute(ctx(), write(A))
    result = dgw.execute(ctx(), write(f"{SRC}/{name}"))
    assert (result.status, result.error) == (Status.FAILED, "unsafe_path")
    assert [change.path for change, _, _ in dgw.changes("task_1").files] == [A]

def test_such_a_name_is_refused_without_drafts_too(make, ws):
    result = make(policy=policy()).execute(ctx(), write(f"{SRC}/a\nb.py"))
    assert (result.status, result.error) == (Status.FAILED, "unsafe_path") and not (ws / SRC / "a\nb.py").exists()

def test_such_a_name_can_still_be_read_and_deleted(make, ws):
    # Bản nháp do phiên bản cũ để lại, hay workspace có sẵn: agent phải dọn được.
    path = ws / SRC / "a\nb.py"
    path.write_text("original")
    gw = make(policy=policy())
    assert gw.execute(ctx(), read(f"{SRC}/a\nb.py")).status is Status.EXECUTED
    assert gw.execute(ctx(), delete(f"{SRC}/a\nb.py")).status is Status.EXECUTED and not path.exists()

@pytest.mark.parametrize("path", [f"{SRC}/.git/config", f"{SRC}/lib/.GIT/hooks/pre-commit"])
def test_a_git_folder_is_never_made(dgw, path):
    dgw.execute(ctx(), read(A))
    result = dgw.execute(ctx(), write(path))
    assert (result.status, result.error) == (Status.FAILED, "unsafe_path")
    assert dgw.draft("task_1").folders == set() and not (dgw.draft("task_1").root / SRC / "lib").exists()

def test_a_folder_swapped_for_a_symlink_is_not_followed(dgw, tmp_path, monkeypatch):
    target = tmp_path / "elsewhere"
    target.mkdir()
    dgw.execute(ctx(), read(A))
    real = os.mkdir

    def mkdir(name, *args, **kwargs):
        if name == "css":
            os.symlink(target, name, dir_fd=kwargs["dir_fd"])
            raise FileExistsError()
        return real(name, *args, **kwargs)

    monkeypatch.setattr(os, "mkdir", mkdir)
    result = dgw.execute(ctx(), write(CSS))
    assert (result.status, result.error) == (Status.FAILED, "unsafe_path") and list(target.iterdir()) == []

# ---------- xem và áp dụng ----------

def test_changes_names_the_folders_that_will_be_made(dgw):
    dgw.execute(ctx(), write(DEEP))
    dgw.execute(ctx(), write(A))
    assert dgw.changes("task_1").folders == FOLDERS

def test_a_folder_left_empty_in_the_draft_is_not_named_or_made(dgw, ws):
    dgw.execute(ctx(), write(DEEP))
    (dgw.draft("task_1").root / DEEP).unlink()
    dgw.execute(ctx(), write(A))
    review = dgw.changes("task_1")
    dgw.apply_changes("task_1", review.digest, "human")
    assert review.folders == () and not (ws / FOLDERS[0]).exists()

def test_apply_makes_the_folders_and_the_file(dgw, ws):
    old = os.umask(0o022)
    try:
        push(dgw, "task_1", write(DEEP), write(CSS))
    finally:
        os.umask(old)
    assert (ws / DEEP).read_bytes() == (ws / CSS).read_bytes() == b"new"
    assert [stat.S_IMODE((ws / name).stat().st_mode) for name in FOLDERS] == [0o755, 0o755]

def test_a_folder_the_owner_already_made_is_used_and_not_claimed(dgw, ws):
    dgw.execute(ctx(), write(DEEP))
    (ws / FOLDERS[0]).mkdir()
    review = dgw.changes("task_1")
    dgw.apply_changes("task_1", review.digest, "human")
    dgw.rollback("cp_0001", "human")
    assert review.folders == FOLDERS[1:] and (ws / FOLDERS[0]).is_dir() and not (ws / FOLDERS[1]).exists()

@pytest.mark.parametrize("put", [lambda p: p.write_text("owner"), lambda p: p.symlink_to("..")])
def test_something_else_in_the_place_of_the_folder_is_a_conflict(dgw, ws, put):
    dgw.execute(ctx(), write(CSS))
    put(ws / FOLDERS[0])
    error = refuse("conflict", dgw.apply_changes, "task_1", dgw.changes("task_1").digest, "human")
    assert error.paths == (CSS,)

def test_a_known_folder_the_owner_removed_is_not_made_again(dgw, ws):
    dgw.execute(ctx(), write(f"{SRC}/fresh.py"))
    (ws / SRC).rename(ws / "workspace/moved")
    refuse("conflict", dgw.apply_changes, "task_1", dgw.changes("task_1").digest, "human")
    assert not (ws / SRC).exists()

# ---------- rollback ----------

def test_rollback_removes_the_files_and_the_folders(dgw, ws):
    before, dirs = content(ws), folders_of(ws)
    push(dgw, "task_1", write(DEEP), write(CSS), write(A))
    assert dgw.rollback("cp_0001", "human") == 3
    assert content(ws) == before and folders_of(ws) == dirs and dgw.kept_folders("cp_0001") == ()

def test_rollback_keeps_a_folder_that_holds_something_else(dgw, ws):
    push(dgw, "task_1", write(DEEP))
    (ws / FOLDERS[0] / ".DS_Store").write_text("finder")
    dgw.rollback("cp_0001", "human")
    assert (ws / FOLDERS[0] / ".DS_Store").read_text() == "finder" and not (ws / FOLDERS[1]).exists()
    assert dgw.kept_folders("cp_0001") == FOLDERS[:1]

def test_rollback_is_fine_when_the_owner_removed_the_folder(dgw, ws):
    push(dgw, "task_1", write(CSS), write(A))
    (ws / CSS).unlink()
    (ws / FOLDERS[0]).rmdir()
    assert dgw.rollback("cp_0001", "human") == 1 and dgw.kept_folders("cp_0001") == ()

def test_a_later_checkpoint_in_the_same_folder_keeps_it(dgw, ws):
    push(dgw, "task_1", write(CSS))
    push(dgw, "task_2", write(f"{SRC}/css/theme.css"))
    dgw.rollback("cp_0001", "human")
    assert not (ws / CSS).exists() and (ws / f"{SRC}/css/theme.css").exists() and dgw.kept_folders("cp_0001") == FOLDERS[:1]

def test_a_folder_a_newer_checkpoint_needs_is_rolled_back_after_it(dgw, ws):
    push(dgw, "task_1", write(CSS))
    (ws / FOLDERS[0] / "mine.css").write_text("owner")
    push(dgw, "task_2", delete(f"{SRC}/css/mine.css"))
    assert refuse("newer_first", dgw.rollback, "cp_0001", "human").checkpoints == ("cp_0002",)
    dgw.rollback("cp_0002", "human")
    dgw.rollback("cp_0001", "human")
    assert (ws / FOLDERS[0] / "mine.css").read_text() == "owner" and not (ws / CSS).exists()

def test_the_log_counts_the_folders(dgw, events):
    push(dgw, "task_1", write(DEEP))
    assert [events(name)[0]["data"]["folders"] for name in ("apply_started", "checkpoint_created", "applied")] == [2, 2, 2]

# ---------- lỗi giữa chừng ----------

@pytest.fixture
def case(tmp_path):
    """Workspace có `src/keep.py`; bản nháp thêm hai tệp trong `src/css` và `src/css/parts`."""
    ws, work = tmp_path / "ws", tmp_path / "work"
    for root in (ws, work):
        (root / "src").mkdir(parents=True)
        (root / "src/keep.py").write_text("keep")
    base = snap.take_snapshot(ws, tmp_path / "store", ())
    (work / "src/css/parts").mkdir(parents=True)
    (work / "src/css/a.css").write_text("a")
    (work / "src/css/parts/b.css").write_text("b")
    diff = snap.compute_diff(tmp_path / "store", base.id, work)
    fd = os.open(ws, os.O_RDONLY | os.O_DIRECTORY)
    yield SimpleNamespace(ws=ws, fd=fd, diff=diff, before=scan(ws), after=scan(work), read=lambda path: (work / path).read_bytes())
    os.close(fd)

NAMES = ("src/css", "src/css/parts")
# `apply` gọi `mkdir` hai lần cho `.harness/checkpoints` trước, nên thư mục mới là lần thứ ba và thứ tư (đếm từ 0: 2, 3).

def create(case, folders=NAMES):
    return cp.create(case.fd, "task_1", case.diff, case.read, (), folders=folders)

def clean(case):
    return scan(case.ws) == case.before and folders_of(case.ws) == {"src"}

def test_the_checkpoint_remembers_the_folders_before_the_first_write(case):
    made = create(case)
    assert made.folders == NAMES and cp.load(case.fd, made.id) == made and clean(case)

def test_folders_that_were_not_declared_are_a_conflict(case):
    assert refuse("conflict", create, case, ()).paths == ("src/css/a.css", "src/css/parts/b.css")

@pytest.mark.parametrize("folders", [("src/css",), ("src",), ("src/css", "src/css/parts", "src/css/other")])
def test_a_wrong_list_of_folders_makes_no_checkpoint(case, folders):
    refuse("unsafe_path", create, case, folders)
    assert cp.list_all(case.fd) == []

def test_a_folder_above_that_is_missing_and_not_listed_is_a_conflict(case):
    assert refuse("conflict", create, case, NAMES[1:]).paths == ("src/css/a.css", "src/css/parts/b.css")

def test_a_folder_that_held_an_old_file_is_not_new(case):
    old = snap.Change("src/css/old.css", "modified", "0" * 64, "1" * 64, 0o644, 0o644)
    assert cp._valid_folders(NAMES, case.diff.changes) and not cp._valid_folders(NAMES, (*case.diff.changes, old))

def test_the_folder_above_the_new_ones_must_still_be_there(case):
    (case.ws / "src").rename(case.ws / "moved")
    assert refuse("conflict", create, case).paths == ("src/css/a.css", "src/css/parts/b.css")

def test_a_folder_that_appears_before_the_apply_is_a_conflict(case):
    made = create(case)
    (case.ws / "src/css").mkdir()
    assert refuse("conflict", cp.apply, case.fd, made.id).paths == ("src/css",)
    assert (case.ws / "src/css").is_dir() and scan(case.ws) == case.before

def test_a_folder_that_appears_during_the_apply_is_never_removed(case, monkeypatch):
    made, real = create(case), cp._journal

    def journal(target, value):
        real(target, value)
        if value == "applying":
            (case.ws / "src/css").mkdir()

    monkeypatch.setattr(cp, "_journal", journal)
    refuse("apply_failed", cp.apply, case.fd, made.id)
    assert (case.ws / "src/css").is_dir() and scan(case.ws) == case.before

@pytest.mark.parametrize("function, count", [("mkdir", 2), ("mkdir", 3), ("link", 0), ("link", 1)])
def test_an_apply_that_fails_removes_its_folders(case, monkeypatch, function, count):
    made, real, seen = create(case), getattr(os, function), []

    def broken(*args, **kwargs):
        seen.append(args)
        if len(seen) == count + 1:
            raise OSError("disk")
        return real(*args, **kwargs)

    monkeypatch.setattr(os, function, broken)
    refuse("apply_failed", cp.apply, case.fd, made.id)
    assert clean(case) and state(case, made) == "restored"

@pytest.mark.parametrize("function, count", [("mkdir", 2), ("mkdir", 3), ("link", 0), ("link", 1), ("fsync", 4), ("fsync", 6)])
def test_a_crash_during_the_apply_is_cleaned_by_a_restore(case, monkeypatch, function, count):
    made = create(case)
    crash_after(monkeypatch, function, count)
    with pytest.raises(Crash):
        cp.apply(case.fd, made.id)
    monkeypatch.undo()
    cp.restore(case.fd, made.id)
    assert clean(case) and state(case, made) == "restored"

@pytest.mark.parametrize("function, count", [("unlink", 0), ("unlink", 1), ("rmdir", 0), ("rmdir", 1)])
def test_a_crash_during_the_restore_is_finished_by_the_next_one(case, monkeypatch, function, count):
    made = create(case)
    cp.apply(case.fd, made.id)
    crash_after(monkeypatch, function, count)
    with pytest.raises(Crash):
        cp.restore(case.fd, made.id)
    monkeypatch.undo()
    cp.restore(case.fd, made.id)
    assert clean(case) and state(case, made) == "restored"

def test_a_failed_folder_removal_can_be_finished_later(case, monkeypatch):
    made = create(case)
    cp.apply(case.fd, made.id)

    def rmdir(*args, **kwargs):
        raise PermissionError(13, "denied")

    monkeypatch.setattr(os, "rmdir", rmdir)
    refuse("io_error", cp.restore, case.fd, made.id)
    assert state(case, made) == "restoring"
    monkeypatch.undo()
    cp.restore(case.fd, made.id)
    assert clean(case)

def test_the_whole_apply_and_restore_round_trip(case):
    made = create(case)
    cp.apply(case.fd, made.id)
    assert {path: data for path, (data, _) in scan(case.ws).items()} == {path: data for path, (data, _) in case.after.items()}
    cp.restore(case.fd, made.id)
    assert clean(case)

# ---------- manifest ----------

def edit(case, made, **fields):
    path = folder(case, f"{made.id}/manifest.json")
    path.write_text(json.dumps({**json.loads(path.read_text()), **fields}))

@pytest.mark.parametrize("folders", [["src"], ["other"], ["src/css/a.css"], ["../src/css"], ["src/css", "src/css"], ["src/css/parts", "src/css"], [5], "src/css", None, []])
def test_a_manifest_with_other_folders_is_refused(case, folders):
    made = create(case)
    edit(case, made, folders=folders)
    refuse("tampered", cp.load, case.fd, made.id)

def test_a_checkpoint_without_folders_keeps_the_old_format(dgw, ws):
    push(dgw, "task_1", write(A))
    data = json.loads((ws / ".harness/checkpoints/cp_0001/manifest.json").read_text())
    assert data["version"] == 1 and "folders" not in data and dgw.kept_folders("cp_0001") == ()

# ---------- console ----------

def console(gw):
    out = io.StringIO()
    return Console(FakeBus(), gw, FakeLog(), out), out

def test_the_console_shows_the_new_folders_first(dgw):
    dgw.execute(ctx(), write(DEEP))
    screen, out = console(dgw)
    screen.handle("changes task_1")
    lines = out.getvalue().splitlines()
    assert lines[:2] == [f"new folder path={name}" for name in FOLDERS] and lines[2].startswith("created ")

def test_a_folder_name_with_hidden_characters_is_marked(dgw):
    dgw.execute(ctx(), write(f"{SRC}/a\u202eb/x.css"))
    screen, out = console(dgw)
    screen.handle("changes task_1")
    assert out.getvalue().splitlines()[0] == f"new folder path!={SRC}/a\\u202eb"

@pytest.mark.parametrize("command", ["rollback cp_0001", "rollback-task task_1"])
def test_the_console_names_a_folder_that_was_kept(dgw, ws, command):
    push(dgw, "task_1", write(CSS))
    (ws / FOLDERS[0] / "mine.txt").write_text("owner")
    screen, out = console(dgw)
    screen.handle(command)
    assert "ok rollback cp_0001 files=1\n" in out.getvalue()
    assert f"note: folder kept, it is not empty: path={FOLDERS[0]}\n" in out.getvalue()

def test_the_console_is_silent_when_nothing_was_kept(dgw):
    push(dgw, "task_1", write(CSS))
    screen, out = console(dgw)
    screen.handle("rollback cp_0001")
    assert out.getvalue() == "ok rollback cp_0001 files=1\n"

def test_a_rollback_outside_a_session_names_a_kept_folder(dgw, ws, tmp_path, monkeypatch, capsys):
    push(dgw, "task_1", write(CSS))
    (ws / FOLDERS[0] / "mine.txt").write_text("owner")
    path = tmp_path / "policy.yaml"
    path.write_text(json.dumps(policy_data(approval=())))
    assert main.main(["rollback", str(path), "cp_0001", "--workspace", str(ws), "--log", str(tmp_path / "rollback.log")]) == 0
    assert capsys.readouterr().out == f"ok rollback cp_0001 files=1\nnote: folder kept, it is not empty: path={FOLDERS[0]}\n"
