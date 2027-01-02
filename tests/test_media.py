import dataclasses
import errno
import hashlib
import os
import stat
import threading
import tracemalloc
import pytest
from harness import media

GIB = 1024 ** 3
DATA = b"frame-1 frame-2 frame-3"
MARKER = "MARKER_do_not_repeat"
UNKNOWN = "0" * 64

def sha(data):
    return hashlib.sha256(data).hexdigest()

def make(store, **kwargs):
    """Kho với trần nhỏ và đĩa giả luôn rộng, để test không phụ thuộc vào máy đang chạy."""
    options = {"max_file_bytes": 1000, "max_total_bytes": 5000, "min_free_bytes": 1, "free_bytes": lambda path: 10 ** 9}
    return media.MediaStore(store, **{**options, **kwargs})

def refuse(code, fn, *args, **kwargs):
    with pytest.raises(media.MediaError) as info:
        fn(*args, **kwargs)
    assert info.value.code == code
    return info.value

def objects(store):
    """Mọi tên trong kho, kể cả tệp dở."""
    return sorted(os.listdir(store / "objects"))

def put(ws, relative, data):
    path = ws / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path

def spoil(path, data):
    path.chmod(0o600)
    path.write_bytes(data)

@pytest.fixture
def ws(tmp_path):
    root = tmp_path / "ws"
    put(root, "media/clip.mp4", DATA)
    return root

@pytest.fixture
def root_fd(ws):
    fd = os.open(ws, os.O_RDONLY | os.O_DIRECTORY)
    yield fd
    os.close(fd)

@pytest.fixture
def store(tmp_path):
    return tmp_path / "store"

@pytest.fixture
def small_chunks(monkeypatch):
    monkeypatch.setattr(media, "_CHUNK", 4)

# ---------- cấu hình ----------

def test_the_default_limits_are_the_ones_the_owner_chose():
    assert (media.MAX_MEDIA_FILE_BYTES, media.MAX_MEDIA_TOTAL_BYTES, media.MIN_MEDIA_FREE_BYTES) == (4 * GIB, 10 * GIB, 5 * GIB)

def test_the_default_file_limit_is_used_when_none_is_given(ws, root_fd, store):
    with open(ws / "media/huge.mp4", "wb") as handle:
        handle.truncate(4 * GIB + 1)
    refuse("too_large", media.MediaStore(store, free_bytes=lambda path: 100 * GIB).add, root_fd, "media/huge.mp4")

def test_the_default_total_limit_is_used_when_none_is_given(ws, root_fd, store):
    kept = media.MediaStore(store, max_file_bytes=20 * GIB, free_bytes=lambda path: 100 * GIB)
    with open(ws / "media/huge.mp4", "wb") as handle:
        handle.truncate(10 * GIB + 1)
    refuse("quota_exceeded", kept.add, root_fd, "media/huge.mp4")

def test_the_default_free_space_limit_is_used_when_none_is_given(root_fd, store):
    refuse("no_space", media.MediaStore(store, free_bytes=lambda path: 5 * GIB).add, root_fd, "media/clip.mp4")

@pytest.mark.parametrize("name", ["max_file_bytes", "max_total_bytes", "min_free_bytes"])
@pytest.mark.parametrize("value", [0, -1, True, 1.5, "5", None])
def test_a_limit_that_is_not_a_positive_integer_is_a_bad_config(store, name, value):
    refuse("bad_config", make, store, **{name: value})

def test_a_free_space_probe_that_cannot_be_called_is_a_bad_config(store):
    refuse("bad_config", make, store, free_bytes=5)

def test_the_store_folders_are_private(store):
    make(store)
    assert [stat.S_IMODE(path.stat().st_mode) for path in (store, store / "objects")] == [0o700, 0o700]

@pytest.mark.parametrize("name", ["store", "store/objects"])
def test_a_store_behind_a_symlink_is_a_bad_config(tmp_path, store, name):
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / name).parent.mkdir(exist_ok=True)
    (tmp_path / name).symlink_to(tmp_path / "elsewhere")
    refuse("bad_config", make, store)
    assert os.listdir(tmp_path / "elsewhere") == []

@pytest.mark.parametrize("value", [None, 5, "a\x00b"])
def test_a_store_path_that_cannot_be_used_is_a_bad_config(value):
    refuse("bad_config", make, value)

def test_a_store_path_that_is_a_file_is_a_bad_config(tmp_path):
    (tmp_path / "file").write_bytes(b"x")
    refuse("bad_config", make, tmp_path / "file")

# ---------- nhận tệp vào kho ----------

def test_adding_a_file_returns_its_hash_and_size(root_fd, store):
    added = make(store).add(root_fd, "media/clip.mp4")
    assert (added.sha256, added.size) == (sha(DATA), len(DATA))

def test_a_media_file_cannot_be_changed(root_fd, store):
    added = make(store).add(root_fd, "media/clip.mp4")
    with pytest.raises(dataclasses.FrozenInstanceError):
        added.size = 1

def test_the_stored_copy_has_the_same_bytes_and_is_read_only(root_fd, store):
    added = make(store).add(root_fd, "media/clip.mp4")
    path = store / "objects" / added.sha256
    assert (path.read_bytes(), stat.S_IMODE(path.stat().st_mode)) == (DATA, 0o444)

def test_the_original_is_left_as_it_was(ws, root_fd, store):
    before = (ws / "media/clip.mp4").stat()
    make(store).add(root_fd, "media/clip.mp4")
    after = (ws / "media/clip.mp4").stat()
    assert (after.st_ino, after.st_mode, after.st_mtime_ns, after.st_nlink) == (before.st_ino, before.st_mode, before.st_mtime_ns, 1)
    assert (ws / "media/clip.mp4").read_bytes() == DATA

def test_changing_the_original_later_does_not_change_the_stored_copy(ws, root_fd, store):
    added = make(store).add(root_fd, "media/clip.mp4")
    (ws / "media/clip.mp4").write_bytes(b"other")
    assert (store / "objects" / added.sha256).read_bytes() == DATA

def test_an_empty_file_can_be_added(ws, root_fd, store):
    put(ws, "media/empty.srt", b"")
    assert make(store).add(root_fd, "media/empty.srt").sha256 == sha(b"")

def test_a_file_of_many_chunks_is_copied_whole(root_fd, store, small_chunks):
    steps = []
    added = make(store).add(root_fd, "media/clip.mp4", on_chunk=steps.append)
    assert (added.sha256, steps) == (sha(DATA), [4, 8, 12, 16, 20, 23])

def test_a_short_write_does_not_lose_bytes(root_fd, store, monkeypatch):
    real = os.write
    monkeypatch.setattr(os, "write", lambda fd, data: real(fd, bytes(data)[:3]))
    added = make(store).add(root_fd, "media/clip.mp4")
    monkeypatch.undo()
    assert (store / "objects" / added.sha256).read_bytes() == DATA

def test_a_big_file_is_not_loaded_into_memory(ws, root_fd, store):
    with open(ws / "media/big.mp4", "wb") as handle:
        handle.truncate(64 * 1024 ** 2)
    kept = make(store, max_file_bytes=GIB, max_total_bytes=GIB)
    tracemalloc.start()
    try:
        kept.add(root_fd, "media/big.mp4")
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 8 * 1024 ** 2

# ---------- tệp trùng ----------

def test_the_same_content_is_stored_once(ws, root_fd, store):
    put(ws, "media/copy.mp4", DATA)
    kept = make(store)
    assert kept.add(root_fd, "media/clip.mp4") == kept.add(root_fd, "media/copy.mp4")
    assert objects(store) == [sha(DATA)]

def test_content_already_stored_is_accepted_when_the_store_is_full(ws, root_fd, store):
    put(ws, "media/copy.mp4", DATA)
    kept = make(store, max_total_bytes=len(DATA))
    kept.add(root_fd, "media/clip.mp4")
    assert kept.add(root_fd, "media/copy.mp4").sha256 == sha(DATA)

def test_content_already_stored_is_accepted_when_the_disk_is_full(root_fd, store):
    make(store).add(root_fd, "media/clip.mp4")
    assert make(store, free_bytes=lambda path: 0).add(root_fd, "media/clip.mp4").sha256 == sha(DATA)

def test_other_content_of_the_same_size_is_stored_too(ws, root_fd, store):
    other = DATA[::-1]
    put(ws, "media/other.mp4", other)
    kept = make(store)
    kept.add(root_fd, "media/clip.mp4")
    kept.add(root_fd, "media/other.mp4")
    assert objects(store) == sorted([sha(DATA), sha(other)])

@pytest.mark.parametrize("bad", [b"x" * len(DATA), b"x"])
def test_a_stored_copy_that_was_changed_is_not_reused(root_fd, store, bad):
    kept = make(store)
    spoil(store / "objects" / kept.add(root_fd, "media/clip.mp4").sha256, bad)
    refuse("tampered", kept.add, root_fd, "media/clip.mp4")

# ---------- nguồn bị từ chối ----------

@pytest.mark.parametrize("relative", ["", ".", "..", "../clip.mp4", "/etc/passwd", "media//clip.mp4", "media/../media/clip.mp4", "media/",
                                      "media/a\nb", "media/a\x00b", "media/\ud800", None, 5, b"media/clip.mp4"])
def test_a_path_that_is_not_a_plain_relative_path_is_refused(root_fd, store, relative):
    refuse("unsafe_path", make(store).add, root_fd, relative)

def test_a_missing_file_is_refused(root_fd, store):
    refuse("source_missing", make(store).add, root_fd, "media/none.mp4")

def test_a_missing_folder_is_refused(root_fd, store):
    refuse("source_missing", make(store).add, root_fd, "none/clip.mp4")

def test_a_file_in_the_place_of_a_folder_is_refused(root_fd, store):
    refuse("unsafe_path", make(store).add, root_fd, "media/clip.mp4/x")

def test_a_symlink_to_a_file_is_refused(ws, root_fd, store):
    (ws / "media/link.mp4").symlink_to("clip.mp4")
    refuse("unsafe_path", make(store).add, root_fd, "media/link.mp4")

def test_a_symlink_in_the_folders_is_refused(ws, root_fd, store):
    (ws / "linked").symlink_to("media")
    refuse("unsafe_path", make(store).add, root_fd, "linked/clip.mp4")

def test_a_hardlinked_file_is_refused(ws, root_fd, store):
    os.link(ws / "media/clip.mp4", ws / "media/twin.mp4")
    refuse("not_regular", make(store).add, root_fd, "media/clip.mp4")

def test_a_folder_is_refused(root_fd, store):
    refuse("not_regular", make(store).add, root_fd, "media")

def test_a_fifo_is_refused_without_waiting(ws, root_fd, store):
    os.mkfifo(ws / "media/pipe.mp4")
    kept, seen = make(store), []
    thread = threading.Thread(target=lambda: seen.append(refuse("not_regular", kept.add, root_fd, "media/pipe.mp4")), daemon=True)
    thread.start()
    thread.join(5)
    assert len(seen) == 1

def test_an_error_does_not_repeat_the_file_name(root_fd, store):
    assert MARKER not in str(refuse("source_missing", make(store).add, root_fd, f"media/{MARKER}.mp4"))

# ---------- các trần ----------

def test_a_file_of_exactly_the_size_limit_is_accepted(root_fd, store):
    assert make(store, max_file_bytes=len(DATA)).add(root_fd, "media/clip.mp4").size == len(DATA)

def test_a_file_one_byte_over_the_size_limit_is_refused(root_fd, store):
    refuse("too_large", make(store, max_file_bytes=len(DATA) - 1).add, root_fd, "media/clip.mp4")

def test_files_that_exactly_fill_the_store_are_accepted(ws, root_fd, store):
    put(ws, "media/two.mp4", b"12345")
    kept = make(store, max_total_bytes=len(DATA) + 5)
    kept.add(root_fd, "media/clip.mp4")
    assert kept.add(root_fd, "media/two.mp4").size == 5

def test_a_file_that_puts_the_store_one_byte_over_is_refused(ws, root_fd, store):
    put(ws, "media/two.mp4", b"12345")
    kept = make(store, max_total_bytes=len(DATA) + 4)
    kept.add(root_fd, "media/clip.mp4")
    refuse("quota_exceeded", kept.add, root_fd, "media/two.mp4")

def test_exactly_enough_free_space_is_accepted(root_fd, store):
    assert make(store, min_free_bytes=100, free_bytes=lambda path: 100 + len(DATA)).add(root_fd, "media/clip.mp4").size == len(DATA)

def test_one_byte_too_little_free_space_is_refused(root_fd, store):
    refuse("no_space", make(store, min_free_bytes=100, free_bytes=lambda path: 99 + len(DATA)).add, root_fd, "media/clip.mp4")

def test_the_real_free_space_is_used_without_a_probe(root_fd, store):
    refuse("no_space", make(store, min_free_bytes=2 ** 62, free_bytes=None).add, root_fd, "media/clip.mp4")

# ---------- lỗi giữa chừng ----------

def once(action):
    """Làm `action` đúng một lần, ở đoạn chép đầu tiên."""
    todo = [action]
    return lambda done: todo and todo.pop()()

def rewrite_in_place(path):
    """Cùng cỡ, và trả lại giờ sửa cũ."""
    info = path.stat()
    path.write_bytes(DATA[::-1])
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))

def replace_file(path):
    path.with_name("new.mp4").write_bytes(DATA)
    os.replace(path.with_name("new.mp4"), path)

def replace_folder(path):
    path.parent.rename(path.parent.with_name("moved"))
    path.parent.symlink_to("moved")

CHANGES = {
    "grows": lambda path: path.write_bytes(DATA * 2),
    "shrinks": lambda path: os.truncate(path, 5),
    "is rewritten": rewrite_in_place,
    "is replaced": replace_file,
    "is deleted": lambda path: path.unlink(),
    "has its folder swapped for a symlink": replace_folder,
}

@pytest.mark.parametrize("change", CHANGES.values(), ids=CHANGES.keys())
def test_a_file_that_changes_during_the_copy_is_refused_and_leaves_nothing(ws, root_fd, store, small_chunks, change):
    kept = make(store)
    refuse("source_changed", kept.add, root_fd, "media/clip.mp4", on_chunk=once(lambda: change(ws / "media/clip.mp4")))
    assert objects(store) == []

def test_a_file_that_keeps_growing_does_not_keep_the_copy_going(ws, root_fd, store, small_chunks):
    steps = []
    grow = once(lambda: put(ws, "media/clip.mp4", DATA * 100))

    def watch(done):
        steps.append(done)
        grow(done)

    refuse("source_changed", make(store).add, root_fd, "media/clip.mp4", on_chunk=watch)
    assert steps == [4, 8, 12, 16, 20]

@pytest.mark.parametrize("number, code", [(errno.ENOSPC, "no_space"), (errno.EDQUOT, "no_space"), (errno.EIO, "io_error")])
def test_a_failed_write_is_reported_and_leaves_nothing(root_fd, store, monkeypatch, number, code):
    kept = make(store)

    def fail(fd, data):
        raise OSError(number, MARKER)

    monkeypatch.setattr(os, "write", fail)
    error = refuse(code, kept.add, root_fd, "media/clip.mp4")
    monkeypatch.undo()
    assert objects(store) == [] and MARKER not in str(error)

def test_a_copy_can_be_cancelled_and_leaves_nothing(root_fd, store, small_chunks):
    cancel, steps = threading.Event(), []

    def stop(done):
        steps.append(done)
        cancel.set()

    refuse("cancelled", make(store).add, root_fd, "media/clip.mp4", cancel=cancel, on_chunk=stop)
    assert (steps, objects(store)) == ([4], [])

def test_a_copy_that_is_already_cancelled_does_not_start(root_fd, store):
    cancel, steps = threading.Event(), []
    cancel.set()
    refuse("cancelled", make(store).add, root_fd, "media/clip.mp4", cancel=cancel, on_chunk=steps.append)
    assert steps == []

def test_checking_for_a_stored_copy_can_be_cancelled(root_fd, store):
    kept, cancel = make(store), threading.Event()
    kept.add(root_fd, "media/clip.mp4")
    cancel.set()
    refuse("cancelled", kept.add, root_fd, "media/clip.mp4", cancel=cancel)

@pytest.mark.parametrize("option", ["cancel", "on_chunk"])
@pytest.mark.parametrize("name", ["add", "export"])
def test_an_option_of_the_wrong_kind_is_a_bad_config(root_fd, store, name, option):
    kept = make(store)
    args = (root_fd, "media/clip.mp4") if name == "add" else (UNKNOWN, root_fd, "media/new.mp4")
    refuse("bad_config", getattr(kept, name), *args, **{option: 5})

def test_an_interrupt_leaves_nothing(root_fd, store):
    def stop(done):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        make(store).add(root_fd, "media/clip.mp4", on_chunk=stop)
    assert objects(store) == []

def test_a_part_left_by_a_crash_is_removed_by_the_next_add(root_fd, store):
    kept = make(store)
    (store / "objects" / (".tmp-" + "a" * 16)).write_bytes(b"half")
    kept.add(root_fd, "media/clip.mp4")
    assert objects(store) == [sha(DATA)]

def test_a_folder_named_like_a_part_does_not_stop_an_add(root_fd, store):
    kept = make(store)
    (store / "objects" / (".tmp-" + "a" * 16)).mkdir()
    assert kept.add(root_fd, "media/clip.mp4").size == len(DATA)

def test_only_one_change_to_the_store_runs_at_a_time(root_fd, store):
    first, second, codes = make(store), make(store), []

    def other(done):
        codes.append(refuse("busy", second.add, root_fd, "media/clip.mp4").code)
        codes.append(refuse("busy", second.remove, UNKNOWN).code)

    first.add(root_fd, "media/clip.mp4", on_chunk=other)
    assert codes == ["busy", "busy"]

def test_the_store_can_be_used_again_after_an_error(root_fd, store):
    kept = make(store)
    refuse("source_missing", kept.add, root_fd, "media/none.mp4")
    assert kept.add(root_fd, "media/clip.mp4").size == len(DATA)

# ---------- liệt kê ----------

def test_a_new_store_is_empty(store):
    kept = make(store)
    assert (kept.files(), kept.usage()) == ((), 0)

def test_files_are_listed_in_order_with_their_sizes(ws, root_fd, store):
    kept = make(store)
    for number in range(6):
        put(ws, f"media/{number}.mp4", b"x" * number)
        kept.add(root_fd, f"media/{number}.mp4")
    wanted = sorted((sha(b"x" * number), number) for number in range(6))
    assert [(file.sha256, file.size) for file in kept.files()] == wanted

def test_usage_is_the_sum_of_the_stored_sizes(ws, root_fd, store):
    put(ws, "media/two.mp4", b"12345")
    kept = make(store)
    kept.add(root_fd, "media/clip.mp4")
    kept.add(root_fd, "media/two.mp4")
    assert kept.usage() == len(DATA) + 5

def test_a_store_opened_again_still_has_its_files(root_fd, store):
    added = make(store).add(root_fd, "media/clip.mp4")
    assert make(store).files() == (added,)

def test_a_part_left_by_a_crash_counts_as_used_but_is_not_listed(store):
    kept = make(store)
    (store / "objects" / (".tmp-" + "a" * 16)).write_bytes(b"half")
    assert (kept.files(), kept.usage()) == ((), 4)

@pytest.mark.parametrize("name, create", [("notes.txt", lambda path: path.write_bytes(b"x")), (UNKNOWN, lambda path: path.mkdir()),
                                          (UNKNOWN, lambda path: path.symlink_to("/etc/hosts"))], ids=["other name", "folder", "symlink"])
def test_something_else_in_the_store_is_reported(store, name, create):
    kept = make(store)
    create(store / "objects" / name)
    refuse("tampered", kept.files)

# ---------- lấy đường dẫn để dùng ----------

def test_locate_gives_the_path_of_the_stored_copy(root_fd, store):
    kept = make(store)
    added = kept.add(root_fd, "media/clip.mp4")
    assert kept.locate(added.sha256) == (store / "objects" / added.sha256).resolve()

@pytest.mark.parametrize("value", [UNKNOWN, "", "../objects", "A" * 64, "0" * 63, UNKNOWN + "\n", None, 5])
@pytest.mark.parametrize("name", ["locate", "remove"])
def test_an_unknown_hash_is_refused(store, name, value):
    refuse("unknown_media", getattr(make(store), name), value)

def replace_with_link(path):
    path.unlink()
    path.symlink_to("/etc/hosts")

def replace_with_folder(path):
    path.unlink()
    path.mkdir()

def add_hardlink(path):
    os.link(path, path.parent.parent / "twin")

DAMAGE = {
    "same size": lambda path: spoil(path, b"x" * len(DATA)),
    "other size": lambda path: spoil(path, b"x"),
    "symlink": replace_with_link,
    "hardlink": add_hardlink,
    "folder": replace_with_folder,
}

@pytest.mark.parametrize("damage", DAMAGE.values(), ids=DAMAGE.keys())
@pytest.mark.parametrize("name", ["locate", "export"])
def test_a_stored_copy_that_was_changed_is_refused(ws, root_fd, store, name, damage):
    kept = make(store)
    added = kept.add(root_fd, "media/clip.mp4")
    damage(store / "objects" / added.sha256)
    args = (added.sha256,) if name == "locate" else (added.sha256, root_fd, "media/new.mp4")
    refuse("tampered", getattr(kept, name), *args)
    assert sorted(os.listdir(ws / "media")) == ["clip.mp4"]

def test_a_fifo_is_never_taken_for_an_empty_file(store):
    kept = make(store)
    os.mkfifo(store / "objects" / sha(b""))
    refuse("tampered", kept.locate, sha(b""))

# ---------- đưa ra ngoài kho ----------

def test_export_writes_a_separate_copy_with_normal_permissions(ws, root_fd, store):
    kept = make(store)
    added = kept.add(root_fd, "media/clip.mp4")
    old = os.umask(0o022)
    try:
        kept.export(added.sha256, root_fd, "media/new.mp4")
    finally:
        os.umask(old)
    info = (ws / "media/new.mp4").stat()
    assert ((ws / "media/new.mp4").read_bytes(), stat.S_IMODE(info.st_mode), info.st_nlink) == (DATA, 0o644, 1)

def test_export_never_replaces_a_file(ws, root_fd, store):
    put(ws, "media/other.mp4", b"keep me")
    kept = make(store)
    added, steps = kept.add(root_fd, "media/clip.mp4"), []
    refuse("exists", kept.export, added.sha256, root_fd, "media/other.mp4", on_chunk=steps.append)
    assert (ws / "media/other.mp4").read_bytes() == b"keep me" and steps == []

def test_export_does_not_replace_a_file_that_appears_during_the_copy(ws, root_fd, store):
    kept = make(store)
    added = kept.add(root_fd, "media/clip.mp4")
    refuse("exists", kept.export, added.sha256, root_fd, "media/new.mp4", on_chunk=once(lambda: put(ws, "media/new.mp4", b"keep me")))
    assert (ws / "media/new.mp4").read_bytes() == b"keep me" and sorted(os.listdir(ws / "media")) == ["clip.mp4", "new.mp4"]

def test_export_does_not_follow_a_symlink(ws, root_fd, store, tmp_path):
    (ws / "media/new.mp4").symlink_to(tmp_path / "outside.mp4")
    kept = make(store)
    added = kept.add(root_fd, "media/clip.mp4")
    refuse("exists", kept.export, added.sha256, root_fd, "media/new.mp4")
    assert not (tmp_path / "outside.mp4").exists()

def test_export_through_a_symlinked_folder_is_refused(ws, root_fd, store, tmp_path):
    (tmp_path / "outside").mkdir()
    (ws / "linked").symlink_to(tmp_path / "outside")
    kept = make(store)
    added = kept.add(root_fd, "media/clip.mp4")
    refuse("unsafe_path", kept.export, added.sha256, root_fd, "linked/new.mp4")
    assert os.listdir(tmp_path / "outside") == []

@pytest.mark.parametrize("relative", ["", "..", "../new.mp4", "/tmp/new.mp4", "media/", "media/a\nb", None])
def test_export_to_a_path_that_is_not_plain_is_refused(root_fd, store, relative):
    kept = make(store)
    added = kept.add(root_fd, "media/clip.mp4")
    refuse("unsafe_path", kept.export, added.sha256, root_fd, relative)

def test_export_does_not_make_folders(ws, root_fd, store):
    kept = make(store)
    added = kept.add(root_fd, "media/clip.mp4")
    refuse("unsafe_path", kept.export, added.sha256, root_fd, "none/new.mp4")
    assert os.listdir(ws) == ["media"]

def test_export_of_an_unknown_hash_is_refused(ws, root_fd, store):
    refuse("unknown_media", make(store).export, UNKNOWN, root_fd, "media/new.mp4")
    assert sorted(os.listdir(ws / "media")) == ["clip.mp4"]

def test_export_needs_enough_free_space(ws, root_fd, store):
    added = make(store).add(root_fd, "media/clip.mp4")
    refuse("no_space", make(store, min_free_bytes=100, free_bytes=lambda path: 99 + len(DATA)).export, added.sha256, root_fd, "media/new.mp4")
    assert sorted(os.listdir(ws / "media")) == ["clip.mp4"]

def test_a_cancelled_export_leaves_nothing(ws, root_fd, store, small_chunks):
    kept, cancel = make(store), threading.Event()
    added = kept.add(root_fd, "media/clip.mp4")
    refuse("cancelled", kept.export, added.sha256, root_fd, "media/new.mp4", cancel=cancel, on_chunk=lambda done: cancel.set())
    assert sorted(os.listdir(ws / "media")) == ["clip.mp4"]

# ---------- xóa ----------

def test_removing_a_file_frees_its_space(root_fd, store):
    kept = make(store)
    kept.remove(kept.add(root_fd, "media/clip.mp4").sha256)
    assert (objects(store), kept.usage()) == ([], 0)

def test_removing_one_file_keeps_the_others(ws, root_fd, store):
    put(ws, "media/two.mp4", b"12345")
    kept = make(store)
    added = kept.add(root_fd, "media/clip.mp4")
    kept.add(root_fd, "media/two.mp4")
    kept.remove(added.sha256)
    assert objects(store) == [sha(b"12345")]

def test_a_stored_copy_that_was_changed_can_still_be_removed(root_fd, store):
    kept = make(store)
    added = kept.add(root_fd, "media/clip.mp4")
    spoil(store / "objects" / added.sha256, b"x")
    kept.remove(added.sha256)
    assert objects(store) == []
