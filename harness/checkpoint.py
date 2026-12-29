"""Checkpoint: áp dụng trọn một bộ thay đổi vào workspace chính và đưa về như cũ (Giai đoạn 3, bước E).

Bố cục: `.harness/checkpoints/<id>/{manifest.json, journal, old/<n>, new/<n>}` và khóa liên tiến trình `lock`. `create` lưu đủ bản
cũ và bản mới **trước lần ghi đầu**; `apply` ghi vào workspace; `restore` đưa về bản cũ. Ghi nhiều tệp không nguyên tử: chết giữa
chừng thì checkpoint ở trạng thái dở dang (`applying`, `restoring`) và chặn mọi checkpoint mới tới khi `restore` xong. `restore` so
nội dung thật của từng tệp với bản cũ và bản mới, không tin nhật ký, nên chạy lại bao nhiêu lần cũng được. Tệp khác cả hai bản là
của người khác: không bao giờ bị ghi đè. Hai checkpoint cùng đụng một tệp thì phải `restore` cái mới trước. Tệp tạm nằm trong thư mục checkpoint, không bao giờ trong workspace. Không tự xóa checkpoint cũ. Lỗi không chép nội dung hay đường dẫn vào thông báo; đường
dẫn xung đột nằm ở `CheckpointError.paths`. Chỉ harness gọi module này, agent không có đường nào tới đây.
"""
import contextlib
import errno
import fcntl
import json
import os
import re
import secrets
import shutil
import stat
from dataclasses import dataclass
from harness.normalize import _fold
from harness.snapshot import (
    HARNESS_ZONE,
    MAX_SNAPSHOT_FILE_BYTES,
    MIN_FREE_BYTES,
    Change,
    _canonical,
    _in_zone,
    _read_all,
    _sha,
    _valid_path,
    _write_all,
)

MAX_CHECKPOINT_TOTAL_BYTES = 500 * 1024 * 1024
ENTRY_BYTES = 4096
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_TAIL = 4096
_FOLDERS = (".harness", "checkpoints")
_VERSION = 1
# Chỉ dùng khi lần áp dụng có tạo thư mục; không có thì vẫn ghi dạng cũ.
_VERSION_FOLDERS = 2
_ID = re.compile(r"cp_[0-9]{4,12}")
_COUNT = re.compile(r"[0-9]{1,12}")
_STATES = frozenset({"prepared", "applying", "applied", "restoring", "restored"})
UNFINISHED = frozenset({"applying", "restoring", "damaged"})
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_NEW_FILE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
_KEYS = ("path", "kind", "old_sha256", "new_sha256", "old_mode", "new_mode")
_MISSING = "missing"
_OTHER = "other"

class CheckpointError(ValueError):
    def __init__(self, code, detail, paths=(), checkpoints=()):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail
        self.paths = tuple(sorted(paths))
        self.checkpoints = tuple(checkpoints)

@dataclass(frozen=True)
class Checkpoint:
    id: str
    task_id: str | None
    base: str | None
    diff: str | None
    changes: tuple
    state: str
    folders: tuple = ()

class _Changed(Exception):
    """Tệp đích không còn như lúc kiểm tra."""

def _fail(code, detail, paths=()):
    raise CheckpointError(code, detail, paths)

@contextlib.contextmanager
def _closing(fd):
    try:
        yield fd
    finally:
        os.close(fd)

@contextlib.contextmanager
def _io():
    """Lỗi hệ thống tệp thành `io_error`, không chép thông báo gốc (có đường dẫn)."""
    try:
        yield
    except OSError:
        raise CheckpointError("io_error", "the file system refused an operation") from None

# ---------- thư mục và khóa ----------

def _open_store(root_fd, make):
    """fd của `.harness/checkpoints`; None nếu chưa có và không được tạo."""
    fd = os.dup(root_fd)
    try:
        for name in _FOLDERS:
            if make:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(name, 0o700, dir_fd=fd)
            try:
                info = os.lstat(name, dir_fd=fd)
            except FileNotFoundError:
                os.close(fd)
                return None
            if not stat.S_ISDIR(info.st_mode):
                _fail("unsafe_path", "the checkpoint folder is not a real folder")
            child = os.open(name, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise

@contextlib.contextmanager
def lock_workspace(root_fd):
    """Khóa ghi vào workspace chính, đặt trên chính thư mục gốc nên không tạo tệp nào. Chỉ các tiến trình harness tuân theo."""
    try:
        fcntl.flock(root_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        _fail("busy", "another process is writing to the workspace")
    try:
        yield
    finally:
        fcntl.flock(root_fd, fcntl.LOCK_UN)

@contextlib.contextmanager
def _locked(root_fd):
    """Mở kho để ghi, giữ hai khóa liên tiến trình: của kho, và của workspace (Gateway giữ khi agent ghi thẳng). Bận thì `busy`."""
    with _io():
        store = _open_store(root_fd, True)
    with _closing(store):
        with _io():
            lock = os.open("lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=store)
        with _closing(lock):
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                _fail("busy", "another process is using the checkpoints")
            with lock_workspace(root_fd):
                yield store

def _ids(store):
    return sorted((name for name in os.listdir(store) if _ID.fullmatch(name)), key=_number)

def _number(checkpoint_id):
    return int(checkpoint_id[3:])

def _last_number(store):
    """Số lớn nhất từng dùng, kể cả của checkpoint đã xóa: ID nằm trong log nên không bao giờ được dùng lại."""
    try:
        text = _read_file(store, "last", 64).decode("ascii")
    except FileNotFoundError:
        text = "0"
    except (OSError, UnicodeDecodeError):
        text = ""
    if not _COUNT.fullmatch(text):
        _fail("tampered", "the checkpoint counter is not valid")
    return max([int(text), *map(_number, _ids(store))])

def _open_checkpoint(store, checkpoint_id):
    if not isinstance(checkpoint_id, str) or not _ID.fullmatch(checkpoint_id):
        _fail("unknown_checkpoint", "no such checkpoint")
    try:
        return os.open(checkpoint_id, _DIR, dir_fd=store)
    except FileNotFoundError:
        _fail("unknown_checkpoint", "no such checkpoint")
    except OSError:
        _fail("tampered", "the checkpoint folder is not valid")

def _usage(dir_fd):
    """Byte đang chiếm: mỗi mục tính ENTRY_BYTES, tệp thường cộng kích thước. Không theo symlink."""
    total = 0
    with os.scandir(dir_fd) as entries:
        for entry in entries:
            total += ENTRY_BYTES
            if entry.is_dir(follow_symlinks=False):
                with _closing(os.open(entry.name, _DIR, dir_fd=dir_fd)) as child:
                    total += _usage(child)
            elif entry.is_file(follow_symlinks=False):
                total += entry.stat(follow_symlinks=False).st_size
    return total

def usage(root_fd):
    with _io():
        store = _open_store(root_fd, False)
        if store is None:
            return 0
        with _closing(store):
            return _usage(store)

# ---------- manifest và nhật ký ----------

def _change_data(change):
    return {key: getattr(change, key) for key in _KEYS}

def _above(path):
    """Mọi thư mục phía trên `path`, từ ngoài vào trong."""
    parts = path.split("/")
    return ["/".join(parts[:count]) for count in range(1, len(parts))]

def _valid_folders(folders, changes):
    """Danh sách đã sắp xếp, không lặp; mỗi thư mục chứa ít nhất một tệp mới, và trong nó chỉ có tệp mới với thư mục cũng được khai."""
    known, used = set(folders), set()
    for change in changes:
        above = _above(change.path)
        inside = next((index for index, name in enumerate(above) if name in known), None)
        if inside is not None:
            if change.kind != "created" or not known.issuperset(above[inside:]):
                return False
            used.update(above[inside:])
    return list(folders) == sorted(used)

def _diff_hash(base, changes):
    # Cùng công thức với `snapshot.compute_diff`: mã mà chủ dự án đã duyệt.
    return _sha(_canonical({"base": base, "changes": [_change_data(change) for change in changes]}))

def _read_file(dir_fd, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    with _closing(fd):
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        data = _read_all(fd, limit)
    if data is None:
        raise OSError("too large")
    return data

def _store_file(dir_fd, name, data):
    with _closing(os.open(name, _NEW_FILE, 0o600, dir_fd=dir_fd)) as fd:
        _write_all(fd, data)
        os.fsync(fd)

def _journal(folder, state):
    """Thêm một dòng trạng thái và chờ xuống đĩa. Dòng nối vào một dòng dở thì không đọc được, tức vẫn là dở dang."""
    fd = os.open("journal", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=folder)
    with _closing(fd):
        _write_all(fd, json.dumps({"state": state}).encode("ascii") + b"\n")
        os.fsync(fd)
    os.fsync(folder)

def _state(folder):
    """Trạng thái ở dòng cuối. Nhật ký mất hoặc dòng cuối không đọc được thì coi là dở dang: `restore` so nội dung thật."""
    try:
        fd = os.open("journal", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
        with _closing(fd):
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                return "applying"
            # Chỉ cần dòng cuối, nên nhật ký dài tới đâu cũng đọc được.
            tail = os.pread(fd, _TAIL, max(0, info.st_size - _TAIL))
        lines = [line for line in tail.split(b"\n") if line.strip()]
    except OSError:
        return "applying"
    try:
        state = json.loads(lines[-1].decode("ascii"))["state"]
    except (IndexError, KeyError, TypeError, ValueError, RecursionError):
        return "applying"
    return state if isinstance(state, str) and state in _STATES else "applying"

def _load(store, checkpoint_id):
    """Đọc và kiểm manifest. Mã hash của bộ thay đổi được tính lại, nên sửa đường dẫn hay loại thay đổi đều bị phát hiện."""
    with _closing(_open_checkpoint(store, checkpoint_id)) as folder:
        try:
            data = json.loads(_read_file(folder, "manifest.json", _MAX_MANIFEST_BYTES).decode("utf-8"))
            folders = data.pop("folders", None)
            if set(data) != {"version", "task_id", "base", "diff", "changes"} or data["version"] != (_VERSION if folders is None else _VERSION_FOLDERS):
                raise ValueError
            changes = tuple(Change(**item) for item in data["changes"])
            if folders is not None and not (isinstance(folders, list) and folders and _valid_folders(folders, changes)):
                raise ValueError
            valid = isinstance(data["task_id"], str) and _diff_hash(data["base"], changes) == data["diff"]
        except (OSError, ValueError, TypeError, AttributeError, RecursionError):
            valid = False
        if not valid:
            _fail("tampered", "the manifest is not valid")
        return Checkpoint(checkpoint_id, data["task_id"], data["base"], data["diff"], changes, _state(folder), tuple(folders or ()))

def load(root_fd, checkpoint_id):
    with _io():
        store = _open_store(root_fd, False)
        if store is None:
            _fail("unknown_checkpoint", "no such checkpoint")
        with _closing(store):
            return _load(store, checkpoint_id)

def _list(store):
    found = []
    for name in _ids(store):
        try:
            found.append(_load(store, name))
        except CheckpointError:
            found.append(Checkpoint(name, None, None, None, (), "damaged"))
    return found

def list_all(root_fd):
    """Mọi checkpoint theo thứ tự tạo; cái không đọc được có trạng thái `damaged`."""
    with _io():
        store = _open_store(root_fd, False)
        if store is None:
            return []
        with _closing(store):
            return _list(store)

def sizes(root_fd):
    """Mọi checkpoint theo thứ tự tạo, kèm số byte đang chiếm."""
    with _io():
        store = _open_store(root_fd, False)
        if store is None:
            return []
        with _closing(store):
            found = []
            for item in _list(store):
                size = 0
                with contextlib.suppress(CheckpointError), _closing(_open_checkpoint(store, item.id)) as folder:
                    size = _usage(folder)
                found.append((item, size))
            return found

def _blockers(items, checkpoint_id):
    """ID các checkpoint mới hơn còn hiệu lực và đụng cùng tệp. Cái hỏng thì không biết tệp nào nên luôn tính."""
    mine = {_fold(change.path) for item in items if item.id == checkpoint_id for change in item.changes}
    folders = {_fold(name) for item in items if item.id == checkpoint_id for name in item.folders}

    def needs(change):
        # Tệp mà checkpoint mới hơn đã xóa cần thư mục của nó còn đó để trả lại.
        return _fold(change.path) in mine or change.kind == "deleted" and any(_fold(name) in folders for name in _above(change.path))

    return [item.id for item in items if _number(item.id) > _number(checkpoint_id) and (
        item.state == "damaged"
        or item.state not in ("prepared", "restored") and any(map(needs, item.changes)))]

def _require_finished(store):
    if any(item.state in UNFINISHED for item in _list(store)):
        _fail("unfinished", "an earlier checkpoint must be restored first")

# ---------- tệp trong workspace ----------

@contextlib.contextmanager
def _parent(root_fd, path):
    """(fd thư mục cha, tên) đi từng cấp không theo symlink. OSError nếu thiếu hoặc không phải thư mục thật."""
    *folders, leaf = path.split("/")
    fd = os.dup(root_fd)
    try:
        for name in folders:
            child = os.open(name, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd, leaf
    finally:
        os.close(fd)

def _look(parent, leaf):
    """(nội dung, (hash, quyền)) của tệp thường; (None, `missing`) nếu không có; (None, `other`) cho mọi thứ khác."""
    try:
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    except FileNotFoundError:
        return None, _MISSING
    except OSError:
        return None, _OTHER
    with _closing(fd):
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return None, _OTHER
        data = _read_all(fd, MAX_SNAPSHOT_FILE_BYTES)
        try:
            now = os.lstat(leaf, dir_fd=parent)
        except OSError:
            return None, _OTHER
    # Tên phải còn trỏ tới đúng tệp vừa đọc, và tệp không đổi trong lúc đọc.
    if data is None or (now.st_dev, now.st_ino, now.st_size, now.st_mtime_ns) != (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns):
        return None, _OTHER
    return data, (_sha(data), stat.S_IMODE(info.st_mode))

def _look_at(root_fd, path, folders=()):
    """Như `_look`. Thiếu thư mục cha là `other`, trừ khi thư mục thiếu nằm trong `folders` (do lần áp dụng này tạo): `missing`."""
    try:
        with _parent(root_fd, path) as (parent, leaf):
            return _look(parent, leaf)
    except FileNotFoundError:
        top = next((name for name in _above(path) if name in folders), None)
        return None, _MISSING if top is not None and _opens(root_fd, top) else _OTHER
    except OSError:
        return None, _OTHER

def _opens(root_fd, path):
    """Thư mục chứa `path` còn đó và là thư mục thật."""
    try:
        with _parent(root_fd, path):
            return True
    except OSError:
        return False

def existing(root_fd, paths):
    """Những đường dẫn đang có gì đó trong workspace. Không theo symlink."""
    found = []
    for path in paths:
        with contextlib.suppress(OSError), _parent(root_fd, path) as (parent, leaf):
            os.lstat(leaf, dir_fd=parent)
            found.append(path)
    return tuple(found)

def _make_folders(root_fd, folders, made):
    """Tạo từng thư mục, ngoài trước; ghi vào `made` ngay khi tạo xong. Đã có sẵn thì là của người khác."""
    for path in folders:
        with _parent(root_fd, path) as (parent, leaf):
            try:
                os.mkdir(leaf, 0o755, dir_fd=parent)
            except FileExistsError:
                raise _Changed() from None
            made.append(path)
            os.fsync(parent)

def _drop_folders(root_fd, folders):
    """Xóa các thư mục đã rỗng, trong trước. Còn thứ khác bên trong, đã mất hoặc không còn là thư mục thì để yên."""
    for path in reversed(folders):
        try:
            with _parent(root_fd, path) as (parent, leaf):
                os.rmdir(leaf, dir_fd=parent)
                os.fsync(parent)
        except OSError as exc:
            if exc.errno not in (errno.ENOTEMPTY, errno.EEXIST, errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                raise

def _old(change):
    return _MISSING if change.old_sha256 is None else (change.old_sha256, change.old_mode)

def _new(change):
    return _MISSING if change.new_sha256 is None else (change.new_sha256, change.new_mode)

def _put(root_fd, folder, index, path, expected, wanted, data):
    """Đổi một tệp từ `expected` sang `wanted`. So lại ngay trước khi thay; khác thì `_Changed` và không đụng vào.

    Tệp tạm nằm trong thư mục checkpoint (`folder`). Tệp mới được tạo bằng `link` nên không bao giờ đè lên tệp vừa xuất hiện."""
    with _parent(root_fd, path) as (parent, leaf):
        if wanted == _MISSING:
            if _look(parent, leaf)[1] != expected:
                raise _Changed()
            os.unlink(leaf, dir_fd=parent)
        else:
            temp = f"tmp-{index}"
            with _closing(os.open(temp, _NEW_FILE, 0o600, dir_fd=folder)) as fd:
                _write_all(fd, data)
                os.fchmod(fd, wanted[1])
                os.fsync(fd)
            if _look(parent, leaf)[1] != expected:
                raise _Changed()
            if expected == _MISSING:
                try:
                    os.link(temp, leaf, src_dir_fd=folder, dst_dir_fd=parent, follow_symlinks=False)
                except FileExistsError:
                    raise _Changed() from None
                os.unlink(temp, dir_fd=folder)
            else:
                os.replace(temp, leaf, src_dir_fd=folder, dst_dir_fd=parent)
        os.fsync(parent)

def _drop_temps(folder):
    """Xóa tệp tạm còn lại. Phải làm trước khi so tệp: chết ngay sau `link` thì tệp mới còn hai liên kết."""
    for name in os.listdir(folder):
        if name.startswith("tmp-"):
            os.unlink(name, dir_fd=folder)

def _copies(folder, kind, changes):
    """Đọc và đối chiếu mọi bản lưu `old` hoặc `new` trước khi ghi tệp nào. Sai hash thì `tampered`."""
    result = {}
    wanted = {index: getattr(change, f"{kind}_sha256") for index, change in enumerate(changes)}
    wanted = {index: digest for index, digest in wanted.items() if digest is not None}
    if not wanted:
        return result
    try:
        with _closing(os.open(kind, _DIR, dir_fd=folder)) as copies:
            for index, digest in wanted.items():
                result[index] = _read_file(copies, str(index), MAX_SNAPSHOT_FILE_BYTES)
                if _sha(result[index]) != digest:
                    raise OSError("wrong content")
    except OSError:
        _fail("tampered", "a stored copy is damaged")
    return result

def _drop_new(store, checkpoint_id):
    # Bản mới chỉ cần tới khi áp dụng xong; không xóa được thì chỉ tốn chỗ.
    with contextlib.suppress(OSError), _closing(os.open(checkpoint_id, _DIR, dir_fd=store)) as folder:
        shutil.rmtree("new", dir_fd=folder)

# ---------- ba thao tác ----------

def _check_diff(diff, forbidden):
    if not diff.changes:
        _fail("no_changes", "there is nothing to apply")
    if not all(_valid_path(change.path) and not _in_zone((*forbidden, HARNESS_ZONE), change.path) for change in diff.changes):
        _fail("unsafe_path", "a path is not allowed")
    if _diff_hash(diff.base, diff.changes) != diff.hash:
        _fail("tampered", "the changes do not match their hash")

def _require_old(root_fd, changes, folders):
    """Mọi tệp phải còn đúng bản gốc và mọi thư mục sắp tạo phải chưa có. Trả về nội dung cũ theo thứ tự; lệch thì `conflict` kèm mọi đường dẫn."""
    looks = [_look_at(root_fd, change.path, folders) for change in changes]
    wrong = [change.path for change, (_, found) in zip(changes, looks) if found != _old(change)]
    wrong += existing(root_fd, folders)
    if wrong:
        _fail("conflict", "the workspace changed since the draft was made", wrong)
    return [data for data, _ in looks]

def create(root_fd, task_id, diff, read_new, forbidden, *, folders=(), max_total_bytes=MAX_CHECKPOINT_TOTAL_BYTES, min_free_bytes=MIN_FREE_BYTES):
    """Lưu bản cũ (từ workspace) và bản mới (`read_new(đường dẫn)`) của mọi tệp trong `diff`. Workspace không đổi.

    `folders`: các thư mục chưa có mà `apply` phải tạo cho tệp mới, ngoài trước."""
    _check_diff(diff, forbidden)
    if not _valid_folders(folders, diff.changes):
        _fail("unsafe_path", "a new folder is not allowed")
    with _locked(root_fd) as store, _io():
        _require_finished(store)
        for name in os.listdir(store):
            if name.startswith(".tmp-"):
                if stat.S_ISDIR(os.lstat(name, dir_fd=store).st_mode):
                    shutil.rmtree(name, ignore_errors=True, dir_fd=store)
                else:
                    os.unlink(name, dir_fd=store)
        old = _require_old(root_fd, diff.changes, folders)
        new = [None if change.new_sha256 is None else read_new(change.path) for change in diff.changes]
        if any(change.new_sha256 is not None and not (isinstance(data, bytes) and _sha(data) == change.new_sha256)
               for data, change in zip(new, diff.changes)):
            _fail("tampered", "the new content does not match the approved changes")
        extra = {"version": _VERSION_FOLDERS, "folders": list(folders)} if folders else {"version": _VERSION}
        manifest = json.dumps({**extra, "task_id": task_id, "base": diff.base, "diff": diff.hash,
                               "changes": [_change_data(change) for change in diff.changes]}, sort_keys=True).encode("utf-8")
        if len(manifest) > _MAX_MANIFEST_BYTES:
            _fail("quota_exceeded", "the change is too large")
        fresh = sum(len(data) for data in new if data is not None)
        needed = fresh + sum(len(data) for data in old if data is not None) + len(manifest) \
            + ENTRY_BYTES * (5 + sum(data is not None for data in (*old, *new)))
        if _usage(store) + needed > max_total_bytes:
            _fail("quota_exceeded", "the checkpoints are over the total size limit")
        stats = os.fstatvfs(store)
        # Lúc áp dụng còn ghi bản mới vào workspace một lần nữa.
        if needed + fresh + min_free_bytes > stats.f_frsize * stats.f_bavail:
            _fail("no_space", "not enough free space for the checkpoint")
        checkpoint_id = f"cp_{_last_number(store) + 1:04d}"
        temp = ".tmp-" + secrets.token_hex(8)
        os.mkdir(temp, 0o700, dir_fd=store)
        try:
            with _closing(os.open(temp, _DIR, dir_fd=store)) as folder:
                for kind, contents in (("old", old), ("new", new)):
                    os.mkdir(kind, 0o700, dir_fd=folder)
                    with _closing(os.open(kind, _DIR, dir_fd=folder)) as copies:
                        for index, data in enumerate(contents):
                            if data is not None:
                                _store_file(copies, str(index), data)
                        os.fsync(copies)
                _store_file(folder, "manifest.json", manifest)
                _journal(folder, "prepared")
            os.rename(temp, checkpoint_id, src_dir_fd=store, dst_dir_fd=store)
            os.fsync(store)
        except Exception:
            shutil.rmtree(temp, ignore_errors=True, dir_fd=store)
            raise
        return _load(store, checkpoint_id)

def _undo(root_fd, folder, made, old, folders):
    """Đưa mọi tệp đang đúng bản mới về bản cũ, rồi xóa những thư mục trong `folders` đã rỗng. Trả về (đã đổi, không đụng vì là của người khác)."""
    done, foreign = [], []
    _drop_temps(folder)
    for index, change in enumerate(made.changes):
        found = _look_at(root_fd, change.path, made.folders)[1]
        if found == _old(change):
            continue
        try:
            if found != _new(change):
                raise _Changed()
            _put(root_fd, folder, index, change.path, _new(change), _old(change), old.get(index))
        except _Changed:
            foreign.append(change.path)
        else:
            done.append(change.path)
    _drop_folders(root_fd, folders)
    return done, foreign

def apply(root_fd, checkpoint_id):
    """Ghi bộ thay đổi vào workspace, đúng một lần. Lỗi giữa chừng thì tự đưa về bản cũ (`apply_failed`); tệp bị người khác
    sửa trong lúc đó được giữ nguyên và checkpoint ở lại trạng thái dở dang (`restore_needed`)."""
    with _locked(root_fd) as store, _io():
        made = _load(store, checkpoint_id)
        if made.state != "prepared":
            _fail("bad_state", "this checkpoint was already used")
        _require_finished(store)
        with _closing(_open_checkpoint(store, checkpoint_id)) as folder:
            old, new = _copies(folder, "old", made.changes), _copies(folder, "new", made.changes)
            _require_old(root_fd, made.changes, made.folders)
            new_folders = []
            _journal(folder, "applying")
            try:
                _make_folders(root_fd, made.folders, new_folders)
                for index, change in enumerate(made.changes):
                    _put(root_fd, folder, index, change.path, _old(change), _new(change), new.get(index))
                _journal(folder, "applied")
            except (OSError, _Changed):
                try:
                    # Dòng `applied` có thể đã xuống đĩa dù báo lỗi: ghi `restoring` trước, không ghi được thì không hoàn tác.
                    _journal(folder, "restoring")
                    _, foreign = _undo(root_fd, folder, made, old, new_folders)
                except OSError:
                    _fail("restore_needed", "the changes could not be undone")
                if foreign:
                    _fail("restore_needed", "some files were changed by someone else", foreign)
                _journal(folder, "restored")
                _drop_new(store, checkpoint_id)
                _fail("apply_failed", "the changes were undone")
        _drop_new(store, checkpoint_id)

def restore(root_fd, checkpoint_id):
    """Đưa workspace về bản cũ. Trả về các đường dẫn đã đổi. Có tệp của người khác thì `conflict` và không ghi gì."""
    with _locked(root_fd) as store, _io():
        made = _load(store, checkpoint_id)
        if made.state == "restored":
            _drop_new(store, checkpoint_id)
            return ()
        if made.state == "prepared":
            _fail("bad_state", "this checkpoint was never applied")
        blockers = _blockers(_list(store), checkpoint_id)
        if blockers:
            raise CheckpointError("newer_first", "a newer checkpoint changed the same files", (), blockers)
        with _closing(_open_checkpoint(store, checkpoint_id)) as folder:
            old = _copies(folder, "old", made.changes)
            _drop_temps(folder)
            foreign = [change.path for change in made.changes if _look_at(root_fd, change.path, made.folders)[1] not in (_old(change), _new(change))]
            if foreign:
                _fail("conflict", "some files were changed after the checkpoint", foreign)
            _journal(folder, "restoring")
            done, foreign = _undo(root_fd, folder, made, old, made.folders)
            if foreign:
                _fail("conflict", "some files were changed during the restore", foreign)
            _journal(folder, "restored")
        _drop_new(store, checkpoint_id)
        return tuple(sorted(done))

def drop(root_fd, checkpoint_id):
    """Xóa hẳn một checkpoint; sau đó không `restore` được nữa. Cái dở dang thì từ chối, vì bản cũ của nó còn cần."""
    with _locked(root_fd) as store, _io():
        with _closing(_open_checkpoint(store, checkpoint_id)) as folder:
            # Đọc nhật ký trực tiếp: manifest hỏng vẫn xóa được nếu việc ghi đã xong.
            if _state(folder) in UNFINISHED:
                _fail("unfinished", "this checkpoint must be restored first")
        number = _last_number(store)
        temp = ".tmp-" + secrets.token_hex(8)
        _store_file(store, temp, str(number).encode("ascii"))
        os.replace(temp, "last", src_dir_fd=store, dst_dir_fd=store)
        # Đổi tên trước: chết giữa lúc xóa thì không còn checkpoint khuyết nào, phần sót được `create` sau dọn.
        gone = ".tmp-" + secrets.token_hex(8)
        os.rename(checkpoint_id, gone, src_dir_fd=store, dst_dir_fd=store)
        # Từ đây việc xóa đã có tác dụng: lỗi sau đó không được báo thành "chưa xóa".
        with contextlib.suppress(OSError):
            os.fsync(store)
        shutil.rmtree(gone, ignore_errors=True, dir_fd=store)
