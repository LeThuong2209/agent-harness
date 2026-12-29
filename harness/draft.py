"""Bản nháp của một task (Giai đoạn 3, bước E0).

Agent ghi vào bản nháp, không ghi vào workspace chính. Mỗi bản nháp nằm trong `.harness/drafts/<run_id>/<id>/`: `base/` là kho
snapshot bất biến của workspace chính lúc bắt đầu, `work/` là bản sao ghi được. Bản nháp chỉ chứa tệp mà ít nhất một role được
chạm tới (`include`), cộng các thư mục rỗng ở đó để tạo được tệp mới. Không tạo được thì xóa hết và báo `DraftError`; người gọi
không bao giờ được quay sang ghi vào workspace chính. Chỉ Gateway gọi module này.

Tệp `task` trong bản nháp ghi tên task, để phiên sau dọn được. Mỗi phiên giữ khóa trên thư mục `<run_id>` của mình: khóa còn giữ
nghĩa là phiên còn chạy, và bản nháp của nó không bị phiên khác đụng tới.
"""
import contextlib
import errno
import fcntl
import os
import re
import secrets
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path
from harness import snapshot
from harness.normalize import path_matches

DRAFTS = (".harness", "drafts")
_GIT = ("**/.git", "**/.git/**")
_RUN = re.compile(r"[0-9a-f]{8}")
_NAME = re.compile(r"[0-9a-f]{16}")
_SNAPSHOT = re.compile(r"[0-9a-f]{64}")
_TASK = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

class DraftError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail
        # Không xóa hết được phần đã tạo.
        self.leftover = False

@dataclass(frozen=True)
class OldDraft:
    """Một bản nháp do phiên đã kết thúc để lại. `task_id` là None nếu không rõ."""
    task_id: str | None
    run: str
    name: str
    identity: tuple
    # Lúc phiên cũ mở bản nháp (giờ của tệp `task`); None nếu không đọc được.
    started: float | None = None

@dataclass(frozen=True)
class Draft:
    id: str
    task_id: str
    base_id: str
    root: Path
    store: Path
    files: int
    identity: tuple
    # Thư mục harness đã tạo thêm trong `work` khi agent ghi tệp. Chỉ những cái này được `apply` tạo ở workspace chính.
    folders: set = field(default_factory=set, compare=False)

def _private_dir(parent_fd, name):
    """Mở thư mục con riêng tư, tạo nếu chưa có; symlink bị từ chối."""
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    except FileExistsError:
        if stat.S_ISLNK(os.lstat(name, dir_fd=parent_fd).st_mode):
            raise DraftError("unsafe_path", "the drafts folder must not be a symlink") from None
    return os.open(name, _DIR, dir_fd=parent_fd)

@contextlib.contextmanager
def _closing(fd):
    try:
        yield fd
    finally:
        os.close(fd)

def _identity(info):
    return (info.st_dev, info.st_ino)

def _open_path(root_fd, parts):
    """fd của thư mục, đi từng cấp từ fd của workspace, không theo symlink."""
    fd = os.dup(root_fd)
    try:
        for part in parts:
            child = os.open(part, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise

def _is_draft(folder_fd):
    """Thư mục chỉ chứa đúng thứ `create_draft` tạo ra: tệp `task`, rồi `base`, rồi `work` (phần sau có thể thiếu nếu chết giữa chừng).
    `work` được tạo sau khi `base` đã có snapshot, nên có `work` mà không có snapshot thì không phải của harness."""
    kinds = {"task": stat.S_ISREG, "base": stat.S_ISDIR, "work": stat.S_ISDIR}
    names = os.listdir(folder_fd)
    if not all(name in kinds and kinds[name](os.lstat(name, dir_fd=folder_fd).st_mode) for name in names):
        return False
    stored = []
    if "base" in names:
        fd = os.open("base", _DIR, dir_fd=folder_fd)
        try:
            stored = os.listdir(fd)
        finally:
            os.close(fd)
    if "work" in names:
        return len(stored) == 1 and _SNAPSHOT.fullmatch(stored[0]) is not None
    return all(_SNAPSHOT.fullmatch(name) or name.startswith(".tmp-") for name in stored)

def _undo_create(parent, name, inside, identity):
    """Xóa bản nháp tạo dở, chỉ khi vẫn đúng là nó. Trả về True nếu không còn gì."""
    try:
        if inside is None:
            os.rmdir(name, dir_fd=parent)
            return True
        same = _identity(os.lstat(name, dir_fd=parent)) == _identity(os.fstat(inside)) and _is_draft(inside)
        if not same or identity is not None and _identity(os.lstat("work", dir_fd=inside)) != identity:
            return False
    except OSError:
        return False
    return _remove(parent, name)

def hold_run(root_fd, run_id):
    """Tạo thư mục của phiên và giữ khóa trên nó tới khi đóng fd trả về (hoặc tiến trình thoát)."""
    fd = os.dup(root_fd)
    try:
        for part in (*DRAFTS, run_id):
            child = _private_dir(fd, part)
            os.close(fd)
            fd = child
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException as exc:
        os.close(fd)
        if isinstance(exc, OSError):
            raise DraftError("draft_failed", "the drafts folder is not usable") from None
        raise

def _folders(dir_fd, prefix, forbidden, include, found):
    """Các thư mục có thể chứa tệp thuộc `include`, bỏ vùng cấm và symlink."""
    with os.scandir(dir_fd) as entries:
        names = sorted(entry.name for entry in entries if entry.is_dir(follow_symlinks=False))
    for name in names:
        relative = prefix + name
        if any(path_matches(path, forbidden, case_sensitive=False) for path in (relative, relative + "/_")):
            continue
        if path_matches(relative + "/_", include):
            found.append(relative)
        child = os.open(name, _DIR, dir_fd=dir_fd)
        try:
            _folders(child, relative + "/", forbidden, include, found)
        finally:
            os.close(child)
    return found

def _fill(work, base, store, folders):
    """Chép các tệp của snapshot vào `work` với quyền gốc. `work` vừa được tạo, chỉ harness biết tên."""
    for relative in folders:
        os.makedirs(work / relative, mode=0o700, exist_ok=True)
    for file in base.files:
        data = (store / base.id / "files" / file.path).read_bytes()
        target = work / file.path
        os.makedirs(target.parent, mode=0o700, exist_ok=True)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            os.fchmod(handle.fileno(), file.mode)

def create_draft(root, root_fd, run_id, task_id, forbidden, include, min_free_bytes):
    """Chụp workspace chính rồi tạo bản nháp cho `task_id`. Lỗi là `DraftError`; không để lại gì."""
    forbidden = (*forbidden, *_GIT)
    opened = []
    name = secrets.token_hex(8)
    made, inside, identity = False, None, None
    try:
        parent = root_fd
        for part in (*DRAFTS, run_id):
            parent = _private_dir(parent, part)
            opened.append(parent)
        os.mkdir(name, 0o700, dir_fd=parent)
        made = True
        inside = os.open(name, _DIR, dir_fd=parent)
        opened.append(inside)
        with os.fdopen(os.open("task", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=inside), "w", encoding="utf-8") as handle:
            handle.write(task_id)
        folder = Path(root).joinpath(*DRAFTS, run_id, name)
        store, work = folder / "base", folder / "work"
        base = snapshot.take_snapshot(root, store, forbidden, include=include, min_free_bytes=min_free_bytes)
        stats = os.statvfs(folder)
        if base.total_bytes + min_free_bytes > stats.f_frsize * stats.f_bavail:
            raise DraftError("no_space", "not enough free space for the draft")
        os.mkdir("work", 0o700, dir_fd=inside)
        identity = _identity(os.lstat("work", dir_fd=inside))
        _fill(work, base, store, _folders(root_fd, "", forbidden, include, []))
        # Chép xong mới đối chiếu: bản nháp phải khớp đúng bản gốc trước khi agent chạm vào.
        if snapshot.compute_diff(store, base.id, work).changes:
            raise DraftError("source_changed", "the draft does not match its base")
        draft = Draft(name, task_id, base.id, work, store, len(base.files), identity)
        # Phần trên dùng đường dẫn: đi lại từ fd của workspace để chắc rằng vẫn là đúng thư mục đã tạo.
        os.close(open_work(root_fd, draft))
        return draft
    except BaseException as exc:
        leftover = made and not _undo_create(parent, name, inside, identity)
        if isinstance(exc, snapshot.SnapshotError):
            exc = DraftError(exc.code, "the workspace cannot be copied")
        elif isinstance(exc, OSError):
            exc = DraftError("draft_failed", "the draft cannot be created")
        if isinstance(exc, DraftError):
            exc.leftover = leftover
        raise exc from None
    finally:
        for fd in opened:
            os.close(fd)

def open_work(root_fd, draft):
    """Mở `work/` của bản nháp từ fd của workspace, không theo symlink. Không còn đúng thư mục đã tạo thì `root_changed`."""
    try:
        fd = _open_path(root_fd, (*DRAFTS, draft.root.parts[-3], draft.id, "work"))
    except OSError:
        raise DraftError("root_changed", "the draft folder was replaced") from None
    if _identity(os.fstat(fd)) != draft.identity:
        os.close(fd)
        raise DraftError("root_changed", "the draft folder was replaced")
    return fd

def _remove(run_fd, name):
    try:
        shutil.rmtree(name, dir_fd=run_fd)
        return True
    except OSError:
        return False

def remove_draft(root_fd, draft):
    """Xóa trọn bản nháp. Trả về True nếu không còn gì. Thư mục đã bị thay bằng thứ khác thì để nguyên."""
    try:
        os.close(open_work(root_fd, draft))
        run_fd = _open_path(root_fd, (*DRAFTS, draft.root.parts[-3]))
    except (DraftError, OSError):
        return False
    try:
        return _task_of(run_fd, draft.id) == draft.task_id and _remove(run_fd, draft.id)
    finally:
        os.close(run_fd)

def _task_of(run_fd, name):
    """Tên task ghi trong một bản nháp, hoặc None nếu không đọc được, không hợp lệ, hay thư mục có thứ không phải của harness."""
    try:
        folder = os.open(name, _DIR, dir_fd=run_fd)
        try:
            if not _is_draft(folder):
                return None
            fd = os.open("task", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
        finally:
            os.close(folder)
        try:
            text = os.read(fd, 65).decode("ascii")
        finally:
            os.close(fd)
    except (OSError, UnicodeDecodeError):
        return None
    return text if _TASK.fullmatch(text) else None

def _open_ended(drafts_fd, run):
    """fd (đang giữ khóa) của một phiên đã kết thúc, hoặc None nếu phiên còn chạy hay không mở được."""
    try:
        fd = os.open(run, _DIR, dir_fd=drafts_fd)
    except OSError:
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except OSError:
        os.close(fd)
        return None

def _started(run_fd, name):
    try:
        return os.lstat(f"{name}/task", dir_fd=run_fd).st_mtime
    except OSError:
        return None

def is_busy(root_fd, task_id):
    """Có phiên đang chạy nào giữ bản nháp của task này không. Chỉ đọc."""
    try:
        drafts = _open_path(root_fd, DRAFTS)
    except OSError:
        return False
    try:
        for run in (name for name in os.listdir(drafts) if _RUN.fullmatch(name)):
            ended = _open_ended(drafts, run)
            if ended is not None:
                os.close(ended)
                continue
            try:
                with _closing(os.open(run, _DIR, dir_fd=drafts)) as fd:
                    if any(_NAME.fullmatch(name) and _task_of(fd, name) == task_id for name in os.listdir(fd)):
                        return True
            except OSError:
                continue
        return False
    finally:
        os.close(drafts)

def open_old(root, root_fd, old):
    """(Draft, fd đang giữ khóa phiên của nó) cho một bản nháp đã liệt kê. Người gọi đóng fd khi không dùng bản nháp nữa.

    Bản gốc được kiểm lại từng tệp. `folders` không được lưu, nên suy ra: mọi thư mục trong `work` mà bản gốc không có tệp nào ở dưới."""
    try:
        with _closing(_open_path(root_fd, DRAFTS)) as drafts:
            fd = _open_ended(drafts, old.run)
    except OSError:
        fd = None
    if fd is None:
        raise DraftError("draft_busy", "another session holds the draft")
    try:
        if _identity(os.lstat(old.name, dir_fd=fd)) != old.identity or _task_of(fd, old.name) != old.task_id:
            raise DraftError("draft_broken", "the draft changed since it was listed")
        folder = Path(root).joinpath(*DRAFTS, old.run, old.name)
        with _closing(_open_path(fd, (old.name, "base"))) as stored, _closing(_open_path(fd, (old.name, "work"))) as work:
            base_id, = os.listdir(stored)
            base = snapshot.verify_snapshot(folder / "base", base_id)
            known = {"/".join(parts[:count]) for parts in (file.path.split("/") for file in base.files) for count in range(1, len(parts))}
            folders = set(_folders(work, "", (), ("**",), [])) - known
            draft = Draft(old.name, old.task_id, base_id, folder / "work", folder / "base", len(base.files), _identity(os.fstat(work)), folders)
        # Phần trên có dùng đường dẫn: đi lại từ fd của workspace.
        os.close(open_work(root_fd, draft))
        return draft, fd
    except BaseException as exc:
        os.close(fd)
        if isinstance(exc, (OSError, ValueError)) and getattr(exc, "code", None) != "draft_broken":
            raise DraftError("draft_broken", "the draft cannot be read") from None
        raise

def list_old(root_fd):
    """Mọi bản nháp do phiên đã kết thúc để lại. Chỉ đọc."""
    try:
        drafts = _open_path(root_fd, DRAFTS)
    except OSError:
        return []
    found = []
    try:
        for run in sorted(name for name in os.listdir(drafts) if _RUN.fullmatch(name)):
            fd = _open_ended(drafts, run)
            if fd is None:
                continue
            try:
                for name in sorted(name for name in os.listdir(fd) if _NAME.fullmatch(name)):
                    found.append(OldDraft(_task_of(fd, name), run, name, _identity(os.lstat(name, dir_fd=fd)), _started(fd, name)))
            finally:
                os.close(fd)
    finally:
        os.close(drafts)
    return found

def remove_old(root_fd, old):
    """Xóa đúng một bản nháp đã liệt kê. False nếu nó đã khác lúc liệt kê, phiên của nó đang chạy, hoặc không xóa được."""
    try:
        drafts = _open_path(root_fd, DRAFTS)
    except OSError:
        return False
    try:
        fd = _open_ended(drafts, old.run)
    finally:
        os.close(drafts)
    if fd is None:
        return False
    try:
        same = _identity(os.lstat(old.name, dir_fd=fd)) == old.identity and _task_of(fd, old.name) == old.task_id
        return same and _remove(fd, old.name)
    except OSError:
        return False
    finally:
        os.close(fd)
