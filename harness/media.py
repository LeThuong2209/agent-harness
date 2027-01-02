"""Kho ảnh, video cho agent (bước M1, `.claude/docs/media-plan.md`).

Tệp lớn không đi qua snapshot và checkpoint (chúng đọc cả tệp vào RAM). Kho chép theo từng đoạn và lưu ở
`<store>/objects/<sha256>`, chỉ đọc. Mọi truy cập vào dự án đi từng thành phần từ fd gốc, không theo symlink. Chỉ một thao tác
thay đổi kho tại một thời điểm (khóa `<store>/lock`). Lỗi chỉ mang mã và câu cố định: không chép tên tệp của agent.
"""

import contextlib
import errno
import fcntl
import hashlib
import os
import re
import secrets
import stat
import threading
from dataclasses import dataclass
from pathlib import Path
from harness.snapshot import _free_space, _valid_path, _write_all

MAX_MEDIA_FILE_BYTES = 4 * 1024 ** 3
MAX_MEDIA_TOTAL_BYTES = 10 * 1024 ** 3
MIN_MEDIA_FREE_BYTES = 5 * 1024 ** 3
_HEX64 = re.compile(r"[0-9a-f]{64}")
_TEMP = re.compile(r"\.tmp-[0-9a-f]{16}")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
# O_NONBLOCK: FIFO không có bên ghi không làm treo.
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_NEW_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
_CHUNK = 1024 * 1024
_CHANGED = ("source_changed", "the file changed while it was copied")
_DAMAGED = ("tampered", "a stored file is not what it was")

class MediaError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail

@dataclass(frozen=True)
class MediaFile:
    sha256: str
    size: int

def _fail(code, detail):
    raise MediaError(code, detail)

@contextlib.contextmanager
def _io():
    """Lỗi hệ thống còn lại thành mã lỗi, không kèm tên tệp."""
    try:
        yield
    except OSError as exc:
        if exc.errno in (errno.ENOSPC, errno.EDQUOT):
            raise MediaError("no_space", "the disk is full") from None
        raise MediaError("io_error", "a file operation failed") from None

@contextlib.contextmanager
def _owned(fd):
    try:
        yield fd
    finally:
        os.close(fd)

def _check_options(cancel, on_chunk):
    if cancel is not None and not isinstance(cancel, threading.Event):
        _fail("bad_config", "cancel must be a threading.Event")
    if on_chunk is not None and not callable(on_chunk):
        _fail("bad_config", "on_chunk must be callable")

def _open_folder(root_fd, parts, missing):
    """fd của thư mục, đi từng cấp từ fd gốc, không theo symlink. `missing` là lỗi khi thư mục không có."""
    fd = os.dup(root_fd)
    try:
        for part in parts:
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException as exc:
        os.close(fd)
        if isinstance(exc, FileNotFoundError):
            _fail(*missing)
        if isinstance(exc, OSError) and exc.errno in (errno.ELOOP, errno.ENOTDIR):
            _fail("unsafe_path", "a folder in the path is not a real folder")
        raise

def _split(relative):
    if not _valid_path(relative):
        _fail("unsafe_path", "the path must be a plain relative path")
    *parts, leaf = relative.split("/")
    return parts, leaf

def _open_source(root_fd, relative):
    """Mở tệp thường một liên kết của dự án. Trả về (fd, fstat)."""
    missing = ("source_missing", "no such file")
    parts, leaf = _split(relative)
    with _owned(_open_folder(root_fd, parts, missing)) as folder:
        try:
            fd = os.open(leaf, _FILE_FLAGS, dir_fd=folder)
        except FileNotFoundError:
            _fail(*missing)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                _fail("unsafe_path", "symlinks are not allowed")
            if exc.errno in (errno.ENXIO, errno.EOPNOTSUPP):
                _fail("not_regular", "only regular files are allowed")
            raise
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        os.close(fd)
        _fail("not_regular", "only regular files with one link are allowed")
    return fd, info

def _identity(info):
    # `ctime` đổi theo mọi lần sửa, kể cả khi cỡ và giờ sửa được trả về như cũ.
    return info.st_dev, info.st_ino, info.st_ctime_ns

def _require_same(root_fd, relative, before):
    """Đường dẫn vẫn dẫn tới đúng tệp đã mở, và tệp đó chưa đổi."""
    try:
        again, after = _open_source(root_fd, relative)
    except MediaError:
        _fail(*_CHANGED)
    os.close(again)
    if _identity(before) != _identity(after):
        _fail(*_CHANGED)

def _copy(source, size, target, cancel, on_chunk, changed):
    """Đọc fd `source` tới hết, ghi vào fd `target` nếu có, trả về SHA-256. Quá `size` byte thì dừng ngay với lỗi `changed`."""
    digest, done = hashlib.sha256(), 0
    while True:
        if cancel is not None and cancel.is_set():
            _fail("cancelled", "the copy was cancelled")
        chunk = os.read(source, _CHUNK)
        if not chunk:
            break
        done += len(chunk)
        if done > size:
            _fail(*changed)
        digest.update(chunk)
        if target is not None:
            _write_all(target, chunk)
        if on_chunk is not None:
            on_chunk(done)
    return digest.hexdigest()

@contextlib.contextmanager
def _new_file(folder, mode):
    """Tệp dở trong `folder`: trả về (tên, fd); luôn bị gỡ tên khi ra khỏi khối, nên người gọi phải đổi tên hoặc link trước đó."""
    name = ".tmp-" + secrets.token_hex(8)
    fd = os.open(name, _NEW_FLAGS, mode, dir_fd=folder)
    try:
        yield name, fd
    finally:
        os.close(fd)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(name, dir_fd=folder)

def _exists(name, folder):
    try:
        os.lstat(name, dir_fd=folder)
        return True
    except FileNotFoundError:
        return False

class MediaStore:
    def __init__(self, store, *, max_file_bytes=MAX_MEDIA_FILE_BYTES, max_total_bytes=MAX_MEDIA_TOTAL_BYTES,
                 min_free_bytes=MIN_MEDIA_FREE_BYTES, free_bytes=None):
        for name, value in (("max_file_bytes", max_file_bytes), ("max_total_bytes", max_total_bytes), ("min_free_bytes", min_free_bytes)):
            if type(value) is not int or value < 1:
                _fail("bad_config", f"{name} must be an integer >= 1")
        if free_bytes is not None and not callable(free_bytes):
            _fail("bad_config", "free_bytes must be callable")
        self._max_file = max_file_bytes
        self._max_total = max_total_bytes
        self._min_free = min_free_bytes
        self._free_bytes = free_bytes
        try:
            for path in (store, os.path.join(store, "objects")):
                if os.path.islink(path):
                    _fail("bad_config", "the store must not be a symlink")
                os.makedirs(path, mode=0o700, exist_ok=True)
            self._store = Path(store).resolve(strict=True)
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            if isinstance(exc, MediaError):
                raise
            _fail("bad_config", "the store is not usable")
        self._objects = self._store / "objects"

    # ---------- bên trong kho ----------

    @contextlib.contextmanager
    def _folder(self):
        try:
            fd = os.open(self._objects, _DIR_FLAGS)
        except OSError:
            _fail("tampered", "the store folder is not valid")
        with _owned(fd):
            yield fd

    @contextlib.contextmanager
    def _locked(self):
        """Khóa kho rồi trả về fd của thư mục tệp; đang có bên khác giữ thì `busy`."""
        with _io(), _owned(os.open(self._store / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)) as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                _fail("busy", "another change to the store is in progress")
            with self._folder() as folder:
                yield folder

    def _entries(self, folder):
        """(tên, lstat) của mọi thứ trong kho, kể cả tệp dở."""
        found = []
        for name in sorted(os.listdir(folder)):
            # Tệp vừa bị gỡ bởi một thao tác khác thì bỏ qua.
            with contextlib.suppress(FileNotFoundError):
                found.append((name, os.lstat(name, dir_fd=folder)))
        return found

    def _open_stored(self, folder, sha256):
        """Mở một tệp của kho. Trả về (fd, kích thước); nội dung chưa được kiểm."""
        if not isinstance(sha256, str) or not _HEX64.fullmatch(sha256):
            _fail("unknown_media", "no such media")
        try:
            fd = os.open(sha256, _FILE_FLAGS, dir_fd=folder)
        except FileNotFoundError:
            _fail("unknown_media", "no such media")
        except OSError:
            _fail(*_DAMAGED)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            os.close(fd)
            _fail(*_DAMAGED)
        return fd, info.st_size

    def _verify(self, folder, sha256):
        fd, size = self._open_stored(folder, sha256)
        with _owned(fd):
            if _copy(fd, size, None, None, None, _DAMAGED) != sha256:
                _fail(*_DAMAGED)
        return MediaFile(sha256, size)

    def _require_space(self, path, size):
        if size + self._min_free > _free_space(path, self._free_bytes):
            _fail("no_space", "not enough free disk space")

    # ---------- dùng kho ----------

    def add(self, root_fd, relative, *, cancel=None, on_chunk=None):
        """Chép một tệp của dự án vào kho. `on_chunk` nhận số byte đã chép."""
        _check_options(cancel, on_chunk)
        with self._locked() as folder:
            for name, info in self._entries(folder):
                # Đang giữ khóa nên tệp dở nào còn ở đây cũng là của một lần chạy đã chết.
                if _TEMP.fullmatch(name) and stat.S_ISREG(info.st_mode):
                    os.unlink(name, dir_fd=folder)
            fd, before = _open_source(root_fd, relative)
            with _owned(fd):
                size = before.st_size
                if size > self._max_file:
                    _fail("too_large", "the file is over the size limit")
                entries = self._entries(folder)
                if any(info.st_size == size for _, info in entries):
                    # Có thể đã có sẵn: tính hash trước, vì nội dung trùng không tốn thêm chỗ.
                    digest = _copy(fd, size, None, cancel, None, _CHANGED)
                    if _exists(digest, folder):
                        return self._verify(folder, digest)
                    os.lseek(fd, 0, os.SEEK_SET)
                if sum(info.st_size for _, info in entries) + size > self._max_total:
                    _fail("quota_exceeded", "the store is over its size limit")
                self._require_space(self._objects, size)
                with _new_file(folder, 0o600) as (temp, target):
                    digest = _copy(fd, size, target, cancel, on_chunk, _CHANGED)
                    _require_same(root_fd, relative, before)
                    if _exists(digest, folder):
                        # Bản trùng hợp lệ đã được nhận ở trên, nên bản này khác cỡ với hash của nó.
                        _fail(*_DAMAGED)
                    os.fsync(target)
                    os.fchmod(target, 0o444)
                    os.rename(temp, digest, src_dir_fd=folder, dst_dir_fd=folder)
                os.fsync(folder)
        return MediaFile(digest, size)

    def files(self):
        """Các tệp trong kho, theo thứ tự hash; không đọc lại nội dung."""
        with _io(), self._folder() as folder:
            found = []
            for name, info in self._entries(folder):
                if _TEMP.fullmatch(name):
                    continue
                if not _HEX64.fullmatch(name) or not stat.S_ISREG(info.st_mode):
                    _fail("tampered", "the store holds something that is not media")
                found.append(MediaFile(name, info.st_size))
            return tuple(found)

    def usage(self):
        """Số byte kho đang chiếm, kể cả tệp dở."""
        with _io(), self._folder() as folder:
            return sum(info.st_size for _, info in self._entries(folder))

    def locate(self, sha256):
        """Đường dẫn của một tệp trong kho, sau khi tính lại hash."""
        with _io(), self._folder() as folder:
            self._verify(folder, sha256)
        return self._objects / sha256

    def export(self, sha256, root_fd, relative, *, cancel=None, on_chunk=None):
        """Chép một tệp của kho ra dự án. Không bao giờ đè tệp đã có; quyền là 0644 trừ umask."""
        _check_options(cancel, on_chunk)
        parts, leaf = _split(relative)
        with _io(), self._folder() as folder:
            fd, size = self._open_stored(folder, sha256)
            with _owned(fd), _owned(_open_folder(root_fd, parts, ("unsafe_path", "the folder does not exist"))) as out:
                if _exists(leaf, out):
                    _fail("exists", "the target already exists")
                self._require_space(out, size)
                with _new_file(out, 0o644) as (temp, target):
                    if _copy(fd, size, target, cancel, on_chunk, _DAMAGED) != sha256:
                        _fail(*_DAMAGED)
                    os.fsync(target)
                    try:
                        # `link` không đè, khác với `rename`; tên tạm được gỡ ngay sau đó.
                        os.link(temp, leaf, src_dir_fd=out, dst_dir_fd=out, follow_symlinks=False)
                    except FileExistsError:
                        _fail("exists", "the target already exists")
                os.fsync(out)

    def remove(self, sha256):
        """Xóa một tệp khỏi kho, kể cả khi nội dung của nó đã hỏng."""
        if not isinstance(sha256, str) or not _HEX64.fullmatch(sha256):
            _fail("unknown_media", "no such media")
        with self._locked() as folder:
            try:
                os.unlink(sha256, dir_fd=folder)
            except FileNotFoundError:
                _fail("unknown_media", "no such media")
