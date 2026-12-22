"""Snapshot bất biến của workspace và diff so với snapshot (Giai đoạn 3, bước B).

Bố cục: `<store>/<id>/manifest.json` và `<store>/<id>/files/<đường dẫn>`. `id` là SHA-256 của
`{files, forbidden, include}`: danh sách tệp (path, size, mode, sha256) đã sắp xếp cùng phạm vi lúc chụp
(manifest lưu cả hai để `compute_diff` dùng đúng phạm vi đó). Mọi truy cập đi từng thành phần từ fd gốc,
không theo symlink. Lỗi chỉ mang mã và câu cố định: không chép tên tệp hay nội dung của agent.
Chạy trong một luồng; không ghi log (người gọi ghi mã lỗi và hash).
"""
import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path
from harness.normalize import path_matches

MAX_SNAPSHOT_FILE_BYTES = 10 * 1024 * 1024
MAX_SNAPSHOT_TOTAL_BYTES = 50 * 1024 * 1024
MIN_FREE_BYTES = 100 * 1024 * 1024
HARNESS_ZONE = ".harness/**"
_HEX64 = re.compile(r"[0-9a-f]{64}")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_CHUNK = 65536
_MAX_DEPTH = 64
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_VERSION = 2

class SnapshotError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail

@dataclass(frozen=True)
class SnapshotFile:
    path: str
    size: int
    mode: int
    sha256: str

@dataclass(frozen=True)
class Snapshot:
    id: str
    files: tuple
    total_bytes: int
    forbidden: tuple
    include: tuple | None

@dataclass(frozen=True)
class Change:
    path: str
    kind: str
    old_sha256: str | None
    new_sha256: str | None
    old_mode: int | None
    new_mode: int | None

@dataclass(frozen=True)
class Diff:
    base: str
    changes: tuple
    hash: str

def _fail(code, detail):
    raise SnapshotError(code, detail)

def _sha(data):
    return hashlib.sha256(data).hexdigest()

def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")

def _entry(file):
    return {"path": file.path, "size": file.size, "mode": file.mode, "sha256": file.sha256}

def _snapshot_id(files, forbidden, include):
    scope = {"files": [_entry(f) for f in files], "forbidden": list(forbidden),
             "include": None if include is None else list(include)}
    return _sha(_canonical(scope))

def _check_limit(name, value):
    if type(value) is not int or value < 1:
        _fail("bad_config", f"{name} must be an integer >= 1")

def _check_callable(name, value):
    if value is not None and not callable(value):
        _fail("bad_config", f"{name} must be callable")

def _zones(forbidden):
    if not isinstance(forbidden, (tuple, list)) or not all(isinstance(p, str) for p in forbidden):
        _fail("bad_config", "forbidden must be a list of strings")
    return (*forbidden, HARNESS_ZONE)

def _includes(include):
    if include is None:
        return None
    if not isinstance(include, (tuple, list)) or not all(isinstance(p, str) for p in include):
        _fail("bad_config", "include must be a list of strings")
    return tuple(include)

def _in_zone(patterns, relative):
    # `rel + "/_"` để chính thư mục vùng cấm cũng bị cấm, giống Policy Engine và Gateway.
    return path_matches(relative, patterns, case_sensitive=False) or path_matches(relative + "/_", patterns, case_sensitive=False)

def _bad_name(name):
    if not name or name in (".", ".."):
        return True
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        return True
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False

def _valid_path(path):
    return isinstance(path, str) and path != "" and not any(_bad_name(part) for part in path.split("/"))

def _real_root(workspace):
    try:
        root = Path(workspace).resolve(strict=True)
        if not root.is_dir():
            _fail("bad_config", "workspace is not a directory")
        return root
    except (OSError, RuntimeError, TypeError, ValueError):
        _fail("bad_config", "workspace is not usable")

def _store_inside(store_path, root):
    """Đường dẫn tương đối của store nếu nằm trong workspace (để loại ra khỏi snapshot)."""
    try:
        relative = store_path.relative_to(root)
    except ValueError:
        return None
    if relative == Path("."):
        _fail("bad_config", "store must not be the workspace")
    return relative.as_posix()

def _prepare_store(store):
    try:
        if os.path.islink(store):
            _fail("bad_config", "store must not be a symlink")
        os.makedirs(store, mode=0o700, exist_ok=True)
        path = Path(store).resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError):
        _fail("bad_config", "store is not usable")
    return path

def _excluded(relative, zones, store_rel):
    if _in_zone(zones, relative):
        return True
    return store_rel is not None and relative.casefold() == store_rel.casefold()

def _read_all(fd, limit):
    """Đọc hết fd; trả None nếu dài hơn `limit`."""
    chunks = []
    total = 0
    while True:
        chunk = os.read(fd, min(_CHUNK, limit + 1 - total))
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        total += len(chunk)
        if total > limit:
            return None

def _write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]

def _scan(dir_fd, prefix, zones, store_rel, out, depth, max_file, include):
    """Liệt kê tệp thường (đường dẫn, kích thước); từ chối mọi thứ khác. Không theo symlink.

    Có `include` thì mọi thứ ngoài nó (tên lạ, symlink, tệp đặc biệt, tệp quá lớn) bị bỏ qua chứ không bị từ chối."""
    if depth > _MAX_DEPTH:
        _fail("unsafe_path", "directory tree is too deep")
    with os.scandir(dir_fd) as entries:
        names = sorted(e.name for e in entries)
    for name in names:
        relative = prefix + name
        if _excluded(relative, zones, store_rel):
            continue
        wanted = include is None or path_matches(relative, include)
        if _bad_name(name):
            if wanted:
                _fail("unsafe_path", "file name is not allowed")
            continue
        try:
            info = os.lstat(name, dir_fd=dir_fd)
        except OSError:
            _fail("source_changed", "workspace changed while scanning")
        if stat.S_ISLNK(info.st_mode):
            if wanted:
                _fail("unsafe_path", "symlinks are not allowed")
            continue
        if stat.S_ISDIR(info.st_mode):
            try:
                child = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
            except OSError:
                _fail("source_changed", "workspace changed while scanning")
            try:
                _scan(child, relative + "/", zones, store_rel, out, depth + 1, max_file, include)
            finally:
                os.close(child)
        elif not wanted:
            continue
        elif stat.S_ISREG(info.st_mode):
            if info.st_nlink > 1:
                _fail("not_regular", "hardlinked files are not allowed")
            if info.st_size > max_file:
                _fail("too_large", "a file is over the size limit")
            out.append((relative, info.st_size))
        else:
            _fail("not_regular", "only regular files are allowed")

def _open_below(root_fd, relative, on_error):
    """Mở tệp thường từ fd gốc, từng thành phần không theo symlink. Trả về (fd, fstat)."""
    parts = relative.split("/")
    fd = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        leaf = os.open(parts[-1], _FILE_FLAGS, dir_fd=fd)
    except OSError:
        _fail(*on_error)
    finally:
        os.close(fd)
    try:
        info = os.fstat(leaf)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
            _fail(*on_error)
    except BaseException:
        os.close(leaf)
        raise
    return leaf, info

def _load(root_fd, relative, limit, on_error):
    """Đọc trọn một tệp (đi từ gốc). Trả về (bytes, quyền)."""
    fd, info = _open_below(root_fd, relative, on_error)
    try:
        data = _read_all(fd, limit)
    finally:
        os.close(fd)
    if data is None:
        _fail(*on_error)
    return data, stat.S_IMODE(info.st_mode)

_CHANGED = ("source_changed", "workspace changed while copying")

def _store_file(temp, relative, data, mode):
    destination = os.path.join(temp, "files", *relative.split("/"))
    os.makedirs(os.path.dirname(destination), mode=0o700, exist_ok=True)
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        _write_all(fd, data)
        os.fsync(fd)
        os.fchmod(fd, 0o555 if mode & 0o111 else 0o444)
    finally:
        os.close(fd)

def _copy_all(root_fd, entries, temp, max_file, on_copied):
    files = []
    for relative, size in entries:
        data, mode = _load(root_fd, relative, max_file, _CHANGED)
        if len(data) != size:
            _fail(*_CHANGED)
        _store_file(temp, relative, data, mode)
        if on_copied is not None:
            on_copied(relative)
        again, mode_again = _load(root_fd, relative, max_file, _CHANGED)
        if again != data or mode_again != mode:
            _fail(*_CHANGED)
        files.append(SnapshotFile(relative, size, mode, _sha(data)))
    return tuple(files)

def _free_space(store_path, free_bytes):
    if free_bytes is not None:
        return free_bytes(store_path)
    stats = os.statvfs(store_path)
    return stats.f_frsize * stats.f_bavail

def _write_manifest(temp, files, forbidden, include):
    manifest = {"version": _VERSION, "files": [_entry(f) for f in files], "forbidden": list(forbidden),
                "include": None if include is None else list(include)}
    body = json.dumps(manifest, sort_keys=True).encode("utf-8")
    if len(body) > _MAX_MANIFEST_BYTES:
        _fail("quota_exceeded", "manifest is over the size limit")
    fd = os.open(os.path.join(temp, "manifest.json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        _write_all(fd, body)
        os.fsync(fd)
        os.fchmod(fd, 0o444)
    finally:
        os.close(fd)

def take_snapshot(workspace, store, forbidden, *, max_file_bytes=MAX_SNAPSHOT_FILE_BYTES,
                  max_total_bytes=MAX_SNAPSHOT_TOTAL_BYTES, min_free_bytes=MIN_FREE_BYTES,
                  free_bytes=None, on_copied=None, include=None):
    for name, value in (("max_file_bytes", max_file_bytes), ("max_total_bytes", max_total_bytes),
                        ("min_free_bytes", min_free_bytes)):
        _check_limit(name, value)
    _check_callable("free_bytes", free_bytes)
    _check_callable("on_copied", on_copied)
    zones = _zones(forbidden)
    forbidden = tuple(forbidden)
    include = _includes(include)
    root = _real_root(workspace)
    store_path = _prepare_store(store)
    store_rel = _store_inside(store_path, root)
    root_fd = os.open(root, _DIR_FLAGS)
    try:
        entries = []
        _scan(root_fd, "", zones, store_rel, entries, 0, max_file_bytes, include)
        total = sum(size for _, size in entries)
        if total > max_total_bytes:
            _fail("quota_exceeded", "snapshot is over the total size limit")
        if total + min_free_bytes > _free_space(store_path, free_bytes):
            _fail("no_space", "not enough free space for the snapshot")
        temp = os.path.join(store_path, ".tmp-" + secrets.token_hex(8))
        os.mkdir(temp, 0o700)
        try:
            os.mkdir(os.path.join(temp, "files"), 0o700)
            files = _copy_all(root_fd, sorted(entries), temp, max_file_bytes, on_copied)
            snapshot_id = _snapshot_id(files, forbidden, include)
            _write_manifest(temp, files, forbidden, include)
            final = os.path.join(store_path, snapshot_id)
            try:
                os.rename(temp, final)
            except OSError:
                _fail("snapshot_exists", "a snapshot with this content already exists")
        except BaseException:
            shutil.rmtree(temp, ignore_errors=True)
            raise
    finally:
        os.close(root_fd)
    return Snapshot(snapshot_id, files, total, forbidden, include)

def _open_store(store):
    try:
        return os.open(store, _DIR_FLAGS)
    except FileNotFoundError:
        _fail("unknown_snapshot", "no such snapshot")
    except (OSError, TypeError, ValueError):
        _fail("bad_config", "store is not usable")

def _string_list(value):
    return isinstance(value, list) and all(isinstance(item, str) for item in value)

def _parse_manifest(raw, snapshot_id):
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        _fail("tampered", "manifest is not valid")
    if not isinstance(data, dict) or set(data) != {"version", "files", "forbidden", "include"} \
            or type(data["version"]) is not int \
            or data["version"] != _VERSION \
            or not isinstance(data["files"], list) or not _string_list(data["forbidden"]) \
            or not (data["include"] is None or _string_list(data["include"])):
        _fail("tampered", "manifest is not valid")
    files = []
    for item in data["files"]:
        if not isinstance(item, dict) or set(item) != {"path", "size", "mode", "sha256"}:
            _fail("tampered", "manifest is not valid")
        path, size, mode, digest = item["path"], item["size"], item["mode"], item["sha256"]
        if not _valid_path(path) or type(size) is not int or size < 0 or type(mode) is not int \
                or not 0 <= mode <= 0o7777 or not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            _fail("tampered", "manifest is not valid")
        files.append(SnapshotFile(path, size, mode, digest))
    paths = [f.path for f in files]
    if any(a >= b for a, b in zip(paths, paths[1:])):
        _fail("tampered", "manifest is not valid")
    forbidden = tuple(data["forbidden"])
    include = None if data["include"] is None else tuple(data["include"])
    if _snapshot_id(files, forbidden, include) != snapshot_id:
        _fail("tampered", "manifest does not match the snapshot id")
    return Snapshot(snapshot_id, tuple(files), sum(f.size for f in files), forbidden, include)

def _load_manifest(snap_fd, snapshot_id):
    with os.scandir(snap_fd) as entries:
        if sorted(e.name for e in entries) != ["files", "manifest.json"]:
            _fail("tampered", "snapshot layout is not valid")
    try:
        fd = os.open("manifest.json", _FILE_FLAGS, dir_fd=snap_fd)
    except OSError:
        _fail("tampered", "manifest is not readable")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            _fail("tampered", "manifest is not valid")
        raw = _read_all(fd, _MAX_MANIFEST_BYTES)
    finally:
        os.close(fd)
    if raw is None:
        _fail("tampered", "manifest is not valid")
    return _parse_manifest(raw, snapshot_id)

@contextlib.contextmanager
def _open_snapshot(store, snapshot_id):
    """Kiểm tra `id` trước khi ghép đường dẫn; trả về (fd thư mục snapshot, Snapshot đọc từ manifest)."""
    if not isinstance(snapshot_id, str) or not _HEX64.fullmatch(snapshot_id):
        _fail("unknown_snapshot", "no such snapshot")
    store_fd = _open_store(store)
    try:
        try:
            snap_fd = os.open(snapshot_id, _DIR_FLAGS, dir_fd=store_fd)
        except FileNotFoundError:
            _fail("unknown_snapshot", "no such snapshot")
        except OSError:
            _fail("tampered", "snapshot directory is not valid")
        try:
            yield snap_fd, _load_manifest(snap_fd, snapshot_id)
        finally:
            os.close(snap_fd)
    finally:
        os.close(store_fd)

def _files_fd(snap_fd):
    try:
        return os.open("files", _DIR_FLAGS, dir_fd=snap_fd)
    except OSError:
        _fail("tampered", "stored files are not valid")

def _check_tree(dir_fd, prefix, expected, wanted_dirs, found):
    with os.scandir(dir_fd) as entries:
        names = sorted(e.name for e in entries)
    for name in names:
        relative = prefix + name
        try:
            info = os.lstat(name, dir_fd=dir_fd)
        except OSError:
            _fail("tampered", "stored files are not valid")
        if stat.S_ISDIR(info.st_mode):
            if relative not in wanted_dirs:
                _fail("tampered", "stored files are not valid")
            try:
                child = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
            except OSError:
                _fail("tampered", "stored files are not valid")
            try:
                _check_tree(child, relative + "/", expected, wanted_dirs, found)
            finally:
                os.close(child)
        elif stat.S_ISREG(info.st_mode) and relative in expected:
            found.add(relative)
            _check_content(dir_fd, name, expected[relative])
        else:
            _fail("tampered", "stored files are not valid")

def _check_content(dir_fd, name, file):
    try:
        fd = os.open(name, _FILE_FLAGS, dir_fd=dir_fd)
    except OSError:
        _fail("tampered", "stored files are not valid")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            _fail("tampered", "stored files are not valid")
        data = _read_all(fd, file.size)
    finally:
        os.close(fd)
    if data is None or len(data) != file.size or _sha(data) != file.sha256:
        _fail("tampered", "stored file does not match the manifest")

def verify_snapshot(store, snapshot_id):
    with _open_snapshot(store, snapshot_id) as (snap_fd, manifest):
        files = manifest.files
        expected = {f.path: f for f in files}
        wanted_dirs = {"/".join(f.path.split("/")[:i]) for f in files for i in range(1, len(f.path.split("/")))}
        found = set()
        root = _files_fd(snap_fd)
        try:
            _check_tree(root, "", expected, wanted_dirs, found)
        finally:
            os.close(root)
        if found != set(expected):
            _fail("tampered", "stored files are missing")
        return manifest

def read_snapshot_file(store, snapshot_id, path):
    with _open_snapshot(store, snapshot_id) as (snap_fd, manifest):
        match = next((f for f in manifest.files if f.path == path), None) if isinstance(path, str) else None
        if match is None:
            _fail("unsafe_path", "path is not part of the snapshot")
        root = _files_fd(snap_fd)
        try:
            data, _ = _load(root, match.path, match.size, ("tampered", "stored file is not valid"))
        finally:
            os.close(root)
        if len(data) != match.size or _sha(data) != match.sha256:
            _fail("tampered", "stored file does not match the manifest")
        return data

def compute_diff(store, snapshot_id, workspace, *, max_file_bytes=MAX_SNAPSHOT_FILE_BYTES):
    """Diff so với snapshot, dùng đúng `forbidden` và `include` đã lưu trong manifest lúc chụp."""
    _check_limit("max_file_bytes", max_file_bytes)
    base = verify_snapshot(store, snapshot_id)
    zones = _zones(base.forbidden)
    include = base.include
    root = _real_root(workspace)
    store_rel = _store_inside(Path(store).resolve(), root)
    root_fd = os.open(root, _DIR_FLAGS)
    try:
        entries = []
        _scan(root_fd, "", zones, store_rel, entries, 0, max_file_bytes, include)
        now = {}
        for relative, _ in entries:
            data, mode = _load(root_fd, relative, max_file_bytes, ("source_changed", "workspace changed while reading"))
            now[relative] = (_sha(data), mode)
    finally:
        os.close(root_fd)
    before = {f.path: (f.sha256, f.mode) for f in base.files}
    changes = []
    for path in sorted(set(before) | set(now)):
        old, new = before.get(path), now.get(path)
        if old == new:
            continue
        kind = "created" if old is None else "deleted" if new is None else "modified"
        changes.append(Change(path, kind, old and old[0], new and new[0], old and old[1], new and new[1]))
    body = [{"path": c.path, "kind": c.kind, "old_sha256": c.old_sha256, "new_sha256": c.new_sha256,
             "old_mode": c.old_mode, "new_mode": c.new_mode} for c in changes]
    return Diff(base.id, tuple(changes), _sha(_canonical({"base": base.id, "changes": body})))

def remove_snapshot(store, snapshot_id):
    """Xóa hẳn một snapshot (kể cả khi đã bị sửa). Không theo symlink; id sai hoặc không có là `unknown_snapshot`."""
    if not isinstance(snapshot_id, str) or not _HEX64.fullmatch(snapshot_id):
        _fail("unknown_snapshot", "no such snapshot")
    store_fd = _open_store(store)
    try:
        try:
            info = os.lstat(snapshot_id, dir_fd=store_fd)
        except FileNotFoundError:
            _fail("unknown_snapshot", "no such snapshot")
        except OSError:
            _fail("tampered", "snapshot directory is not valid")
        if not stat.S_ISDIR(info.st_mode):
            _fail("tampered", "snapshot directory is not valid")
        try:
            shutil.rmtree(snapshot_id, dir_fd=store_fd)
        except OSError:
            _fail("tampered", "snapshot could not be removed")
    finally:
        os.close(store_fd)
