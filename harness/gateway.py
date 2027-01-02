import contextlib
import dataclasses
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import threading
import weakref
from collections import deque
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from harness import checkpoint, review, snapshot
from harness.approvals import ApprovalError, TicketStatus, args_hash
from harness.auditlog import AuditLogError
from harness.draft import DraftError, create_draft, hold_run, is_busy, list_old, open_old, open_work, remove_draft, remove_old
from harness.fetch import FetchError
from harness.normalize import NormalizeError, command_allowed, in_zone, parse_fetch_url, path_matches, resolve_path, split_command, system_resolver
from harness.outline import file_excerpts, has_outline, names_in
from harness.pages import MAX_PAGE, excerpts
from harness.policy import Policy
from harness.policy_engine import REASONS, EngineContext, Rule, Verdict, decide
from harness.roles import Role
from harness.sandbox import SandboxError
from harness.schema import ACTION_CATALOG, MAX_BODY_CHARS, AgentAction
from harness.search import listing, look

MAX_READ_BYTES = 1_048_576
MAX_WRITE_BYTES = 1_048_576
# Diff dài hơn mức này thì Verifier chỉ nhận danh sách tệp.
MAX_DIFF_CHARS = 12_000
# Tệp được nêu tên trong việc giao cho Coder: phần gửi đi dài hơn (một tệp, hoặc cộng lại) thì Coder tự đọc.
MAX_NAMED_FILE_BYTES = 16_000
MAX_NAMED_BYTES = 30_000
_MAX_NAMES = 50
# Số tên hàm, lớp trong lời giao việc được dùng để chọn đoạn.
_MAX_TERMS = 8
_NAME = re.compile(r"""[^\s`"'“”‘’«»()\[\]{}<>,;:|*]+""")
# Snapshot chỉ đi sâu 64 cấp: đường dẫn sâu hơn trong bản nháp làm hỏng `changes` của cả task.
MAX_NEW_FOLDER_DEPTH = 20
MAX_UNDO_RUN_BYTES = 50 * 1024 * 1024
MAX_UNDO_TOTAL_BYTES = 500 * 1024 * 1024
MIN_FREE_BYTES = 100 * 1024 * 1024
UNDO_ENTRY_BYTES = 4096
HARNESS_ZONE = ".harness/**"
# Nhắn tin và báo cáo không phải gọi tool (giống policy_engine): không tính vào ngân sách.
_NOT_TOOL_CALLS = frozenset({"msg.send", "task.report"})
# shell.run chỉ chạy khi bên khởi tạo cấp `sandbox`, net.fetch chỉ khi cấp `fetcher`.
_STUBBED = frozenset({"shell.run", "net.fetch", "pkg.install", "git.commit", "media.info", "media.render"})
_FS_ACTIONS = frozenset({"fs.read", "fs.search", "fs.write", "fs.edit", "fs.delete"})
# Chỉ xem, không đổi gì.
_LOOKS = frozenset({"fs.read", "fs.search"})
_SYMLINK_ERRNOS = (errno.ELOOP, errno.EMLINK)
_CHUNK = 65536
_UNDO_DEPTH = 8
_SAFE_ID = re.compile(r"[A-Za-z0-9_]{1,64}")
_UNTRUSTED = "untrusted_data"
_GIT = ("**/.git", "**/.git/**")
_MAX_RUNS = 20
# Số mục tối đa được xem khi liệt kê tên tệp.
_MAX_WALK = 20_000
# Một lần `fs.search` đọc tối đa chừng này byte.
_MAX_SEARCH_BYTES = 20 * 1024 * 1024
_GENERATED = frozenset({"node_modules", "__pycache__", "venv"})
_TASK_NUMBER = re.compile(r"task_([1-9][0-9]{0,8})")

class GatewayError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail

class Status(str, Enum):
    EXECUTED = "executed"
    STUBBED = "stubbed"
    RECORDED = "recorded"
    PENDING = "pending"
    DENIED = "denied"
    PAUSED = "paused"
    FAILED = "failed"

@dataclass(frozen=True)
class ToolResult:
    status: Status
    rule: Rule | None = None
    action_id: str | None = None
    data: str | None = None
    trust: str | None = None
    error: str | None = None
    # Bus taint khi đọc vùng taint_on_read hoặc thử chạy lệnh trong sandbox.
    taints: bool = False
    meta: dict | None = None
    # Khóa sai của `args` khi `bad_args`, hoặc số thứ tự chỗ sai của `fs.edit`; được gửi cho agent.
    detail: dict | None = None
    # (đã dùng, trần) khi hết ngân sách tool, tính cả phần chủ dự án đã nới; chỉ để báo chủ dự án.
    budget: tuple | None = None

@dataclass(frozen=True)
class Shown:
    """Thay đổi của một bản nháp cho một role: diff (None nếu quá dài), tiêu đề từng tệp, số tệp role không được đọc, có taint không."""
    text: str | None
    titles: tuple
    hidden: int
    taints: bool

@dataclass(frozen=True)
class Run:
    """Một lần `shell.run` trên bản nháp: lệnh, mã thoát (None nếu không chạy xong, lý do ở `error`), và đúng các tệp nó đã thấy."""
    command: tuple
    exit_code: int | None
    include: tuple
    files: MappingProxyType
    error: str | None = None
    role: Role | None = None
    # Tên các phần được chọn, khi lệnh không chạy hết test (xem `_chosen`).
    only: tuple = ()

@dataclass(frozen=True)
class Review:
    """Thay đổi của một bản nháp, đúng như chủ dự án được xem. `files`: (Change, nội dung cũ, nội dung mới).

    `folders`: các thư mục chưa có trong workspace chính mà `apply` sẽ tạo.
    `verified`: lần chạy gần nhất của Verifier trên đúng bản này thoát 0; None nếu policy không có Verifier.
    """
    task_id: str
    draft: object
    digest: str
    files: tuple
    runs: tuple
    verified: bool | None = None
    folders: tuple = ()

@dataclass(frozen=True)
class Applied:
    checkpoint: str
    files: int
    passed: bool
    cleaned: bool
    verified: bool | None = None

@dataclass(frozen=True)
class Discarded:
    removed: int
    cleaned: bool

@dataclass(frozen=True)
class Leftovers:
    """Thứ các phiên trước để lại: tên task của từng bản nháp (có thể lặp), số bản nháp không rõ tên, checkpoint dở dang."""
    drafts: tuple
    unknown: int
    checkpoints: tuple

@dataclass(frozen=True)
class OldDraftInfo:
    """Một bản nháp cũ để chủ dự án chọn. `files` là số tệp đã đổi, None nếu không đọc được."""
    id: str
    started: float | None
    files: int | None

@dataclass(frozen=True)
class Resumed:
    """Bản nháp cũ vừa nhận lại: số tệp đã đổi, và số bản cùng tên bị bỏ qua vì không có thay đổi nào."""
    files: int
    skipped: int

class _Refused(Exception):
    """Việc thực thi bị từ chối ở lớp I/O; `code` là mã ghi vào log và trả cho người gọi, `detail` chỉ trả cho người gọi."""
    def __init__(self, code, detail=None):
        super().__init__(code)
        self.code = code
        self.detail = detail

class _NoDraft(_Refused):
    """Không mở được bản nháp; đã cảnh báo rồi."""

@contextlib.contextmanager
def _owned(fd):
    try:
        yield fd
    finally:
        os.close(fd)

def _new_id():
    return "gw_" + secrets.token_hex(8)

def _safe_id(value):
    return value if isinstance(value, str) and _SAFE_ID.fullmatch(value) else None

def _digest(data):
    return {"length": len(data), "sha256": hashlib.sha256(data).hexdigest()}

def _is_plain(path):
    """Đường dẫn tương đối đã gọn: không có `..`, `.`, `//` hay `/` ở đầu và cuối."""
    return os.path.normpath(path) == path and not path.startswith(("/", ".."))

def _plain_name(path):
    """Tên đưa cho agent được: không giả làm dòng khác hay chỉ dẫn."""
    return len(path) <= 200 and path.isprintable() and not set(path) & {'"', "\\"}

def _part(text, sha256, args):
    """Phần từ ký tự `offset` và metadata đọc. Nguồn bị rút ngắn phải báo changed trước bad_offset."""
    if "sha256" in args and args["sha256"] != sha256:
        raise _Refused("changed")
    offset = args.get("offset", 0)
    if offset > len(text):
        raise _Refused("bad_offset")
    return text[offset:], {"offset": offset, "total_chars": len(text), "sha256": sha256}

def _worth(found, text):
    """Các đoạn có ngắn hơn hẳn cả tệp không; không thì gửi cả tệp để khỏi phải đọc thêm lần nữa."""
    return len(found) <= len(text) * 3 // 4

def _named_part(path, result, names):
    """Kết quả đọc một tệp; quá dài thì rút còn dàn ý và các đoạn có `names`, `None` nếu không rút được.

    Tệp vừa trần luôn gửi cả: tên trong lời giao việc không chắc là chỗ cần sửa, và một lần gọi thêm tốn hơn phần bớt được."""
    text = result.data
    if len(text.encode("utf-8")) <= MAX_NAMED_FILE_BYTES:
        return result
    found = file_excerpts(path, text, [name for name in names if name in text])
    return dataclasses.replace(result, data=found, meta={"total_chars": len(text), "sha256": result.meta["sha256"], "excerpts": True}) if found else None

def _page_part(page, args):
    """Như `_part`, nhưng trang dài thì không đưa cả: các đoạn có từ trong `find`, một khúc từ `offset`, hay dàn ý và phần đầu."""
    # Băm chữ đã rút, không băm byte gốc: agent chỉ thấy chữ.
    rest, meta = _part(page.text, hashlib.sha256(page.text.encode("utf-8")).hexdigest(), args)
    if len(page.text) <= MAX_PAGE:
        return rest, meta
    if "find" in args or "offset" not in args:
        found = excerpts(page.text, page.headings, args.get("find", ()), meta.pop("offset"))
        return found, {**meta, "excerpts": True}
    if len(rest) > MAX_PAGE:
        rest, meta["next_offset"] = rest[:MAX_PAGE], meta["offset"] + MAX_PAGE
    return rest, meta

def _edited(text, edits):
    """`text` sau khi thay mọi chỗ. Chỗ nào cũng tìm trong `text` ban đầu và phải có đúng một; sai một chỗ thì từ chối tất cả."""
    places = []
    for number, item in enumerate(edits, start=1):
        start = text.find(item["old"])
        if start < 0:
            raise _Refused("no_match", {"edit": number})
        if text.find(item["old"], start + 1) >= 0:
            raise _Refused("many_matches", {"edit": number})
        places.append((start, start + len(item["old"]), number, item["new"]))
    places.sort()
    parts, end, last = [], 0, 0
    for start, stop, number, new in places:
        if start < end:
            raise _Refused("edits_overlap", {"edit": max(number, last)})
        parts += (text[end:start], new)
        end, last = stop, number
    return "".join([*parts, text[end:]])

def _shell_data(result):
    """Chừa 512 ký tự cho các trường của Bus, tính cả lần escape chuỗi data bên ngoài."""
    def pack(size, truncated):
        body = {"exit_code": result.exit_code, "output": result.output[:size], "truncated": truncated}
        return json.dumps(body, ensure_ascii=False, separators=(",", ":"))

    def fits(data):
        return len(json.dumps(data, ensure_ascii=False)) <= MAX_BODY_CHARS - 512

    low, high = 0, len(result.output)
    full = pack(high, False)
    if fits(full):
        return full, False
    high -= 1
    while low < high:
        mid = (low + high + 1) // 2
        if fits(pack(mid, True)):
            low = mid
        else:
            high = mid - 1
    return pack(low, True), True

def _valid_state(sandbox, root):
    try:
        state = Path(sandbox.state_dir)
        return (state == root / ".harness/sandbox/state" and state.resolve() == state
                and not state.is_symlink() and (not state.exists() or state.is_dir()))
    except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
        return False

def _check_store(store, fd):
    if store.resolve(strict=True) != store or not os.path.samestat(store.lstat(), os.fstat(fd)):
        raise _Refused("unsafe_path")

def _lexical(raw, root):
    """Đường dẫn thô sau khi dọn `.`, `..`, `//` theo chữ (không đụng hệ thống file)."""
    path = os.path.normpath(raw)
    if path.startswith("/"):
        prefix = root.as_posix().rstrip("/") + "/"
        return path[len(prefix):] if path.startswith(prefix) else None
    return path

def _require_regular(info):
    if not stat.S_ISREG(info.st_mode):
        raise _Refused("not_regular_file")
    if info.st_nlink > 1:
        raise _Refused("hardlinked")

def _read_limited(fd, limit):
    chunks = []
    total = 0
    while total <= limit:
        chunk = os.read(fd, min(_CHUNK, limit + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)

def _write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]

def _open_dir(parent_fd, name):
    try:
        return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    except FileNotFoundError:
        raise _Refused("not_found") from None
    except OSError as exc:
        if exc.errno not in (*_SYMLINK_ERRNOS, errno.ENOTDIR):
            raise _Refused("io_error") from None
    try:
        info = os.lstat(name, dir_fd=parent_fd)
    except OSError:
        raise _Refused("not_found") from None
    raise _Refused("unsafe_path" if stat.S_ISLNK(info.st_mode) else "not_found")

def _undo_usage(dir_fd, depth):
    """Byte đang chiếm trong một thư mục undo: mỗi mục tính UNDO_ENTRY_BYTES, file thường cộng thêm kích thước.
    Không theo symlink."""
    total = 0
    with os.scandir(dir_fd) as entries:
        for entry in entries:
            total += UNDO_ENTRY_BYTES
            if entry.is_symlink():
                continue
            if entry.is_dir(follow_symlinks=False):
                if depth > 0:
                    sub = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
                    with _owned(sub):
                        total += _undo_usage(sub, depth - 1)
            elif entry.is_file(follow_symlinks=False):
                total += entry.stat(follow_symlinks=False).st_size
    return total

def _meta_bytes(meta):
    """Cận trên số byte của `meta.json` sau khi điền `length`, `sha256`, `mode` lớn nhất có thể."""
    full = {**meta, "length": 10**20 - 1, "sha256": "0" * 64, "mode": 0o7777}
    return len(json.dumps(full, sort_keys=True).encode("utf-8"))

def _remove_own_folder(root_fd, path):
    """Xóa thư mục `<action_id>` do chính lần gọi này vừa tạo: chỉ `old`, `meta.json` và chính nó."""
    for leaf in ("old", "meta.json"):
        with contextlib.suppress(OSError):
            os.unlink(f"{path}/{leaf}", dir_fd=root_fd)
    with contextlib.suppress(OSError):
        os.rmdir(path, dir_fd=root_fd)

def _chosen(rules, command):
    """Các tên mà lệnh nêu thêm ngoài phần cố định của quy tắc cho phép nó; rỗng nghĩa là để chương trình tự tìm mọi test."""
    program, *args = command
    rule = next((rule for rule in rules if command_allowed((rule,), program, args)), None)
    return tuple(arg for arg in args[len(rule.args) if rule else 0:] if not arg.startswith("-"))

def _version(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

def _require_same(parent_fd, name, info):
    """Tệp vẫn đúng bản đã mở (`info`), hoặc vẫn chưa có (`None`). Còn một khe rất nhỏ từ đây tới lúc thay tệp."""
    try:
        now = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        now = None
    if (now and _version(now)) != (info and _version(info)):
        raise _Refused("file_changed")

def _open_regular(parent_fd, name):
    """Mở file thường, không theo symlink, không treo trên FIFO. Trả về (fd, fstat)."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
    except FileNotFoundError:
        raise _Refused("not_found") from None
    except OSError as exc:
        raise _Refused("unsafe_path" if exc.errno in _SYMLINK_ERRNOS else "io_error") from None
    try:
        info = os.fstat(fd)
        _require_regular(info)
    except BaseException:
        os.close(fd)
        raise
    return fd, info

def _ensure_dir(parent_fd, name):
    """Mở thư mục con riêng tư (0o700), tạo nếu chưa có; không theo symlink."""
    with contextlib.suppress(FileExistsError):
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)

def _private_file(dir_fd, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    with _owned(fd):
        _write_all(fd, data)
        os.fsync(fd)

class ToolGateway:
    """Nơi duy nhất thực thi hành động của agent (mục 6.7 của PLAN.md).

    Agent chỉ đề xuất; Gateway hỏi `decide()`, ghi `decided` vào log trước, rồi mới chạy,
    rồi ghi `executed`, `failed`, `stubbed` hoặc `recorded`. Chạy trong một luồng
    (AuditLog chưa an toàn đa luồng). Ghi log đóng lỗi thì Gateway dừng nhận việc (`halted`).
    """

    def __init__(self, policy, workspace_root, queue, log, *, resolver=system_resolver,
                 max_read_bytes=MAX_READ_BYTES, max_write_bytes=MAX_WRITE_BYTES,
                 max_undo_run_bytes=MAX_UNDO_RUN_BYTES, max_undo_total_bytes=MAX_UNDO_TOTAL_BYTES,
                 min_free_bytes=MIN_FREE_BYTES, sandbox=None, drafts=False, fetcher=None):
        if not isinstance(policy, Policy):
            raise GatewayError("bad_config", "policy must be a Policy")
        for name, value in (("max_read_bytes", max_read_bytes), ("max_write_bytes", max_write_bytes),
                            ("max_undo_run_bytes", max_undo_run_bytes),
                            ("max_undo_total_bytes", max_undo_total_bytes), ("min_free_bytes", min_free_bytes)):
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise GatewayError("bad_config", f"{name} must be an integer >= 1")
        if not isinstance(drafts, bool):
            raise GatewayError("bad_config", "drafts must be a bool")
        try:
            real_root = Path(workspace_root).resolve(strict=True)
            if not real_root.is_dir():
                raise GatewayError("bad_config", "workspace root is not a directory")
            info = os.stat(real_root)
        except (OSError, RuntimeError, TypeError, ValueError):
            raise GatewayError("bad_config", "workspace root is not usable") from None
        if sandbox is not None and (not callable(getattr(sandbox, "run", None)) or not _valid_state(sandbox, real_root)):
            raise GatewayError("bad_config", "sandbox must have run and a private state directory")
        if fetcher is not None and not callable(fetcher):
            raise GatewayError("bad_config", "fetcher must be callable")
        self._sandbox = sandbox
        self._fetcher = fetcher
        self._cancel_lock = threading.Lock()
        self._active = {}
        if HARNESS_ZONE not in policy.forbidden_paths:
            # Vùng undo của harness luôn bị cấm với agent, dù policy có quên liệt kê.
            policy = dataclasses.replace(policy, forbidden_paths=(*policy.forbidden_paths, HARNESS_ZONE))
        self._policy = policy
        self._draft_mode = drafts
        self._drafts = {}
        # Task có `fs.write` hoặc `fs.delete` đã chạy; `unapplied` chỉ xét task còn bản nháp mở.
        self._touched = set()
        self._reviewed = {}
        self._runs = {}
        self._run_lock = None
        # Khóa phiên của bản nháp cũ đã nhận lại: giữ tới hết phiên này.
        self._resumed_lock = None
        self._root_input = workspace_root
        self._root = real_root
        self._root_id = (info.st_dev, info.st_ino)
        self._queue = queue
        self._log = log
        # Không có hàm tải thì không hỏi DNS: tên miền con chở được dữ liệu ra ngoài qua chính truy vấn đó.
        self._resolver = None if fetcher is None else resolver
        self._max_read = max_read_bytes
        self._max_write = max_write_bytes
        self._undo_run_cap = max_undo_run_bytes
        self._undo_total_cap = max_undo_total_bytes
        self._min_free = min_free_bytes
        self._counts = {}
        self._extra = {}
        self._admitted = {}
        self._halted = False
        self.run_id = secrets.token_hex(4)

    @property
    def halted(self):
        return self._halted

    def draft(self, task_id):
        """Bản nháp của task, hoặc None nếu chưa có."""
        return self._drafts.get(task_id)

    def unapplied(self):
        """(task_id, thư mục làm việc) của các bản nháp đang mở đã có thay đổi. Chỉ đọc bộ nhớ, gọi được cả khi đã dừng."""
        return tuple((task_id, self._drafts[task_id].root) for task_id in sorted(self._touched & self._drafts.keys()))

    def close(self):
        """Kết thúc phiên: ngừng nhận việc rồi nhả khóa thư mục nháp để phiên sau dọn được. Tiến trình thoát thì cũng tự nhả."""
        self._halted = True
        for lock in (self._run_lock, self._resumed_lock):
            if lock is not None:
                lock()

    # ---------- thay đổi của một task: chỉ chủ dự án gọi ----------

    @contextlib.contextmanager
    def _owner(self):
        """fd của workspace; lỗi I/O thành `GatewayError`."""
        self._require_running()
        try:
            with _owned(self._open_root()) as root_fd:
                yield root_fd
        except _Refused as refused:
            raise GatewayError(refused.code, "the workspace is not usable") from None
        except OSError:
            raise GatewayError("io_error", "the file system refused an operation") from None

    def _require_draft(self, task_id):
        draft = self._drafts.get(task_id)
        if draft is None:
            raise GatewayError("no_draft", "the task has no draft")
        return draft

    @staticmethod
    def _require_by(by):
        if not isinstance(by, str) or not by.strip():
            raise GatewayError("bad_approver", "approver must be a non-empty string")

    def _alert_owner(self, reason, task_id, **fields):
        with contextlib.suppress(AuditLogError, OSError):
            self._log.append("alert", {"reason": reason, "task_id": task_id, **fields})

    def _diff(self, draft):
        """Diff của bản nháp; đường dẫn ngoài mọi vùng ghi của role thì từ chối, vì agent không thể tạo ra nó."""
        diff = snapshot.compute_diff(draft.store, draft.base_id, draft.root)
        writable = [pattern for role in self._policy.roles.values() for pattern in role.fs_write]
        if not all(path_matches(change.path, writable) for change in diff.changes):
            raise GatewayError("unsafe_path", "a change is outside every write zone")
        return diff

    @staticmethod
    def _read_new(work_fd, change):
        data, _ = snapshot._load(work_fd, change.path, snapshot.MAX_SNAPSHOT_FILE_BYTES, ("source_changed", "the draft changed"))
        if hashlib.sha256(data).hexdigest() != change.new_sha256:
            raise GatewayError("source_changed", "the draft changed while it was read")
        return data

    @staticmethod
    def _new_folders(root_fd, draft, diff):
        """Thư mục harness đã tạo cho tệp mới của bản nháp này mà workspace chính chưa có, ngoài trước."""
        needed = {name for change in diff.changes if change.kind == "created" for name in checkpoint._above(change.path) if name in draft.folders}
        return tuple(sorted(needed.difference(checkpoint.existing(root_fd, needed))))

    def _matching_runs(self, draft, diff):
        """Các lần chạy đã thấy đúng bản này: mọi tệp trong tầm đọc của nó giống hệt và mọi thay đổi nằm trong tầm đọc đó."""
        state = {file.path: (file.sha256, file.mode) for file in snapshot.verify_snapshot(draft.store, draft.base_id).files}
        for change in diff.changes:
            state.pop(change.path, None)
            if change.new_sha256 is not None:
                state[change.path] = (change.new_sha256, change.new_mode)
        return tuple(run for run in self._runs.get(draft.task_id, ())
                     if all(path_matches(change.path, run.include) for change in diff.changes)
                     and run.files == {path: value for path, value in state.items() if path_matches(path, run.include)})

    @staticmethod
    def _passed(runs):
        """Lệnh gần nhất trên đúng bản này thoát 0. Không có nghĩa là cả bộ test đã đạt."""
        return bool(runs) and runs[-1].exit_code == 0

    def _verified(self, runs):
        """Như `_passed` nhưng chỉ xét các lần chạy của Verifier; None nếu policy không có role đó."""
        if Role.VERIFIER not in self._policy.roles:
            return None
        return self._passed([run for run in runs if run.role is Role.VERIFIER])

    def last_check(self, task_id):
        """Các lần Verifier chạy trên đúng bản nháp hiện tại, cũ trước; None nếu policy không có role đó. Không tính là chủ dự án đã xem."""
        if Role.VERIFIER not in self._policy.roles:
            return None
        with self._owner():
            draft = self._require_draft(task_id)
            return tuple(run for run in self._matching_runs(draft, self._diff(draft)) if run.role is Role.VERIFIER)

    def _contents(self, draft, work_fd, changes):
        """(thay đổi, nội dung cũ, nội dung mới) của từng tệp."""
        return tuple((change,
                      None if change.old_sha256 is None else snapshot.read_snapshot_file(draft.store, draft.base_id, change.path),
                      None if change.new_sha256 is None else self._read_new(work_fd, change)) for change in changes)

    def diff_for(self, role, task_id):
        """`Shown` cho agent của `role`, đúng những tệp nó tự đọc được mà không cần hỏi; None nếu không có gì hoặc nó đã hết lời gọi tool. Không tính là chủ dự án đã xem."""
        draft, rules = self._drafts.get(task_id), self._policy.roles.get(role)
        if draft is None or rules is None or "fs.read" in rules.needs_approval or self._effective((role, task_id)) >= rules.max_tool_calls:
            return None
        with self._owner() as root_fd, _owned(open_work(root_fd, draft)) as work_fd:
            diff = self._diff(draft)
            seen = [change for change in diff.changes
                    if path_matches(change.path, rules.fs_read) and not in_zone(self._policy.forbidden_paths, change.path)]
            if not seen:
                return None
            titles, parts = zip(*(review.for_agent(*file) for file in self._contents(draft, work_fd, seen)))
        text = "\n".join(parts)
        full = len(text) <= MAX_DIFF_CHARS
        shown = Shown(text if full else None, titles, len(diff.changes) - len(seen),
                      full and any(path_matches(change.path, self._policy.taint_on_read, case_sensitive=False) for change in seen))
        self._append("changes_sent", {"task_id": task_id, "role": role.value, "draft": draft.id, "diff": diff.hash, "files": len(seen), "hidden": shown.hidden, "full": full})
        return shown

    def named_files(self, context, text):
        """((đường dẫn, kết quả `fs.read`), ...) của các tệp mà `text` nêu tên, đọc thay agent của `context` và đúng quyền của nó.

        Tệp quá `MAX_NAMED_FILE_BYTES` thì chỉ gửi dàn ý và các đoạn có tên hàm, lớp mà `text` nhắc tới.
        Hết hoặc không: một tệp không rút gọn được, không đọc được hay làm task bị taint thì trả về rỗng, để agent tự đọc tất cả trong
        một lần gọi. Tên không phải tệp nó được đọc thì bỏ qua, không ghi log: nêu tên chưa phải là đề xuất đọc."""
        self._require_context(context)
        if self._queue.is_task_killed(context.task_id):
            return ()
        draft, used = self._drafts.get(context.task_id), self._effective((context.role, context.task_id))
        words = (word.rstrip(".!?").removeprefix("./") for word in _NAME.findall(text))
        chosen, total = [], 0
        for path in list(dict.fromkeys(word for word in words if ("/" in word or "." in word) and _is_plain(word)))[:_MAX_NAMES]:
            action, action_id = AgentAction("fs.read", {"path": path}), _new_id()
            decision, _ = self._decide(context, action, action_id, used, approved=False)
            if decision is None or decision.verdict is not Verdict.ALLOW:
                continue
            try:
                info = os.lstat((self._root if draft is None else draft.root) / path)
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            total += info.st_size
            if total > self._max_read or info.st_size > MAX_NAMED_FILE_BYTES and not has_outline(path):
                return ()
            if path_matches(path, self._policy.taint_on_read, case_sensitive=False):
                return ()
            chosen.append((path, action, decision, action_id))
        if not chosen:
            return ()
        # Các lần đọc ngay sau dòng này là do harness làm thay; không tính vào số lời gọi tool của agent.
        self._append("files_attached", {"agent_id": context.agent_id, "task_id": context.task_id, "files": len(chosen)})
        whole, names = [], {}
        for path, action, decision, action_id in chosen:
            result = self._conclude(context, action, decision, action_id, None, None)
            if result.status is not Status.EXECUTED:
                return ()
            whole.append((path, result))
            # Tên định nghĩa ở tệp này cũng chỉ ra chỗ dùng nó trong các tệp kia.
            names.update(dict.fromkeys(names_in(path, result.data, text)))
        found, total = [], 0
        for path, result in whole:
            result = _named_part(path, result, tuple(names)[:_MAX_TERMS])
            if result is None:
                return ()
            size = len(result.data.encode("utf-8"))
            total += size
            if size > MAX_NAMED_FILE_BYTES or total > MAX_NAMED_BYTES:
                return ()
            found.append((path, result))
        return tuple(found)

    def changes(self, task_id):
        """Mọi thay đổi của bản nháp. Chỉ bản vừa trả về mới áp dụng được."""
        with self._owner() as root_fd:
            draft = self._require_draft(task_id)
            self._reviewed.pop(task_id, None)
            with _owned(open_work(root_fd, draft)) as work_fd:
                diff = self._diff(draft)
                files = self._contents(draft, work_fd, diff.changes)
                runs = self._matching_runs(draft, diff)
                folders = self._new_folders(root_fd, draft, diff)
            os.close(open_work(root_fd, draft))
            self._reviewed[task_id] = (diff.hash, self._passed(runs))
            return Review(task_id, draft, diff.hash, files, runs, self._verified(runs), folders)

    def apply_changes(self, task_id, digest, by):
        """Đưa đúng bản đã xem vào workspace chính qua một checkpoint, rồi đóng bản nháp. Mỗi lần xem chỉ dùng được một lần."""
        self._require_by(by)
        with self._owner() as root_fd:
            draft = self._require_draft(task_id)
            seen, seen_passed = self._reviewed.get(task_id, (None, False))
            if seen is None or seen != digest:
                raise GatewayError("not_reviewed", "look at the changes first")
            del self._reviewed[task_id]
            with _owned(open_work(root_fd, draft)) as work_fd:
                diff = self._diff(draft)
                if diff.hash != digest:
                    raise GatewayError("draft_changed", "the draft changed since it was reviewed")
                runs = self._matching_runs(draft, diff)
                passed, verified = self._passed(runs), self._verified(runs)
                if seen_passed and not passed:
                    raise GatewayError("runs_changed", "a later command did not pass")
                base = {"task_id": task_id, "draft": draft.id, "diff": digest, "files": len(diff.changes), "passed": passed, "by": by}
                if not diff.changes:
                    raise GatewayError("no_changes", "there is nothing to apply")
                folders = self._new_folders(root_fd, draft, diff)
                if folders:
                    base["folders"] = len(folders)
                self._append("apply_started", base)
                made = self._apply(root_fd, work_fd, draft, diff, folders, base)
            self._close("applied", {**base, "checkpoint": made}, effect=True)
            return Applied(made, len(diff.changes), passed, self._drop_draft(root_fd, draft), verified)

    def _apply(self, root_fd, work_fd, draft, diff, folders, base):
        by_path = {change.path: change for change in diff.changes}
        made = None
        try:
            made = checkpoint.create(root_fd, draft.task_id, diff, lambda path: self._read_new(work_fd, by_path[path]),
                                     (*self._policy.forbidden_paths, *_GIT), folders=folders, min_free_bytes=self._min_free).id
            # Log phải nối được checkpoint với bản đã duyệt trước lần ghi đầu tiên vào workspace.
            self._append("checkpoint_created", {**base, "checkpoint": made})
            checkpoint.apply(root_fd, made)
            return made
        except ValueError as exc:
            code = getattr(exc, "code", "internal")
            partial = code == "restore_needed"
            if partial:
                self._alert_owner(code, draft.task_id, checkpoint=made)
            self._close("apply_failed", {**base, "checkpoint": made, "error": code}, effect=partial)
            raise

    def _drop_draft(self, root_fd, draft):
        """Quên bản nháp trước rồi mới xóa: xóa dở thì task cũng không dùng lại phần còn sót."""
        for known in (self._drafts, self._reviewed, self._runs):
            known.pop(draft.task_id, None)
        self._touched.discard(draft.task_id)
        cleaned = remove_draft(root_fd, draft)
        if not cleaned:
            self._alert_owner("cleanup_pending", draft.task_id, draft=draft.id)
        return cleaned

    def _old(self, root_fd, task_id):
        return [old for old in list_old(root_fd) if old.task_id == task_id]

    def old_drafts(self, task_id):
        """Bản nháp của task do các phiên đã kết thúc để lại, cũ trước. Chỉ đọc."""
        with self._owner() as root_fd:
            found = [OldDraftInfo(old.name, old.started, self._old_size(root_fd, old)) for old in self._old(root_fd, task_id)]
            return tuple(sorted(found, key=lambda item: (item.started or 0, item.id)))

    def _old_size(self, root_fd, old):
        try:
            draft, lock = open_old(self._root, root_fd, old)
        except DraftError:
            return None
        try:
            # Bản không nhận lại được thì không đếm: diff của nó có thể thiếu tệp, và "0 tệp" dễ làm chủ dự án xóa nhầm.
            self._require_scope(draft)
            return len(self._diff(draft).changes)
        except ValueError:
            return None
        finally:
            os.close(lock)

    def _require_scope(self, draft):
        """Bản nháp chỉ theo dõi các đường dẫn của policy lúc nó được tạo; tệp ghi ngoài đó sẽ không hiện trong diff và mất khi áp dụng.

        So từng mẫu theo chữ: mẫu mới dù hẹp hơn mẫu cũ cũng bị từ chối."""
        base = snapshot.verify_snapshot(draft.store, draft.base_id)
        if not set(self._reachable()) <= set(base.include or ()) or not set(base.forbidden) <= {*self._policy.forbidden_paths, *_GIT}:
            raise GatewayError("draft_scope", "the policy now allows paths that the draft does not track")
        # Bản trước 3.86 hiểu vùng cấm hẹp hơn: tệp nó đã chụp hay đã ghi ở đó nay thành "đã xóa" hoặc biến mất khỏi diff.
        if any(in_zone(base.forbidden, path) for path in {*(file.path for file in base.files), *self._draft_files(draft)}):
            raise GatewayError("draft_scope", "the draft has files in a folder that is now forbidden")

    @staticmethod
    def _draft_files(draft):
        """Mọi tệp trong bản nháp, kể cả tệp mà diff bỏ qua."""
        def fail(_):
            raise snapshot.SnapshotError("source_changed", "the draft cannot be read")
        return [os.path.relpath(os.path.join(folder, name), draft.root) for folder, _, names in os.walk(draft.root, onerror=fail) for name in names]

    def resume_draft(self, task_id, draft_id, by):
        """Nhận lại bản nháp mà một phiên đã kết thúc để lại, rồi giữ khóa phiên đó. Trả về `Resumed`.

        Có nhiều bản mà không chỉ rõ `draft_id` thì chỉ nhận khi đúng một bản có thay đổi, còn lại từ chối. Lần xem, kết quả chạy lệnh và quyền đã duyệt của phiên cũ không theo sang."""
        self._require_by(by)
        if not self._draft_mode or task_id in self._drafts or self._resumed_lock is not None:
            raise GatewayError("bad_state", "a draft cannot be resumed now")
        with self._owner() as root_fd:
            found = [old for old in self._old(root_fd, task_id) if draft_id is None or old.name == draft_id]
            if not found:
                if is_busy(root_fd, task_id):
                    raise GatewayError("draft_busy", "another session holds the draft")
                raise GatewayError("no_draft", "no earlier session left a draft of this task")
            skipped = 0
            if len(found) > 1:
                sizes = [self._old_size(root_fd, old) for old in found]
                changed = [old for old, size in zip(found, sizes) if size]
                # Bản không đọc được có thể chính là bản cần tìm: để chủ dự án chọn.
                if None in sizes or len(changed) != 1:
                    raise GatewayError("many_drafts", "several drafts have this name; choose one")
                skipped, found = len(found) - 1, changed
            try:
                draft, lock = open_old(self._root, root_fd, found[0])
            except DraftError as exc:
                raise GatewayError(exc.code, exc.detail) from None
            try:
                self._require_scope(draft)
                changed = len(self._diff(draft).changes)
                self._append("draft_resumed", {"task_id": task_id, "draft": draft.id, "base": draft.base_id, "files": changed, "by": by})
            except BaseException as exc:
                os.close(lock)
                if isinstance(exc, snapshot.SnapshotError):
                    raise GatewayError("draft_broken", "the draft cannot be read") from None
                raise
            self._resumed_lock = weakref.finalize(self, os.close, lock)
            self._drafts[task_id] = draft
            if changed:
                self._touched.add(task_id)
            return Resumed(changed, skipped)

    def discard(self, task_id, by):
        """Xóa bản nháp của task trong phiên này; không có thì xóa bản nháp cùng tên của các phiên đã kết thúc."""
        self._require_by(by)
        with self._owner() as root_fd:
            draft = self._drafts.get(task_id)
            # Chốt danh sách ngay từ đầu: bản nháp của phiên vừa kết thúc sau lúc này không bị xóa lây.
            chosen = [] if draft is not None else self._old(root_fd, task_id)
            if draft is None and not chosen:
                raise GatewayError("no_draft", "the task has no draft")
            self._append("discard_started", {"task_id": task_id, "draft": draft and draft.id, "by": by})
            if draft is not None:
                cleaned = self._drop_draft(root_fd, draft)
                removed = int(cleaned)
            else:
                removed = [remove_old(root_fd, old) for old in chosen].count(True)
                cleaned = removed == len(chosen)
                if not cleaned:
                    self._alert_owner("cleanup_pending", task_id)
            self._close("draft_discarded", {"task_id": task_id, "removed": removed, "cleaned": cleaned, "by": by}, effect=True)
            return Discarded(removed, cleaned)

    # ---------- checkpoint: chỉ chủ dự án gọi, có hay không có chế độ nháp ----------

    def checkpoints(self):
        """Mọi (checkpoint, số byte), cũ trước. Chỉ đọc."""
        with self._owner() as root_fd:
            return tuple(checkpoint.sizes(root_fd))

    def task_checkpoints(self, task_id):
        """ID các checkpoint của task còn rollback được, mới trước."""
        with self._owner() as root_fd:
            return tuple(item.id for item in reversed(checkpoint.list_all(root_fd))
                         if item.task_id == task_id and item.state not in ("prepared", "restored"))

    def rollback(self, checkpoint_id, by):
        """Đưa các tệp của một checkpoint về bản cũ. Trả về số tệp đã đổi. Không đụng tới bản nháp đang mở."""
        self._require_by(by)
        with self._owner() as root_fd:
            made = checkpoint.load(root_fd, checkpoint_id)
            if any(in_zone((*self._policy.forbidden_paths, *_GIT), change.path) for change in made.changes):
                raise GatewayError("unsafe_path", "the checkpoint has a path in a forbidden zone")
            base = {"checkpoint": made.id, "task_id": made.task_id, "by": by}
            self._append("rollback_started", base)
            try:
                files = len(checkpoint.restore(root_fd, made.id))
            except checkpoint.CheckpointError as exc:
                partial = self._is_partial(root_fd, made.id)
                if partial:
                    self._alert_owner("restore_needed", made.task_id, checkpoint=made.id)
                self._close("rollback_failed", {**base, "error": exc.code}, effect=partial)
                raise
            self._close("rolled_back", {**base, "files": files}, effect=True)
            return files

    def kept_folders(self, checkpoint_id):
        """Các thư mục do checkpoint đó tạo mà hiện vẫn còn. Gọi sau `rollback` để biết cái nào chưa rỗng nên được giữ."""
        with self._owner() as root_fd:
            return checkpoint.existing(root_fd, checkpoint.load(root_fd, checkpoint_id).folders)

    @staticmethod
    def _is_partial(root_fd, checkpoint_id):
        try:
            return checkpoint.load(root_fd, checkpoint_id).state in checkpoint.UNFINISHED
        except checkpoint.CheckpointError:
            return True

    def drop_checkpoint(self, checkpoint_id, by):
        """Xóa hẳn một checkpoint đã xong. Workspace không đổi, nhưng lần áp dụng đó không rollback được nữa."""
        self._require_by(by)
        with self._owner() as root_fd:
            if checkpoint_id not in [item.id for item in checkpoint.list_all(root_fd)]:
                raise GatewayError("unknown_checkpoint", "no such checkpoint")
            base = {"checkpoint": checkpoint_id, "by": by}
            self._append("checkpoint_drop_started", base)
            try:
                checkpoint.drop(root_fd, checkpoint_id)
            except checkpoint.CheckpointError as exc:
                self._close("checkpoint_drop_failed", {**base, "error": exc.code}, effect=False)
                raise
            self._close("checkpoint_dropped", base, effect=True)

    def leftovers(self):
        """Chỉ đọc: thứ các phiên trước để lại. Không tạo gì, không tự khôi phục."""
        with self._owner() as root_fd:
            names = [old.task_id for old in list_old(root_fd)]
            unfinished = tuple(item.id for item in checkpoint.list_all(root_fd) if item.state in checkpoint.UNFINISHED)
            return Leftovers(tuple(sorted(name for name in names if name)), names.count(None), unfinished)

    def visible_files(self, roles, max_files=200, max_chars=8000):
        """(tên các tệp mà **mọi** role trong `roles` đều được đọc, số tệp không liệt kê). Chỉ tên, không đọc nội dung.

        Bỏ hẳn vùng cấm, tên bắt đầu bằng dấu chấm, symlink và thư mục sinh ra tự động. Tên có ký tự lạ chỉ được đếm:
        danh sách này đi vào lời giao việc của chủ dự án, nên một cái tên không được giả làm chỉ dẫn."""
        found = []
        with self._owner() as root_fd:
            self._walk_names(root_fd, "", found, [_MAX_WALK])
        zones = [self._policy.roles[role].fs_read if role in self._policy.roles else () for role in roles]
        found = [path for path in found if all(path_matches(path, zone) for zone in zones)]
        names, room = [], max_chars
        for path in sorted(filter(_plain_name, found), key=lambda path: (path.count("/"), path)):
            room -= len(path) + 1
            if len(names) == max_files or room < -1:
                break
            names.append(path)
        return tuple(names), len(found) - len(names)

    def _walk_names(self, dir_fd, prefix, found, left):
        folders = []
        with os.scandir(dir_fd) as entries:
            for entry in entries:
                if left[0] == 0:
                    return
                left[0] -= 1
                path = prefix + entry.name
                if entry.name.startswith(".") or in_zone(self._policy.forbidden_paths, path):
                    continue
                if entry.is_file(follow_symlinks=False):
                    found.append(path)
                elif entry.is_dir(follow_symlinks=False) and entry.name not in _GENERATED:
                    folders.append(entry.name)
        for name in sorted(folders):
            # Thư mục không đọc được hoặc vừa biến mất: agent cũng không đọc được nó.
            with contextlib.suppress(OSError), _owned(os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)) as folder:
                self._walk_names(folder, f"{prefix}{name}/", found, left)

    def writers(self):
        """Các role có quyền ghi tệp."""
        return frozenset(role for role, granted in self._policy.roles.items() if granted.fs_write)

    def next_task_id(self, known):
        """Tên `task_N` kế tiếp, lớn hơn mọi `task_N` trong `known`, trong các bản nháp cũ và các checkpoint. Chỉ đọc."""
        with self._owner() as root_fd:
            names = [*known, *(old.task_id for old in list_old(root_fd)), *(item.task_id for item in checkpoint.list_all(root_fd))]
            number = max((int(found[1]) for name in names if name and (found := _TASK_NUMBER.fullmatch(name))), default=0) + 1
            # Phiên khác đang chạy giữ khóa nên không có trong danh sách trên.
            while is_busy(root_fd, f"task_{number}"):
                number += 1
            return f"task_{number}"

    # ---------- giao diện ----------

    def execute(self, context, action, cancel=None):
        self._require_context(context)
        if self._queue.is_task_killed(context.task_id):
            return self._reject_killed(context, _new_id())
        key = (context.role, context.task_id)
        used = self._effective(key)
        action_id = _new_id()
        decision, failure = self._decide(context, action, action_id, used, approved=False)
        # Lần bị tạm dừng vì ngân sách không tính thêm, để `raise_budget(N)` cho đúng N lần nữa.
        if decision is None or decision.verdict is not Verdict.PAUSED_BUDGET:
            self._count(key, action)
        if failure is not None:
            return failure
        if decision.verdict is Verdict.ASK_HUMAN:
            return self._ask(context, action, decision, action_id, used, cancel)
        return self._conclude(context, action, decision, action_id, None, cancel)

    def resume(self, action_id, context, action, cancel=None):
        self._require_context(context)
        if self._queue.is_task_killed(context.task_id):
            return self._reject_killed(context, _safe_id(action_id))
        return self._finish_approved(context, action, action_id, cancel)

    # Mặt tiền cho bus: bus không cầm hàng đợi. Chỉ chủ dự án gọi (qua bus). Các lệnh này vẫn dùng được
    # khi Gateway đã `halted` (không đụng tới việc thực thi; `resume` mới bị từ chối). `ApprovalError`
    # của hàng đợi truyền nguyên vẹn lên người gọi.

    def approve(self, action_id, by):
        self._queue.approve(action_id, by)

    def approve_rest(self, action_id, by):
        self._queue.approve_rest(action_id, by)

    def deny(self, action_id, by):
        self._queue.deny(action_id, by)

    def deny_and_pause(self, action_id, by):
        """Từ chối; trả `agent_id` để người gọi tạm dừng agent đó."""
        return self._queue.deny_and_pause(action_id, by)

    def pending(self):
        return self._queue.pending()

    def request(self, action_id):
        """Bản chụp chỉ đọc của một yêu cầu, hoặc `None` nếu không có."""
        return self._queue.get(action_id)

    def task_tainted(self, task_id):
        """Task nhận dữ liệu không đáng tin: thu hồi grant. Trả về số grant bị thu hồi."""
        return self._queue.task_tainted(task_id)

    def question_over(self, agent_id, task_id, question):
        """Chủ dự án nhắn agent câu mới: đóng yêu cầu đọc tệp còn chờ của câu trước."""
        self._queue.question_over(agent_id, task_id, question)

    def task_killed(self, task_id):
        return self._queue.task_killed(task_id)

    def agent_killed(self, agent_id):
        """Agent bị kill: hủy yêu cầu chờ và grant. Trả về `{"cancelled", "grants"}`."""
        return self._queue.agent_killed(agent_id)

    def raise_budget(self, role, task_id, extra, by):
        """Chủ dự án nới ngân sách lời gọi tool của (role, task). Trả về tổng đã nới."""
        self._require_running()
        if not isinstance(role, Role):
            raise GatewayError("bad_role", "role must be a Role")
        if not isinstance(task_id, str) or not task_id.strip():
            raise GatewayError("bad_task", "task_id must be a non-empty string")
        if not isinstance(extra, int) or isinstance(extra, bool) or extra < 1:
            raise GatewayError("bad_extra", "extra must be an integer >= 1")
        if not isinstance(by, str) or not by.strip():
            raise GatewayError("bad_approver", "approver must be a non-empty string")
        key = (role, task_id)
        total = self._extra.get(key, 0) + extra
        self._append("budget_raised", {"role": role.value, "task_id": task_id, "extra": extra, "by": by, "total": total})
        self._extra[key] = total
        return total

    # ---------- quyết định ----------

    def _reject_killed(self, context, action_id):
        self._try_alert("task_killed", context, action_id)
        return ToolResult(Status.DENIED, action_id=action_id, error="task_killed")

    def _require_running(self):
        if self._halted:
            raise GatewayError("halted", "the gateway stopped after a log failure")

    def _require_context(self, context):
        self._require_running()
        if not isinstance(context, EngineContext):
            raise GatewayError("bad_context", "context must be an EngineContext")

    def _effective(self, key):
        return max(0, self._counts.get(key, 0) - self._extra.get(key, 0))

    def _count(self, key, action):
        name = getattr(action, "action", None)
        if isinstance(name, str) and name in _NOT_TOOL_CALLS:
            return
        self._counts[key] = self._counts.get(key, 0) + 1

    def _decide(self, context, action, action_id, used, approved):
        """Trả về (decision, None) nếu dùng được, hoặc (None, ToolResult) nếu phải dừng ngay."""
        shaped = dataclasses.replace(context, tool_calls_used=used)
        try:
            decision = decide(self._policy, self._root_input, shaped, action, self._resolver, approved=approved)
        except Exception as exc:
            self._try_alert("decide_error", context, action_id, error_type=type(exc).__name__)
            return None, ToolResult(Status.DENIED, None, action_id, error="decide_error")
        if not (isinstance(getattr(decision, "verdict", None), Verdict) and isinstance(getattr(decision, "rule", None), Rule)):
            self._try_alert("unknown_verdict", context, action_id)
            return None, ToolResult(Status.DENIED, None, action_id, error="unknown_verdict")
        return decision, None

    def _ask(self, context, action, decision, action_id, used, cancel):
        try:
            ticket = self._queue.submit(context, action, decision)
        except ApprovalError:
            raise GatewayError("approval_failed", "the approval queue refused the request") from None
        if ticket.status is TicketStatus.REFUSED:
            self._append("decided", self._decided(context, action, action_id, decision, None))
            return ToolResult(Status.DENIED, decision.rule, action_id, error=ticket.reason)
        queue_id = ticket.action_id
        try:
            self._append("decided", self._decided(context, action, queue_id, decision, None))
        except GatewayError:
            # Không để lại yêu cầu mà log không có dấu vết; rút lại (hàng đợi tự ghi việc này).
            # Yêu cầu đã duyệt từ trước thì `deny` báo bad_state và được bỏ qua.
            with contextlib.suppress(ApprovalError):
                self._queue.deny(queue_id, "gateway")
            raise
        self._admitted[queue_id] = used
        if ticket.status is TicketStatus.PENDING:
            return ToolResult(Status.PENDING, decision.rule, queue_id)
        return self._finish_approved(context, action, queue_id, cancel)

    def _finish_approved(self, context, action, action_id, cancel):
        if not self._queue.consume(action_id, context, action):
            self._append("resume_refused", {"action_id": _safe_id(action_id), "agent_id": context.agent_id, "task_id": context.task_id})
            return ToolResult(Status.DENIED, None, _safe_id(action_id), error="not_approved")
        snapshot = self._queue.get(action_id)
        approved_by = snapshot.approved_by if snapshot is not None else None
        used = self._admitted.pop(action_id, None)
        if used is None:
            used = self._effective((context.role, context.task_id))
        decision, failure = self._decide(context, action, action_id, used, approved=True)
        if failure is not None:
            return failure
        return self._conclude(context, action, decision, action_id, approved_by, cancel)

    def _conclude(self, context, action, decision, action_id, approved_by, cancel):
        self._append("decided", self._decided(context, action, action_id, decision, approved_by))
        if decision.verdict is Verdict.ALLOW:
            return self._perform(context, action, decision, action_id, cancel)
        if decision.alert:
            self._try_alert(decision.rule.value, context, action_id)
        if decision.verdict is Verdict.PAUSED_BUDGET:
            key = (context.role, context.task_id)
            limit = self._policy.roles[context.role].max_tool_calls + self._extra.get(key, 0)
            return ToolResult(Status.PAUSED, decision.rule, action_id, budget=(self._counts.get(key, 0), limit))
        return ToolResult(Status.DENIED, decision.rule, action_id, detail=decision.detail)

    # ---------- thực thi ----------

    def _perform(self, context, action, decision, action_id, cancel):
        name = action.action
        base = {"action_id": action_id, "agent_id": context.agent_id, "task_id": context.task_id, "action": name}
        if name == "shell.run" and self._sandbox is not None:
            return self._shell(context, action, base, cancel)
        if name == "net.fetch" and self._fetcher is not None:
            return self._fetch(context, action, base, decision.addresses, cancel)
        if name in _STUBBED:
            self._close("stubbed", {**base, "stub": True}, effect=False)
            return ToolResult(Status.STUBBED, Rule.ALLOWED, action_id)
        if name in _NOT_TOOL_CALLS:
            body = action.args["body"].encode("utf-8", "surrogatepass")
            self._close("recorded", {**base, "recorded": True, "delivered": False, **_digest(body)}, effect=False)
            return ToolResult(Status.RECORDED, Rule.ALLOWED, action_id)
        if name not in _FS_ACTIONS:
            self._try_alert("unknown_verdict", context, action_id)
            return ToolResult(Status.DENIED, None, action_id, error="unknown_verdict")
        try:
            data, extra, taints, meta = self._search(context, action.args["find"], base) if name == "fs.search" else self._fs(context, action, base)
        except _Refused as refused:
            if refused.code in ("unsafe_path", "root_changed", "undo_quota") and not isinstance(refused, _NoDraft):
                self._try_alert(refused.code, context, action_id)
            self._close("failed", {**base, "error": refused.code}, effect=False)
            return ToolResult(Status.FAILED, Rule.ALLOWED, action_id, error=refused.code, detail=refused.detail)
        self._close("executed", {**base, **extra}, effect=name not in _LOOKS)
        trust = _UNTRUSTED if name in _LOOKS else None
        return ToolResult(Status.EXECUTED, Rule.ALLOWED, action_id, data, trust, taints=taints, meta=meta)

    def cancel_task(self, task_id):
        """Chỉ phương thức này được gọi từ luồng khác. Không giữ khóa khi chạy backend."""
        with self._cancel_lock:
            active = self._active.get(task_id)
            if active is None:
                return False
            _, event = active
            event.set()
            return True

    def _shell(self, context, action, base, cancel):
        action_id = base["action_id"]
        # Giữ đúng Event của lượt để nhận cả tín hiệu đã đến trước khi đăng ký.
        if cancel is None:
            cancel = threading.Event()
        with self._cancel_lock:
            self._active[context.task_id] = (context.agent_id, cancel)
        error = None
        invoked = False
        warned = False
        seen = None
        alerts = set()
        try:
            if cancel.is_set():
                raise _Refused("cancelled")
            program, args = split_command(action.args["command"])
            with self._shell_input(context, base, alerts) as (files, seen):
                if cancel.is_set():
                    raise _Refused("cancelled")
                invoked = True
                result = self._sandbox.run(program, args, files, cancel=cancel)
        except (_Refused, NormalizeError, snapshot.SnapshotError, SandboxError) as exc:
            error = exc.code
            warned = isinstance(exc, _NoDraft)
        except OSError:
            error = "sandbox_unavailable"
        finally:
            with self._cancel_lock:
                del self._active[context.task_id]
        if error is None and alerts:
            error = "cleanup_pending"
        if self._draft_mode and invoked:
            # Cả lần không chạy xong cũng được nhớ, để kết quả xanh cũ không che nó.
            role = self._policy.roles[context.role]
            self._runs.setdefault(context.task_id, deque(maxlen=_MAX_RUNS)).append(
                Run(tuple(action.args["command"]), None if error else result.exit_code, tuple(role.fs_read), MappingProxyType(seen), error, context.role,
                    _chosen(role.shell_allow, action.args["command"])))
        if error:
            if error in ("unsafe_path", "root_changed", "sandbox_unavailable", "cleanup_pending") and not warned:
                alerts.add(error)
            for reason in sorted(alerts):
                self._try_alert(reason, context, action_id)
            if error == "output_limit":
                base["truncated"] = True
            self._close("failed", {**base, "error": error}, effect=invoked)
            return ToolResult(Status.FAILED, Rule.ALLOWED, action_id, trust=_UNTRUSTED, error=error, taints=True)
        data, truncated = _shell_data(result)
        extra = _digest(result.output.encode("utf-8"))
        extra.update(exit_code=result.exit_code, oom_killed=result.oom_killed, truncated=truncated)
        self._close("executed", {**base, **extra}, effect=True)
        return ToolResult(Status.EXECUTED, Rule.ALLOWED, action_id, data, _UNTRUSTED, taints=True)

    @contextlib.contextmanager
    def _shell_input(self, context, base, alerts):
        """Một store riêng cho mỗi lần chạy, kể cả khi nội dung snapshot trùng nhau."""
        role = self._policy.roles.get(context.role)
        include = tuple(role.fs_read) if role and "fs.read" in role.actions else ()
        forbidden = (*self._policy.forbidden_paths, *_GIT)
        with contextlib.ExitStack() as stack:
            parent = stack.enter_context(_owned(self._open_root()))
            if not _valid_state(self._sandbox, self._root):
                raise _Refused("unsafe_path")
            source = self._root
            if self._draft_mode:
                source = self._draft_for(context, base, parent).root
            try:
                for part in (".harness", "sandbox", "inputs"):
                    parent = stack.enter_context(_owned(_ensure_dir(parent, part)))
            except OSError as exc:
                if exc.errno in (*_SYMLINK_ERRNOS, errno.ENOTDIR):
                    raise _Refused("unsafe_path") from None
                raise
            nonce = secrets.token_hex(16)
            store = self._root / ".harness/sandbox/inputs" / nonce
            os.mkdir(nonce, 0o700, dir_fd=parent)
            fd = stack.enter_context(_owned(_open_dir(parent, nonce)))
            try:
                _check_store(store, fd)
                snap = snapshot.take_snapshot(source, store, forbidden, include=include, min_free_bytes=self._min_free)
                base["snapshot_id"] = snap.id
                again = stack.enter_context(_owned(self._open_root()))
                if self._draft_mode:
                    stack.enter_context(_owned(self._open_draft(context, base, again)))
                _check_store(store, fd)
                verified = snapshot.verify_snapshot(store, snap.id)
                for entry in verified.files:
                    if not path_matches(entry.path, include) or in_zone(forbidden, entry.path):
                        raise _Refused("unsafe_path")
                _check_store(store, fd)
                if not _valid_state(self._sandbox, self._root):
                    raise _Refused("unsafe_path")
                yield store / snap.id / "files", {entry.path: (entry.sha256, entry.mode) for entry in verified.files}
            finally:
                try:
                    _check_store(store, fd)
                    if "snapshot_id" in base:
                        snapshot.remove_snapshot(store, base["snapshot_id"])
                    os.rmdir(nonce, dir_fd=parent)
                except (OSError, _Refused, snapshot.SnapshotError):
                    alerts.add("cleanup_pending")

    def _fetch(self, context, action, base, addresses, cancel):
        """Tải một trang. Mỗi redirect hỏi lại `decide()`; đã nối được tới máy chủ nào thì task bị taint, kể cả khi lỗi."""
        action_id, url = base["action_id"], action.args["url"]
        first = parse_fetch_url(url)
        trip = {"host": first, "http_status": None, "redirects": 0, "address": None}
        redirect_rule = None

        def authorize(target):
            nonlocal redirect_rule
            step = AgentAction(action="net.fetch", args={"url": target})
            # Redirect không phải một lần gọi tool nên không xét ngân sách.
            decision, _ = self._decide(context, step, action_id, 0, approved=False)
            if decision is not None and decision.verdict is Verdict.ASK_HUMAN and parse_fetch_url(target) == first:
                # Còn phải hỏi về chính host đầu tiên nghĩa là chủ dự án đã duyệt nó cho lần tải này.
                decision, _ = self._decide(context, step, action_id, 0, approved=True)
            if decision is None:
                return None
            if decision.verdict is not Verdict.ALLOW:
                redirect_rule = decision.rule.value
                if decision.alert:
                    self._try_alert(redirect_rule, context, action_id)
                return None
            trip["host"] = parse_fetch_url(target)
            return decision.addresses

        if cancel is None:
            cancel = threading.Event()
        with self._cancel_lock:
            self._active[context.task_id] = (context.agent_id, cancel)
        error = None
        connected = True
        try:
            if cancel.is_set():
                raise FetchError("cancelled")
            page = self._fetcher(url, addresses, authorize=authorize, cancel=cancel)
            trip.update(host=page.host, http_status=page.status, redirects=page.redirects, address=page.address)
            data, meta = _page_part(page, action.args)
        except FetchError as exc:
            error, connected = exc.code, exc.connected
            trip.update(http_status=exc.status, redirects=exc.redirects, address=exc.address)
        except NormalizeError as exc:
            # Chỉ URL đầu tiên gây lỗi này, trước khi nối đi đâu.
            error, connected = exc.code, False
        except _Refused as refused:
            error = refused.code
        except Exception:
            # Không rõ đã nối hay chưa: coi như đã nối.
            error = "fetch_error"
            self._try_alert(error, context, action_id)
        finally:
            with self._cancel_lock:
                del self._active[context.task_id]
        if error is not None:
            self._close("failed", {**base, **trip, "error": error, "redirect_rule": redirect_rule}, effect=connected)
            return ToolResult(Status.FAILED, Rule.ALLOWED, action_id, error=error, taints=connected)
        self._close("executed", {**base, **trip, "length": page.length, "sha256": page.sha256}, effect=True)
        return ToolResult(Status.EXECUTED, Rule.ALLOWED, action_id, data, _UNTRUSTED, taints=True, meta=meta)

    def _fs(self, context, action, base):
        """Chạy fs.read, fs.write, fs.edit hoặc fs.delete. Trả về (dữ liệu, trường ghi log, taint, metadata đọc)."""
        name, args, action_id = action.action, action.args, base["action_id"]
        body = self._encoded(args["content"]) if name == "fs.write" else None
        try:
            with _owned(self._open_root()) as root_fd:
                rel = self._checked_path(context, name, args["path"])
                if name in ("fs.write", "fs.edit") and any(map(snapshot._bad_name, rel.split("/"))):
                    # Diff từ chối tên này, nên một tệp là đủ làm kẹt cả bản nháp. Đọc và xóa vẫn được, để dọn tệp có sẵn.
                    raise _Refused("unsafe_path")
                if name != "fs.read" and not self._draft_mode:
                    # Ghi thẳng vào workspace chính: không xen vào giữa lúc một phiên khác áp dụng hay rollback. Đóng fd thì nhả khóa.
                    try:
                        fcntl.flock(root_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        raise _Refused("busy") from None
                # Undo luôn ở workspace chính; chỉ nơi đọc và ghi tệp là bản nháp.
                work = _owned(self._open_draft(context, base, root_fd)) if self._draft_mode else contextlib.nullcontext(root_fd)
                made = self._drafts[context.task_id].folders if self._draft_mode and name == "fs.write" else None
                with work as work_fd, self._parent(work_fd, rel.split("/"), made) as (parent_fd, leaf):
                    if name == "fs.read":
                        taints = path_matches(rel, self._policy.taint_on_read, case_sensitive=False)
                        data, extra, meta = self._read(parent_fd, leaf, args)
                        return data, extra, taints, meta
                    try:
                        if name == "fs.write":
                            data, extra = self._write(root_fd, parent_fd, leaf, rel, action_id, name, body)
                        elif name == "fs.edit":
                            data, extra = self._write(root_fd, parent_fd, leaf, rel, action_id, name, None, args["edits"])
                        else:
                            data, extra = self._delete(root_fd, parent_fd, leaf, rel, action_id)
                    except _Refused:
                        raise
                    except BaseException:
                        # Ctrl-C hay lỗi I/O: có thể tệp đã đổi. Thà nhắc thừa lúc thoát còn hơn bỏ sót.
                        self._touched.add(context.task_id)
                        raise
                    self._touched.add(context.task_id)
                    return data, extra, False, None
        except OSError:
            raise _Refused("io_error") from None

    def _search(self, context, terms, base):
        """`fs.search`: tìm trong mọi tệp role được đọc, bỏ symlink, hardlink, vùng cấm, tên bắt đầu bằng dấu chấm và thư mục sinh ra tự động. Kết quả như `_fs`."""
        zone, found, names = self._policy.roles[context.role].fs_read, [], []
        looked, skipped, taints, left, entries = 0, 0, False, _MAX_SEARCH_BYTES, [_MAX_WALK]
        try:
            with _owned(self._open_root()) as root_fd:
                with _owned(self._open_draft(context, base, root_fd)) if self._draft_mode else contextlib.nullcontext(root_fd) as work_fd:
                    self._walk_names(work_fd, "", names, entries)
                    cut = entries[0] == 0
                    for path in sorted((path for path in names if path_matches(path, zone)), key=lambda path: (path.count("/"), path)):
                        if not _plain_name(path):
                            skipped += 1
                            continue
                        try:
                            with self._parent(work_fd, path.split("/")) as (parent_fd, leaf):
                                fd, info = _open_regular(parent_fd, leaf)
                                with _owned(fd):
                                    if info.st_size > left:
                                        cut = True
                                        continue
                                    data, text = self._text(fd, info)
                        except (_Refused, OSError):
                            # Một tệp hỏng hay không phải chữ không được làm hỏng cả lần tìm.
                            skipped += 1
                            continue
                        left -= len(data)
                        looked += 1
                        one = look(path, text, terms)
                        if one is not None:
                            found.append(one)
                            taints = taints or path_matches(path, self._policy.taint_on_read, case_sensitive=False)
        except OSError:
            raise _Refused("io_error") from None
        return listing(found, looked, skipped, cut), {"files": looked, "matched": len(found)}, taints, {"excerpts": True, "files": looked}

    def _draft_for(self, context, base, root_fd):
        """Bản nháp của task, tạo ở lần chạm tệp đầu tiên. Không có bản nháp thì dừng, không bao giờ dùng workspace chính."""
        draft = self._drafts.get(context.task_id)
        if draft is None:
            try:
                if self._run_lock is None:
                    self._run_lock = weakref.finalize(self, os.close, hold_run(root_fd, self.run_id))
                draft = create_draft(self._root, root_fd, self.run_id, context.task_id, self._policy.forbidden_paths,
                                     self._reachable(), self._min_free)
            except DraftError as exc:
                self._try_alert("draft_failed", context, base["action_id"])
                if exc.leftover:
                    self._try_alert("cleanup_pending", context, base["action_id"])
                raise _NoDraft(exc.code) from None
            try:
                self._append("draft_opened", {"action_id": base["action_id"], "agent_id": context.agent_id, "task_id": context.task_id,
                                              "draft": draft.id, "base": draft.base_id, "files": draft.files})
            except BaseException:
                if not remove_draft(root_fd, draft):
                    self._try_alert("cleanup_pending", context, base["action_id"])
                raise
            self._drafts[context.task_id] = draft
        base["draft"] = draft.id
        return draft

    def _open_draft(self, context, base, root_fd):
        try:
            return open_work(root_fd, self._draft_for(context, base, root_fd))
        except DraftError as exc:
            raise _Refused(exc.code) from None

    def _reachable(self):
        """Mọi mẫu đường dẫn mà ít nhất một role được đọc hoặc ghi (policy chỉ nhận mẫu khi role có hành động tương ứng)."""
        return tuple(sorted({pattern for role in self._policy.roles.values() for pattern in (*role.fs_read, *role.fs_write)}))

    def _open_root(self):
        try:
            fd = os.open(self._root_input, os.O_RDONLY | os.O_DIRECTORY)
        except OSError:
            raise _Refused("root_changed") from None
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != self._root_id:
            os.close(fd)
            raise _Refused("root_changed")
        return fd

    def _checked_path(self, context, name, raw):
        """Resolve lại lúc thực thi, so với dạng thô, rồi kiểm tra lại vùng cấm và quyền của role."""
        try:
            relative = resolve_path(self._root_input, raw).relative
        except NormalizeError:
            raise _Refused("unsafe_path") from None
        if relative != _lexical(raw, self._root):
            # Khác nhau nghĩa là đường dẫn đi qua symlink: không theo, kể cả symlink nằm trong workspace.
            raise _Refused("unsafe_path")
        # Bản nháp và diff luôn bỏ `.git`, nên ở đây cũng vậy: ghi được mà diff không thấy thì chủ dự án không biết.
        if in_zone((*self._policy.forbidden_paths, *_GIT), relative):
            raise _Refused("unsafe_path")
        role = self._policy.roles.get(context.role)
        zones = () if role is None else {"fs.read": (role.fs_read,), "fs.edit": (role.fs_read, role.fs_write)}.get(name, (role.fs_write,))
        if not zones or not all(path_matches(relative, patterns) for patterns in zones):
            raise _Refused("unsafe_path")
        return relative

    @contextlib.contextmanager
    def _parent(self, root_fd, parts, made=None):
        """Đi từng cấp từ fd của thư mục gốc, không theo symlink; trả về (fd thư mục cha, tên cuối).

        Có `made` thì tạo cấp còn thiếu và ghi đường dẫn của nó vào đó; không có thì thiếu là `not_found`."""
        fd = os.dup(root_fd)
        try:
            for index, part in enumerate(parts[:-1]):
                try:
                    child = _open_dir(fd, part)
                except _Refused as refused:
                    if made is None or refused.code != "not_found":
                        raise
                    self._make_folder(fd, parts, index, made)
                    child = _open_dir(fd, part)
                os.close(fd)
                fd = child
            yield fd, parts[-1]
        finally:
            os.close(fd)

    @staticmethod
    def _make_folder(fd, parts, index, made):
        """Tạo một cấp trong bản nháp. Xét cả đường dẫn trước, để bị từ chối thì không để lại cấp nào."""
        if len(parts) > MAX_NEW_FOLDER_DEPTH:
            raise _Refused("unsafe_path")
        # Vừa có người tạo thì không phải của harness; `_open_dir` xét nó ngay sau đây.
        with contextlib.suppress(FileExistsError):
            os.mkdir(parts[index], 0o700, dir_fd=fd)
            made.add("/".join(parts[:index + 1]))

    def _encoded(self, text):
        try:
            body = text.encode("utf-8")
        except UnicodeEncodeError:
            raise _Refused("bad_encoding") from None
        if len(body) > self._max_write:
            raise _Refused("too_large")
        return body

    def _text(self, fd, info):
        """Toàn bộ tệp đang mở: (byte, chữ)."""
        if info.st_size > self._max_read:
            raise _Refused("too_large")
        data = _read_limited(fd, self._max_read)
        if len(data) > self._max_read:
            raise _Refused("too_large")
        try:
            return data, data.decode("utf-8")
        except UnicodeDecodeError:
            raise _Refused("bad_encoding") from None

    def _read(self, parent_fd, leaf, args):
        fd, info = _open_regular(parent_fd, leaf)
        with _owned(fd):
            data, text = self._text(fd, info)
        # Băm toàn bộ byte trước khi cắt theo ký tự.
        extra = _digest(data)
        part, meta = _part(text, extra["sha256"], args)
        if "find" in args and len(text) > MAX_PAGE:
            found = file_excerpts(leaf, text, args["find"], meta["offset"])
            if _worth(found, part):
                part = found
                meta = {"total_chars": len(text), "sha256": extra["sha256"], "excerpts": True}
        return part, extra, meta

    def _write(self, root_fd, parent_fd, leaf, rel, action_id, name, body, edits=None):
        """Ghi `body`, hoặc tệp đang có sau khi thay các chỗ trong `edits` (khi đó tệp phải có sẵn)."""
        try:
            existing = os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            existing = None
        info = None
        if existing is None:
            if edits is not None:
                raise _Refused("not_found")
            self._save_undo(root_fd, action_id, name, rel, None, len(body))
        else:
            source, info = _open_regular(parent_fd, leaf)
            with _owned(source):
                if edits is not None:
                    body = self._encoded(_edited(self._text(source, info)[1], edits))
                    os.lseek(source, 0, os.SEEK_SET)
                self._save_undo(root_fd, action_id, name, rel, (source, info), len(body))
        temp = f".hw-{action_id}.tmp"
        # Mở ngoài `try`: nếu tên đã có sẵn (O_EXCL thất bại) thì không được xóa file không phải của mình.
        # Tệp mới: 0o644, hệ điều hành tự trừ umask. Đè tệp có sẵn: riêng tư cho tới khi trả lại đúng quyền cũ.
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644 if existing is None else 0o600, dir_fd=parent_fd)
        try:
            _write_all(fd, body)
            if existing is not None:
                os.fchmod(fd, stat.S_IMODE(info.st_mode))
            os.fsync(fd)
            os.close(fd)
            fd = None
            _require_same(parent_fd, leaf, info)
            os.replace(temp, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        except BaseException:
            if fd is not None:
                os.close(fd)
            with contextlib.suppress(OSError):
                os.unlink(temp, dir_fd=parent_fd)
            raise
        with contextlib.suppress(OSError):
            os.fsync(parent_fd)
        return None, {**_digest(body), "created": existing is None, "undo": True, **({} if edits is None else {"edits": len(edits)})}

    def _delete(self, root_fd, parent_fd, leaf, rel, action_id):
        fd, info = _open_regular(parent_fd, leaf)
        with _owned(fd):
            saved = self._save_undo(root_fd, action_id, "fs.delete", rel, (fd, info))
            try:
                now = os.lstat(leaf, dir_fd=parent_fd)
            except FileNotFoundError:
                raise _Refused("not_found") from None
            if (now.st_dev, now.st_ino) != (info.st_dev, info.st_ino):
                raise _Refused("unsafe_path")
            os.unlink(leaf, dir_fd=parent_fd)
            return None, {"length": saved["length"], "sha256": saved["sha256"], "undo": True}

    def _save_undo(self, root_fd, action_id, action_name, rel, source, temp_bytes=0):
        """Lưu bản cũ vào `.harness/undo/<run_id>/<action_id>/` trước khi ghi đè hoặc xóa. Trả về `meta`."""
        meta = {"action": action_name, "path": rel, "existed": source is not None}
        created = None
        try:
            with contextlib.ExitStack() as stack:
                folders = []
                folder = root_fd
                for name in (".harness", "undo", self.run_id):
                    folder = stack.enter_context(_owned(_ensure_dir(folder, name)))
                    folders.append(folder)
                budget = self._undo_budget(root_fd, folders[1], folders[2], source, meta, temp_bytes)
                os.mkdir(action_id, 0o700, dir_fd=folder)
                created = action_id
                target = stack.enter_context(_owned(os.open(action_id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=folder)))
                if source is not None:
                    fd, info = source
                    meta.update(self._copy_old(fd, target, budget), mode=stat.S_IMODE(info.st_mode))
                _private_file(target, "meta.json", json.dumps(meta, sort_keys=True).encode("utf-8"))
        except _Refused as refused:
            if refused.code == "undo_quota" and created is not None:
                _remove_own_folder(root_fd, f".harness/undo/{self.run_id}/{created}")
            raise
        except OSError:
            raise _Refused("undo_failed") from None
        return meta

    def _undo_budget(self, root_fd, undo_fd, run_fd, source, meta, temp_bytes):
        """Số byte tối đa của bản cũ còn được sao. Âm hoặc nhỏ hơn file cũ thì từ chối trước khi sao."""
        room = min(self._undo_run_cap - _undo_usage(run_fd, _UNDO_DEPTH),
                   self._undo_total_cap - _undo_usage(undo_fd, _UNDO_DEPTH))
        stats = os.statvfs(root_fd)
        room = min(room, stats.f_frsize * stats.f_bavail - self._min_free - temp_bytes)
        budget = room - 3 * UNDO_ENTRY_BYTES - _meta_bytes(meta)
        size = 0 if source is None else source[1].st_size
        if budget < size:
            raise _Refused("undo_quota")
        return budget

    def _copy_old(self, source_fd, target_fd, budget):
        digest = hashlib.sha256()
        length = 0
        out = os.open("old", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=target_fd)
        with _owned(out):
            while True:
                chunk = os.read(source_fd, _CHUNK)
                if not chunk:
                    break
                length += len(chunk)
                if length > budget:
                    raise _Refused("undo_quota")
                _write_all(out, chunk)
                digest.update(chunk)
            os.fsync(out)
        return {"length": length, "sha256": digest.hexdigest()}

    # ---------- log ----------

    def _decided(self, context, action, action_id, decision, approved_by):
        name = getattr(action, "action", None)
        known = isinstance(name, str) and name in ACTION_CATALOG
        digest = None
        if known:
            with contextlib.suppress(ApprovalError):
                digest = args_hash(name, getattr(action, "args", None))
        data = {
            "action_id": action_id, "agent_id": context.agent_id, "task_id": context.task_id,
            "action": name if known else None, "args_hash": digest,
            "verdict": decision.verdict.value, "rule": decision.rule.value, "reason": REASONS[decision.rule],
            "approved_by": approved_by, "checkpoint": None,
        }
        if decision.detail is not None:
            data["detail"] = decision.detail
        return data

    def _append(self, type_, data):
        try:
            self._log.append(type_, data)
        except (AuditLogError, OSError):
            raise GatewayError("log_failed", "the audit log could not be written") from None

    def _close(self, type_, data, effect):
        """Ghi sự kiện đóng sau khi đã làm. Không ghi được thì dừng nhận việc."""
        try:
            self._log.append(type_, data)
        except (AuditLogError, OSError):
            self._halted = True
            code = "effect_unlogged" if effect else "log_failed"
            raise GatewayError(code, "the audit log could not be written; the gateway has stopped") from None

    def _try_alert(self, reason, context, action_id, **fields):
        with contextlib.suppress(AuditLogError, OSError):
            self._log.append("alert", {"reason": reason, "agent_id": context.agent_id, "task_id": context.task_id, "action_id": action_id, **fields})
