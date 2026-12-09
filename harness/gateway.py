import contextlib
import dataclasses
import errno
import hashlib
import json
import os
import re
import secrets
import stat
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from harness.approvals import ApprovalError, TicketStatus, args_hash
from harness.auditlog import AuditLogError
from harness.normalize import NormalizeError, path_matches, resolve_path, system_resolver
from harness.policy import Policy
from harness.policy_engine import REASONS, EngineContext, Rule, Verdict, decide
from harness.roles import Role
from harness.schema import ACTION_CATALOG

MAX_READ_BYTES = 1_048_576
MAX_WRITE_BYTES = 1_048_576
HARNESS_ZONE = ".harness/**"
# Nhắn tin và báo cáo không phải gọi tool (giống policy_engine): không tính vào ngân sách.
_NOT_TOOL_CALLS = frozenset({"msg.send", "task.report"})
# Chưa có sandbox (Giai đoạn 3): các action này chỉ được ghi nhận, không chạy.
_STUBBED = frozenset({"shell.run", "net.fetch", "pkg.install", "git.commit"})
_FS_ACTIONS = frozenset({"fs.read", "fs.write", "fs.delete"})
_SYMLINK_ERRNOS = (errno.ELOOP, errno.EMLINK)
_CHUNK = 65536
_SAFE_ID = re.compile(r"[A-Za-z0-9_]{1,64}")
_UNTRUSTED = "untrusted_data"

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
    # Chỉ fs.read thành công trên đường dẫn khớp `taint_on_read`: bus phải taint task.
    taints: bool = False

class _Refused(Exception):
    """Việc thực thi bị từ chối ở lớp I/O; `code` là mã ghi vào log và trả cho người gọi."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code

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

def _lexical(raw, root):
    """Đường dẫn thô sau khi dọn `.`, `..`, `//` theo chữ (không đụng hệ thống file)."""
    path = os.path.normpath(raw)
    if path.startswith("/"):
        prefix = root.as_posix().rstrip("/") + "/"
        return path[len(prefix):] if path.startswith(prefix) else None
    return path

def _in_zone(patterns, relative):
    # `rel + "/_"` để chính thư mục vùng cấm cũng bị cấm, giống Policy Engine.
    return path_matches(relative, patterns, case_sensitive=False) or path_matches(relative + "/_", patterns, case_sensitive=False)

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
                 max_read_bytes=MAX_READ_BYTES, max_write_bytes=MAX_WRITE_BYTES):
        if not isinstance(policy, Policy):
            raise GatewayError("bad_config", "policy must be a Policy")
        for name, value in (("max_read_bytes", max_read_bytes), ("max_write_bytes", max_write_bytes)):
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise GatewayError("bad_config", f"{name} must be an integer >= 1")
        try:
            real_root = Path(workspace_root).resolve(strict=True)
            if not real_root.is_dir():
                raise GatewayError("bad_config", "workspace root is not a directory")
            info = os.stat(real_root)
        except (OSError, RuntimeError, TypeError, ValueError):
            raise GatewayError("bad_config", "workspace root is not usable") from None
        if HARNESS_ZONE not in policy.forbidden_paths:
            # Vùng undo của harness luôn bị cấm với agent, dù policy có quên liệt kê.
            policy = dataclasses.replace(policy, forbidden_paths=(*policy.forbidden_paths, HARNESS_ZONE))
        self._policy = policy
        self._root_input = workspace_root
        self._root = real_root
        self._root_id = (info.st_dev, info.st_ino)
        self._queue = queue
        self._log = log
        self._resolver = resolver
        self._max_read = max_read_bytes
        self._max_write = max_write_bytes
        self._counts = {}
        self._extra = {}
        self._admitted = {}
        self._halted = False
        self.run_id = secrets.token_hex(4)

    @property
    def halted(self):
        return self._halted

    # ---------- giao diện ----------

    def execute(self, context, action):
        self._require_context(context)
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
            return self._ask(context, action, decision, action_id, used)
        return self._conclude(context, action, decision, action_id, None)

    def resume(self, action_id, context, action):
        self._require_context(context)
        return self._finish_approved(context, action, action_id)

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

    def _ask(self, context, action, decision, action_id, used):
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
        return self._finish_approved(context, action, queue_id)

    def _finish_approved(self, context, action, action_id):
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
        return self._conclude(context, action, decision, action_id, approved_by)

    def _conclude(self, context, action, decision, action_id, approved_by):
        self._append("decided", self._decided(context, action, action_id, decision, approved_by))
        if decision.verdict is Verdict.ALLOW:
            return self._perform(context, action, action_id)
        if decision.alert:
            self._try_alert(decision.rule.value, context, action_id)
        status = Status.PAUSED if decision.verdict is Verdict.PAUSED_BUDGET else Status.DENIED
        return ToolResult(status, decision.rule, action_id)

    # ---------- thực thi ----------

    def _perform(self, context, action, action_id):
        name = action.action
        base = {"action_id": action_id, "agent_id": context.agent_id, "task_id": context.task_id, "action": name}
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
            data, extra, taints = self._fs(context, action, action_id)
        except _Refused as refused:
            if refused.code in ("unsafe_path", "root_changed"):
                self._try_alert(refused.code, context, action_id)
            self._close("failed", {**base, "error": refused.code}, effect=False)
            return ToolResult(Status.FAILED, Rule.ALLOWED, action_id, error=refused.code)
        self._close("executed", {**base, **extra}, effect=name != "fs.read")
        trust = _UNTRUSTED if name == "fs.read" else None
        return ToolResult(Status.EXECUTED, Rule.ALLOWED, action_id, data, trust, taints=taints)

    def _fs(self, context, action, action_id):
        """Chạy fs.read, fs.write hoặc fs.delete. Trả về (dữ liệu trả lại, trường ghi log, có taint không)."""
        name, args = action.action, action.args
        body = None
        if name == "fs.write":
            try:
                body = args["content"].encode("utf-8")
            except UnicodeEncodeError:
                raise _Refused("bad_encoding") from None
            if len(body) > self._max_write:
                raise _Refused("too_large")
        try:
            with _owned(self._open_root()) as root_fd:
                rel = self._checked_path(context, name, args["path"])
                with self._parent(root_fd, rel.split("/")) as (parent_fd, leaf):
                    if name == "fs.read":
                        data, extra = self._read(parent_fd, leaf)
                        return data, extra, path_matches(rel, self._policy.taint_on_read, case_sensitive=False)
                    if name == "fs.write":
                        data, extra = self._write(root_fd, parent_fd, leaf, rel, action_id, body)
                    else:
                        data, extra = self._delete(root_fd, parent_fd, leaf, rel, action_id)
                    return data, extra, False
        except OSError:
            raise _Refused("io_error") from None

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
        if _in_zone(self._policy.forbidden_paths, relative):
            raise _Refused("unsafe_path")
        role = self._policy.roles.get(context.role)
        patterns = None if role is None else (role.fs_read if name == "fs.read" else role.fs_write)
        if patterns is None or not path_matches(relative, patterns):
            raise _Refused("unsafe_path")
        return relative

    @contextlib.contextmanager
    def _parent(self, root_fd, parts):
        """Đi từng cấp từ fd của thư mục gốc, không theo symlink; trả về (fd thư mục cha, tên cuối)."""
        fd = os.dup(root_fd)
        try:
            for part in parts[:-1]:
                child = _open_dir(fd, part)
                os.close(fd)
                fd = child
            yield fd, parts[-1]
        finally:
            os.close(fd)

    def _read(self, parent_fd, leaf):
        fd, info = _open_regular(parent_fd, leaf)
        with _owned(fd):
            if info.st_size > self._max_read:
                raise _Refused("too_large")
            data = _read_limited(fd, self._max_read)
        if len(data) > self._max_read:
            raise _Refused("too_large")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise _Refused("bad_encoding") from None
        return text, _digest(data)

    def _write(self, root_fd, parent_fd, leaf, rel, action_id, body):
        try:
            existing = os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            existing = None
        if existing is None:
            self._save_undo(root_fd, action_id, "fs.write", rel, None)
        else:
            source, info = _open_regular(parent_fd, leaf)
            with _owned(source):
                self._save_undo(root_fd, action_id, "fs.write", rel, (source, info))
        mode = 0o600 if existing is None else stat.S_IMODE(existing.st_mode)
        temp = f".hw-{action_id}.tmp"
        # Mở ngoài `try`: nếu tên đã có sẵn (O_EXCL thất bại) thì không được xóa file không phải của mình.
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent_fd)
        try:
            _write_all(fd, body)
            os.fchmod(fd, mode)
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.replace(temp, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        except BaseException:
            if fd is not None:
                os.close(fd)
            with contextlib.suppress(OSError):
                os.unlink(temp, dir_fd=parent_fd)
            raise
        with contextlib.suppress(OSError):
            os.fsync(parent_fd)
        return None, {**_digest(body), "created": existing is None, "undo": True}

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

    def _save_undo(self, root_fd, action_id, action_name, rel, source):
        """Lưu bản cũ vào `.harness/undo/<run_id>/<action_id>/` trước khi ghi đè hoặc xóa. Trả về `meta`."""
        meta = {"action": action_name, "path": rel, "existed": source is not None}
        try:
            with contextlib.ExitStack() as stack:
                folder = root_fd
                for name in (".harness", "undo", self.run_id):
                    folder = stack.enter_context(_owned(_ensure_dir(folder, name)))
                os.mkdir(action_id, 0o700, dir_fd=folder)
                target = stack.enter_context(_owned(os.open(action_id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=folder)))
                if source is not None:
                    fd, info = source
                    meta.update(self._copy_old(fd, target), mode=stat.S_IMODE(info.st_mode))
                _private_file(target, "meta.json", json.dumps(meta, sort_keys=True).encode("utf-8"))
        except OSError:
            raise _Refused("undo_failed") from None
        return meta

    def _copy_old(self, source_fd, target_fd):
        digest = hashlib.sha256()
        length = 0
        out = os.open("old", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=target_fd)
        with _owned(out):
            while True:
                chunk = os.read(source_fd, _CHUNK)
                if not chunk:
                    break
                _write_all(out, chunk)
                digest.update(chunk)
                length += len(chunk)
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
        return {
            "action_id": action_id, "agent_id": context.agent_id, "task_id": context.task_id,
            "action": name if known else None, "args_hash": digest,
            "verdict": decision.verdict.value, "rule": decision.rule.value, "reason": REASONS[decision.rule],
            "approved_by": approved_by, "checkpoint": None,
        }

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
