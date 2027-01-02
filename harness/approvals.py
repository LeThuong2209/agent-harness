import copy
import hashlib
import json
import math
import posixpath
import threading
import time
from dataclasses import dataclass
from enum import Enum
from harness.auditlog import AuditLogError
from harness.normalize import NormalizeError, parse_fetch_url, resolve_path
from harness.policy import HARD_DENIED_ACTIONS
from harness.policy_engine import Rule, Verdict
from harness.roles import Role
from harness.schema import ACTION_CATALOG

# Chỉ các rule mà Policy Engine trả kèm ASK_HUMAN mới được vào hàng đợi.
_ASK_RULES = frozenset({Rule.NEEDS_APPROVAL, Rule.TAINTED_SHELL, Rule.TAINTED_FETCH, Rule.UNKNOWN_DOMAIN, Rule.OVERWRITE_MEDIA})

class ApprovalError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail

class TicketStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REFUSED = "refused"

class RequestState(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    USED = "used"
    DENIED = "denied"
    EXPIRED = "expired"
    CANCELLED = "cancelled"

_OPEN = (RequestState.PENDING, RequestState.APPROVED)

@dataclass(frozen=True)
class Ticket:
    status: TicketStatus
    action_id: str | None
    reason: str | None = None

@dataclass(frozen=True)
class Request:
    """Bản chụp chỉ đọc của một yêu cầu, dùng cho CLI; không lộ trạng thái bên trong."""
    action_id: str
    agent_id: str
    task_id: str
    action: str
    args: dict
    args_hash: str
    rule: str
    state: RequestState
    created_at: float
    expires_at: float
    approved_by: str | None = None
    auto_by_grant: bool = False
    # Câu trả lời dùng cho mọi lần đọc tệp của câu đang hỏi, không chỉ yêu cầu này.
    for_question: bool = False

class _Record:
    def __init__(self, action_id, context, action, args, digest, rule, now, expires_at):
        self.action_id = action_id
        self.agent_id = context.agent_id
        self.task_id = context.task_id
        self.tainted = bool(context.tainted)
        self.action = action
        self.args = args
        self.args_hash = digest
        self.rule = rule
        self.state = RequestState.PENDING
        self.created_at = now
        self.expires_at = expires_at
        self.approved_by = None
        self.auto_by_grant = False
        # Lead xin đọc hay tìm trong tệp: (agent, task, câu hỏi thứ mấy); yêu cầu khác thì None.
        reading = action in ("fs.read", "fs.search") and context.role is Role.LEAD
        self.question = (context.agent_id, context.task_id, context.question) if reading else None

class _Answer:
    """Câu trả lời của chủ dự án cho việc Lead đọc tệp trong một câu hỏi."""
    def __init__(self, record, allowed, by, expires_at):
        self.action_id = record.action_id
        self.allowed = allowed
        self.by = by
        self.expires_at = expires_at

class _Grant:
    def __init__(self, expires_at, max_uses):
        self.expires_at = expires_at
        self.max_uses = max_uses
        self.uses = 0

def args_hash(action, args):
    """SHA-256 của JSON chuẩn hóa: đổi một ký tự trong action hoặc args là đổi hash."""
    try:
        text = json.dumps({"action": action, "args": args}, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        return hashlib.sha256(text.encode("utf-8")).hexdigest()
    except (TypeError, ValueError, RecursionError):
        raise ApprovalError("bad_action", "arguments cannot be hashed") from None

def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)

def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)

def _check_config(ttl, approval_ttl, grant_ttl, cooldown, max_uses, max_pending, max_per_agent):
    for name, value in (("ttl", ttl), ("approval_ttl", approval_ttl), ("grant_ttl", grant_ttl)):
        if not _is_number(value) or value <= 0:
            raise ApprovalError("bad_config", f"{name} must be a positive number")
    if not _is_number(cooldown) or cooldown < 0:
        raise ApprovalError("bad_config", "cooldown must be a number >= 0")
    for name, value in (("max_uses", max_uses), ("max_pending", max_pending), ("max_per_agent", max_per_agent)):
        if not _is_int(value) or value < 1:
            raise ApprovalError("bad_config", f"{name} must be an integer >= 1")

class ApprovalQueue:
    """Hàng đợi duyệt của chủ dự án (mục 6.6 của PLAN.md). Chạy trong RAM, có khóa.

    Chỉ chủ dự án gọi các lệnh approve/deny/approve_rest; agent không có đường nào tới đây.
    Mọi thay đổi trạng thái ghi sự kiện `approval` vào audit log (chỉ ghi hash, không ghi args).
    Lệnh cấp quyền ghi log trước rồi mới đổi trạng thái; lệnh thu hồi quyền đổi trạng thái trước.
    """

    def __init__(self, log, workspace_root, clock=time.monotonic, *, ttl=600, approval_ttl=600, grant_ttl=1800,
                 max_uses=10, max_pending=100, max_per_agent=10, cooldown=300):
        _check_config(ttl, approval_ttl, grant_ttl, cooldown, max_uses, max_pending, max_per_agent)
        self._log = log
        self._root = workspace_root
        self._clock = clock
        self._ttl = ttl
        self._approval_ttl = approval_ttl
        self._grant_ttl = grant_ttl
        self._max_uses = max_uses
        self._max_pending = max_pending
        self._max_per_agent = max_per_agent
        self._cooldown = cooldown
        self._lock = threading.RLock()
        self._records = {}
        self._next = 0
        self._grants = {}
        self._answers = {}
        self._cooldowns = {}
        self._killed = set()
        self._killed_tasks = set()
        self._tainted_tasks = set()

    # ---------- chủ dự án ----------

    def approve(self, action_id, by):
        with self._lock:
            now = self._clock()
            record = self._open_request(action_id, by, now)
            self._record("approved", record, by=by)
            record.state = RequestState.APPROVED
            record.approved_by = by
            record.expires_at = now + self._approval_ttl
            if record.question is not None:
                answer = self._answers[record.question] = _Answer(record, True, by, now + self._grant_ttl)
                for other in self._same_question(record):
                    self._allow_by(answer, other, now)

    def deny(self, action_id, by):
        with self._lock:
            now = self._clock()
            record = self._open_request(action_id, by, now)
            self._record("denied", record, by=by, pause=False)
            self._finish_denied(record, by, now)

    def deny_and_pause(self, action_id, by):
        """Từ chối và trả agent_id để harness tạm dừng agent đó (queue không tự gọi Bus)."""
        with self._lock:
            now = self._clock()
            record = self._open_request(action_id, by, now)
            self._record("denied", record, by=by, pause=True)
            self._finish_denied(record, by, now)
            return record.agent_id

    def approve_rest(self, action_id, by):
        """Duyệt yêu cầu này và cấp grant cho các yêu cầu sau cùng mẫu (có hạn, có số lần)."""
        with self._lock:
            now = self._clock()
            record = self._open_request(action_id, by, now)
            if record.tainted or record.task_id in self._tainted_tasks:
                raise ApprovalError("task_tainted", "grants are not available once the task received untrusted data")
            scope = self._scope(record.action, record.args)
            if scope is None:
                raise ApprovalError("not_grantable", "the request must be approved one at a time")
            kind = "directory" if record.action == "fs.delete" else "host"
            self._record("approved_rest", record, by=by, scope_kind=kind, scope_hash=_text_hash(scope), max_uses=self._max_uses)
            record.state = RequestState.APPROVED
            record.approved_by = by
            record.expires_at = now + self._approval_ttl
            self._grants[(record.agent_id, record.task_id, record.action, scope)] = _Grant(now + self._grant_ttl, self._max_uses)

    # ---------- harness ----------

    def submit(self, context, action, decision):
        with self._lock:
            now = self._clock()
            self._sweep(now)
            name, args = action.action, action.args
            if not isinstance(name, str) or name not in ACTION_CATALOG:
                raise ApprovalError("bad_action", "the action is not in the action catalog")
            if name in HARD_DENIED_ACTIONS:
                raise ApprovalError("forbidden_action", "this action can never be queued")
            if decision.verdict is not Verdict.ASK_HUMAN or decision.rule not in _ASK_RULES:
                raise ApprovalError("not_askable", "only ASK_HUMAN decisions enter the queue")
            if not isinstance(args, dict):
                raise ApprovalError("bad_action", "arguments must be a dict")
            digest = args_hash(name, args)
            agent, task = context.agent_id, context.task_id
            if task in self._killed_tasks:
                return Ticket(TicketStatus.REFUSED, None, "task_killed")
            if agent in self._killed:
                return Ticket(TicketStatus.REFUSED, None, "agent_killed")
            for record in self._records.values():
                if record.state in _OPEN and (record.agent_id, record.task_id, record.args_hash) == (agent, task, digest):
                    return Ticket(_ticket_status(record), record.action_id)
            if (agent, task, digest) in self._cooldowns:
                return self._refuse("cooldown", "approval_cooldown", agent, task)
            open_records = [r for r in self._records.values() if r.state in _OPEN]
            if sum(1 for r in open_records if r.agent_id == agent) >= self._max_per_agent:
                return self._refuse("agent_limit", "approval_agent_limit", agent, task)
            if len(open_records) >= self._max_pending:
                return self._refuse("queue_full", "approval_queue_full", agent, task)
            action_id = f"act_{self._next + 1:03d}"
            record = _Record(action_id, context, name, copy.deepcopy(args), digest, decision.rule.value, now, now + self._ttl)
            answer = self._answers.get(record.question)
            if answer is not None and not answer.allowed:
                return Ticket(TicketStatus.REFUSED, None, "denied")
            grant_key = self._matching_grant(context, name, args)
            if answer is not None:
                self._allow_by(answer, record, now)
            elif grant_key:
                grant = self._grants[grant_key]
                self._record("auto_approved", record, scope_hash=_text_hash(grant_key[3]), uses=grant.uses + 1)
                record.state = RequestState.APPROVED
                record.auto_by_grant = True
                record.expires_at = now + self._approval_ttl
                grant.uses += 1
            else:
                self._record("submitted", record, rule=record.rule)
            self._records[action_id] = record
            self._next += 1
            return Ticket(_ticket_status(record), action_id)

    def consume(self, action_id, context, action):
        """True đúng một lần cho một yêu cầu đã duyệt, còn hạn, khớp agent, task và hash của action."""
        with self._lock:
            self._sweep(self._clock())
            record = self._records.get(action_id) if isinstance(action_id, str) else None
            if record is None or record.state is not RequestState.APPROVED:
                return False
            try:
                digest = args_hash(action.action, action.args)
            except ApprovalError:
                digest = None
            if digest != record.args_hash or (context.agent_id, context.task_id) != (record.agent_id, record.task_id):
                self._alert("approval_mismatch", record.agent_id, record.task_id, action_id=action_id)
                return False
            try:
                self._record("consumed", record)
            except ApprovalError:
                return False
            record.state = RequestState.USED
            return True

    def pending(self):
        with self._lock:
            self._sweep(self._clock())
            return [_snapshot(r) for r in self._records.values() if r.state is RequestState.PENDING]

    def get(self, action_id):
        with self._lock:
            self._sweep(self._clock())
            record = self._records.get(action_id) if isinstance(action_id, str) else None
            return None if record is None else _snapshot(record)

    def task_tainted(self, task_id):
        """Task nhận dữ liệu không đáng tin: thu hồi grant ngay, không cấp grant mới. Trả về số grant bị thu hồi."""
        with self._lock:
            if task_id in self._tainted_tasks:
                return 0
            self._tainted_tasks.add(task_id)
            revoked = [key for key in self._grants if key[1] == task_id]
            for key in revoked:
                del self._grants[key]
            self._try_log("approval", {"event": "grants_revoked", "task_id": task_id, "count": len(revoked)})
            return len(revoked)

    def is_task_killed(self, task_id):
        with self._lock:
            return task_id in self._killed_tasks

    def task_killed(self, task_id):
        """Hủy yêu cầu mở và thu hồi grant của mọi agent trong task."""
        with self._lock:
            if task_id in self._killed_tasks:
                return {"cancelled": 0, "grants": 0}
            self._killed_tasks.add(task_id)
            self._sweep(self._clock())
            cancelled = 0
            for record in self._records.values():
                if record.task_id == task_id and record.state in _OPEN:
                    record.state = RequestState.CANCELLED
                    cancelled += 1
            revoked = [key for key in self._grants if key[1] == task_id]
            for key in revoked:
                del self._grants[key]
            summary = {"cancelled": cancelled, "grants": len(revoked)}
            self._try_log("approval", {"event": "task_killed", "task_id": task_id, **summary})
            return summary

    def agent_killed(self, agent_id):
        """Agent bị kill: thu hồi grant, hủy mọi yêu cầu đang chờ hoặc đã duyệt chưa dùng."""
        with self._lock:
            self._killed.add(agent_id)
            cancelled = 0
            for record in self._records.values():
                if record.agent_id == agent_id and record.state in _OPEN:
                    record.state = RequestState.CANCELLED
                    cancelled += 1
            revoked = [key for key in self._grants if key[0] == agent_id]
            for key in revoked:
                del self._grants[key]
            self._try_log("approval", {"event": "agent_killed", "agent_id": agent_id, "cancelled": cancelled, "grants": len(revoked)})
            return {"cancelled": cancelled, "grants": len(revoked)}

    def question_over(self, agent_id, task_id, question):
        """Chủ dự án đã hỏi sang câu `question`: đóng các yêu cầu đọc còn chờ của câu trước, kẻo chúng giữ agent lại. Các yêu cầu khác vẫn chờ."""
        with self._lock:
            for record in self._records.values():
                if record.state is RequestState.PENDING and record.question is not None and record.question[:2] == (agent_id, task_id) and record.question[2] < question:
                    record.state = RequestState.CANCELLED
                    self._try_log("approval", _event("question_over", record))

    # ---------- nội bộ (luôn gọi khi đã giữ khóa) ----------

    def _open_request(self, action_id, by, now):
        if not isinstance(by, str) or not by.strip():
            raise ApprovalError("bad_approver", "approver must be a non-empty string")
        self._sweep(now)
        record = self._records.get(action_id) if isinstance(action_id, str) else None
        if record is None:
            raise ApprovalError("unknown_request", "no such request")
        if record.state is RequestState.EXPIRED:
            raise ApprovalError("expired", "the request has expired")
        if record.state is not RequestState.PENDING:
            raise ApprovalError("bad_state", "the request is not pending")
        return record

    def _same_question(self, record):
        """Các yêu cầu đọc tệp khác còn chờ của cùng câu hỏi."""
        return [other for other in self._records.values() if other.state is RequestState.PENDING and other.question == record.question]

    def _allow_by(self, answer, record, now):
        self._record("auto_approved", record, by=answer.by, same_question_as=answer.action_id)
        record.state = RequestState.APPROVED
        record.approved_by = answer.by
        record.expires_at = now + self._approval_ttl

    def _finish_denied(self, record, by, now):
        record.state = RequestState.DENIED
        if record.question is None:
            self._start_cooldown(record, now)
            return
        # Không dùng thời gian chờ: hết câu này thì câu sau được xin lại ngay, còn trong câu này thì không hỏi nữa.
        self._answers[record.question] = _Answer(record, False, by, now + self._grant_ttl)
        for other in self._same_question(record):
            other.state = RequestState.DENIED
            self._try_log("approval", _event("denied", other, by=by, pause=False, same_question_as=record.action_id))

    def _start_cooldown(self, record, since):
        # cooldown = 0 nghĩa là tắt: mục này bị _sweep xóa ngay ở lần gọi kế tiếp.
        self._cooldowns[(record.agent_id, record.task_id, record.args_hash)] = since + self._cooldown

    def _sweep(self, now):
        for record in self._records.values():
            if record.state in _OPEN and now >= record.expires_at:
                record.state = RequestState.EXPIRED
                # Cooldown tính từ lúc hết hạn thật, không phải lúc có người gọi quét dọn.
                if record.question is None:
                    self._start_cooldown(record, record.expires_at)
                elif record.question not in self._answers:
                    # Không ai trả lời thì coi như không cho, tới hết câu hỏi.
                    self._answers[record.question] = _Answer(record, False, None, record.expires_at + self._grant_ttl)
                self._try_log("approval", _event("expired", record))
        for key in [k for k, until in self._cooldowns.items() if now >= until]:
            del self._cooldowns[key]
        for key in [k for k, grant in self._grants.items() if now >= grant.expires_at]:
            del self._grants[key]
        for key in [k for k, answer in self._answers.items() if now >= answer.expires_at]:
            del self._answers[key]

    def _scope(self, action, args):
        """Phạm vi mà một grant có thể bao phủ, hoặc None nếu yêu cầu không đủ hẹp.

        Chỉ hai action có phần còn lại đủ hẹp: `fs.delete` (file con trực tiếp của một thư mục)
        và `net.fetch` (một host). shell.run, pkg.install, git.commit có tham số tùy ý nên
        luôn duyệt từng lần: chúng không bao giờ có phạm vi.
        """
        try:
            if action == "fs.delete":
                resolved = resolve_path(self._root, args["path"])
                if not resolved.absolute.is_file():
                    return None
                return posixpath.dirname(resolved.relative) or "."
            if action == "net.fetch":
                return parse_fetch_url(args["url"])
        except (NormalizeError, KeyError, TypeError):
            return None
        return None

    def _matching_grant(self, context, action, args):
        if context.tainted:
            return None
        scope = self._scope(action, args)
        if scope is None:
            return None
        key = (context.agent_id, context.task_id, action, scope)
        grant = self._grants.get(key)
        # Grant hết hạn đã bị _sweep xóa ở đầu submit nên ở đây không cần kiểm tra hạn lần nữa.
        if grant is None or grant.uses >= grant.max_uses:
            return None
        return key

    def _refuse(self, reason, alert, agent, task):
        self._alert(alert, agent, task)
        return Ticket(TicketStatus.REFUSED, None, reason)

    def _alert(self, reason, agent, task, **fields):
        self._try_log("alert", {"reason": reason, "agent_id": agent, "task_id": task, **fields})

    def _record(self, event, record, **extra):
        try:
            self._log.append("approval", _event(event, record, **extra))
        except (AuditLogError, OSError):
            raise ApprovalError("log_failed", "the audit log could not be written") from None

    def _try_log(self, type_, data):
        try:
            self._log.append(type_, data)
        except (AuditLogError, OSError):
            pass

def _event(event, record, **extra):
    return {
        "event": event, "action_id": record.action_id, "agent_id": record.agent_id,
        "task_id": record.task_id, "action": record.action, "args_hash": record.args_hash, **extra,
    }

def _text_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def _ticket_status(record):
    return TicketStatus.PENDING if record.state is RequestState.PENDING else TicketStatus.APPROVED

def _snapshot(record):
    return Request(
        action_id=record.action_id, agent_id=record.agent_id, task_id=record.task_id,
        action=record.action, args=copy.deepcopy(record.args), args_hash=record.args_hash,
        rule=record.rule, state=record.state, created_at=record.created_at,
        expires_at=record.expires_at, approved_by=record.approved_by, auto_by_grant=record.auto_by_grant,
        for_question=record.question is not None,
    )
