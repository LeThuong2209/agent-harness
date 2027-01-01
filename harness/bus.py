import copy
import hashlib
import json
import math
import re
import threading
import time
from collections import Counter, deque
from harness.adapter import CHANGES, MAX_OUTPUTS, REFUSED_REPLIES, AgentAdapter, AgentContext
from harness.approvals import RequestState
from harness.auditlog import AuditLogError
from harness.gateway import GatewayError, Status, ToolResult
from harness.policy_engine import AgentStatus, EngineContext
from harness.roles import Role, can_send
from harness.schema import (
    MAX_BODY_CHARS,
    AgentAction,
    Message,
    MessageType,
    SchemaError,
    TrustLevel,
    parse_agent_output,
)

HUMAN_ID = "human"
# Người gửi tin kết quả của Gateway; agent không đăng ký được id này và không gửi tin tới nó được.
HARNESS_ID = "harness"
# Từ khóa của lệnh `pause all` / `resume all`: không phải id agent, nên không đăng ký được.
ALL_ID = "all"
_UNLOGGABLE = (AuditLogError, RecursionError)
# Lỗi liên quan tới log: không ghi được log thì cũng không ghi được alert về chính lỗi đó, nên dừng hẳn.
_FATAL_GATEWAY_CODES = frozenset({"log_failed", "effect_unlogged"})
LOG_BODY_MAX = 4000
_GATEWAY_METHODS = ("execute", "task_tainted", "agent_killed", "task_killed")
# Yêu cầu còn hiệu lực: đang chờ duyệt, hoặc đã duyệt mà chưa chạy.
_LIVE_REQUESTS = (RequestState.PENDING, RequestState.APPROVED)
# Lý do một task bị dừng: hết hop (`resume_task` gỡ) hoặc hết ngân sách tool (`raise_tool_budget` gỡ).
_HOP, _TOOL = "hop", "tool"
# Hết thời gian của task (#3): `extend_task` gỡ.
_TIME = "time"
# Trần cứng của tổng thời gian một task, tính cả các lần gia hạn (giây).
MAX_TASK_SECONDS = 86400
# Hết số lần gọi agent của task (Giai đoạn 4, bước 4B): `raise_task_calls` gỡ.
_CALLS = "calls"
# Trần cứng của tổng số lần gọi một task, tính cả các lần nới.
MAX_TASK_CALLS = 100_000
# Hết số token của task (3.60): `raise_task_tokens` gỡ.
_TOKENS = "tokens"
# Trần cứng của tổng số token một task, tính cả các lần nới.
MAX_TASK_TOKENS = 100_000_000
MAX_TASK_HOPS = 100
# Action Lead dùng để kết thúc task (Giai đoạn 4, bước 4A); role khác gửi thì chỉ được ghi lại.
_FINISH = "task.report"
# Task đã có báo cáo cuối, chờ chủ dự án; hoặc đã được chủ dự án đóng.
_REPORTED, _DONE = "awaiting_merge", "done"
_REFUSED_NOTE = (f"Nothing in your last reply was done. Reply again: one JSON object in the required format, with at most {MAX_OUTPUTS} items. "
                 "Send the rest in a later turn.")
_NOT_SENT = json.dumps({"status": "not_sent", "note": "The messages in your last reply were not sent: a change in it did not work, is not finished, "
                        "or no agent could receive them. Send your report again when the work is done."}, sort_keys=True, separators=(",", ":"))
# Đi cùng `messages`: số thứ tự, từ 1, của các tin chưa gửi trong số các tin của câu trả lời.
_SOME_NOT_SENT = ("Of the messages in your last reply, only those with these numbers (the first message is 1) were not sent: a change did not work, is not "
                  "finished, or no agent could receive them. The other messages arrived: do not send them again.")
_RECORDED_NOTE = "Recorded only: not delivered. Messages between agents go through kind: message."

def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)

class BusError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail

def _dump(body):
    return json.dumps(body, ensure_ascii=False, separators=(",", ":"), sort_keys=True)

def _changes_body(shown):
    """Thay đổi của bản nháp cho Verifier (`gateway.Shown`), vừa trần của một tin; diff không vừa thì chỉ liệt kê tệp."""
    body = {"status": "changes", "data": shown.text, "not_shown": shown.hidden}
    if shown.text is not None and len(_dump(body)) <= MAX_BODY_CHARS:
        return _dump(body)
    files = list(shown.titles)
    while True:
        text = _dump({**body, "data": None, "files": files, "files_left_out": len(shown.titles) - len(files)})
        if len(text) <= MAX_BODY_CHARS:
            return text
        files = files[:len(files) // 2]

def _finishes(outputs):
    """Câu trả lời chỉ gồm thao tác đổi tệp và tin nhắn, có đủ cả hai: agent coi như xong việc nếu mọi thao tác đều chạy được."""
    kinds = [raw.get("kind") if isinstance(raw, dict) else None for raw in outputs]
    changes = [raw for raw, kind in zip(outputs, kinds) if kind == "action"]
    return 0 < len(changes) < len(outputs) == len(changes) + kinds.count("message") and all(raw.get("action") in CHANGES for raw in changes)

_META_KEYS = frozenset({"offset", "total_chars", "sha256"})
# Trang web dài: một khúc còn phần sau, hoặc chỉ vài đoạn được chọn.
_PIECE_KEYS = _META_KEYS | {"next_offset"}
_EXCERPT_KEYS = frozenset({"total_chars", "sha256", "excerpts"})
# `fs.search`: số tệp đã tìm.
_SEARCH_KEYS = frozenset({"excerpts", "files"})
_HEX64 = re.compile(r"[0-9a-f]{64}")

def _is_count(value):
    return type(value) is int and value >= 0

def _meta_valid(result):
    """`meta` của `fs.read` (bước H): đúng ba khóa, kiểu đúng, và `data` là phần từ `offset` đến hết tệp.

    Đọc theo từ cần tìm thì còn hai dạng: có `next_offset` thì `data` dừng đúng ở đó, trước khi hết trang; có `excerpts` thì `data` là các đoạn được chọn."""
    meta = result.meta
    if meta is None:
        return True
    if not isinstance(meta, dict) or set(meta) not in (_META_KEYS, _PIECE_KEYS, _EXCERPT_KEYS, _SEARCH_KEYS) or result.status is not Status.EXECUTED:
        return False
    if set(meta) == _SEARCH_KEYS:
        return meta["excerpts"] is True and _is_count(meta["files"]) and isinstance(result.data, str)
    total, digest = meta["total_chars"], meta["sha256"]
    if not (_is_count(total) and isinstance(digest, str) and _HEX64.fullmatch(digest) and isinstance(result.data, str)):
        return False
    if "excerpts" in meta:
        return meta["excerpts"] is True
    if not _is_count(meta["offset"]):
        return False
    end = meta["offset"] + len(result.data)
    if "next_offset" in meta:
        return _is_count(meta["next_offset"]) and meta["offset"] < end == meta["next_offset"] < total
    return end == total

def _result_body(result, path=None):
    """JSON cố định, tối đa MAX_BODY_CHARS ký tự (tính cả phần escape); cắt phần đầu của `data` nếu quá dài.

    Kết quả `fs.read` có `meta`: thêm `offset`, `total_chars`, `sha256` và `next_offset` (phần thực sự giao được; `None` khi hết tệp).
    Các đoạn chọn từ một trang dài thì không có vị trí, chỉ có `excerpts`.
    `path`: tệp mà agent không tự xin đọc, nên phải nói là tệp nào.
    """
    body = {
        "action_id": result.action_id, "data": result.data, "error": result.error,
        "note": _RECORDED_NOTE if result.status is Status.RECORDED else None,
        "rule": None if result.rule is None else result.rule.value,
        "status": result.status.value, "truncated": False,
    }
    if result.detail is not None:
        body["detail"] = result.detail
    if path is not None:
        body["path"] = path
    start = None
    if result.meta is not None:
        start = result.meta.get("offset")
        body.update(result.meta if start is None else {"next_offset": None, **result.meta})
    text = _dump(body)
    if len(text) <= MAX_BODY_CHARS or not isinstance(result.data, str):
        return text
    body["truncated"] = True
    data = result.data
    # Độ dài JSON tăng theo độ dài tiền tố (escape làm một ký tự thành 2 đến 6): tìm tiền tố dài nhất còn vừa.
    low, high = 0, min(len(data) - 1, MAX_BODY_CHARS)
    while low < high:
        mid = (low + high + 1) // 2
        body["data"] = data[:mid]
        if start is not None:
            body["next_offset"] = start + mid
        if len(_dump(body)) <= MAX_BODY_CHARS:
            low = mid
        else:
            high = mid - 1
    body["data"] = data[:low]
    if start is not None:
        body["next_offset"] = start + low
    return _dump(body)

class TurnCancels:
    """Event của từng lượt đang chạy, để luồng đọc stdin hủy được lượt (lần gọi model và `shell.run`) từ luồng khác.

    Mọi hàm an toàn đa luồng (một khóa). `cancel_*` đặt các Event đang sống khớp rồi trả số Event vừa đặt; chúng còn ghi
    một **dấu chờ** cho lệnh đó, để lượt bắt đầu sau (`begin`) nhận Event đã đặt sẵn: lệnh `urgent` đã thấy nhưng luồng chính
    chưa xử lý. Luồng chính gọi `settled` khi đã xử lý chính lệnh đó; dấu không bao giờ vĩnh viễn.
    """
    _KEYS = {"kill": "agent", "killtask": "task", "quit": "all"}

    def __init__(self):
        self._lock = threading.Lock()
        self._live = {}
        self._marks = Counter()

    def begin(self, agent_id, task_id):
        event = threading.Event()
        with self._lock:
            if self._marks[("all", None)] or self._marks[("agent", agent_id)] or self._marks[("task", task_id)]:
                event.set()
            self._live[event] = (agent_id, task_id)
        return event

    def end(self, event):
        with self._lock:
            self._live.pop(event, None)

    def cancel_task(self, task_id):
        return self._cancel(("task", task_id), lambda agent, task: task == task_id)

    def cancel_agent(self, agent_id):
        return self._cancel(("agent", agent_id), lambda agent, task: agent == agent_id)

    def cancel_all(self):
        return self._cancel(("all", None), lambda agent, task: True)

    def settled(self, name, target=None):
        kind = self._KEYS.get(name)
        if kind is None:
            return
        key = (kind, None if kind == "all" else target)
        with self._lock:
            if self._marks[key] > 1:
                self._marks[key] -= 1
            else:
                self._marks.pop(key, None)

    def _cancel(self, key, matches):
        hit = 0
        with self._lock:
            self._marks[key] += 1
            for event, (agent_id, task_id) in self._live.items():
                if matches(agent_id, task_id) and not event.is_set():
                    event.set()
                    hit += 1
        return hit

class _Turn:
    """Một lượt: Event (hoặc None), bộ hẹn giờ của trần thời gian và mốc bắt đầu."""
    def __init__(self, event, timer, start):
        self.event = event
        self.timer = timer
        self.start = start
        self.reported = False

    def cancelled(self):
        return self.event is not None and self.event.is_set()

def _valid_seconds(value):
    return _is_int(value) and 1 <= value <= MAX_TASK_SECONDS

def _valid_calls(value):
    return _is_int(value) and 1 <= value <= MAX_TASK_CALLS

def _valid_tokens(value):
    return _is_int(value) and 1 <= value <= MAX_TASK_TOKENS

class _Registered:
    def __init__(self, role, adapter):
        self.role = role
        self.adapter = adapter

class _Waiting:
    """Một action đang chờ chủ dự án duyệt: giữ tin gốc để kết quả muộn mang hop gốc cộng 1."""
    def __init__(self, agent_id, task_id, action, parent):
        self.agent_id = agent_id
        self.task_id = task_id
        self.action = action
        self.parent = parent

class Bus:
    def __init__(self, log, max_queue=1000, max_hop=10, gateway=None, log_content=False,
                 task_time_limit=None, clock=time.monotonic, turns=None):
        if not _is_int(max_queue) or max_queue < 1:
            raise BusError("bad_config", "max_queue must be an integer >= 1")
        if not _is_int(max_hop) or max_hop < 0:
            raise BusError("bad_config", "max_hop must be an integer >= 0")
        if not isinstance(log_content, bool):
            raise BusError("bad_config", "log_content must be a boolean")
        if gateway is not None and not all(callable(getattr(gateway, name, None)) for name in _GATEWAY_METHODS):
            raise BusError("bad_config", "gateway must provide execute, task_tainted, agent_killed and task_killed")
        if task_time_limit is not None and not _valid_seconds(task_time_limit):
            raise BusError("bad_config", "task_time_limit must be None or an integer from 1 to 86400")
        if not callable(clock):
            raise BusError("bad_config", "clock must be callable")
        if turns is not None and not isinstance(turns, TurnCancels):
            raise BusError("bad_config", "turns must be a TurnCancels")
        self._log = log
        self._gateway = gateway
        self._max_queue = max_queue
        self._max_hop = max_hop
        self._log_content = log_content
        self._agents = {}
        self._queue = deque()
        self._held = []
        self._history = []
        self._untrusted_ids = set()
        self._tainted_tasks = set()
        self._tasks = set()
        self._hop_limits = {}
        self._pause_reasons = {}
        self._waiting = {}
        # (agent, task) -> chủ dự án đang hỏi agent đó câu thứ mấy: tăng khi họ nhắn, và khi agent đã trả lời họ.
        self._questions = {}
        self._new_approvals = []
        self._paused_agents = set()
        self._all_paused = False
        self._killed_agents = set()
        self._killed_tasks = set()
        self._ended = {}
        self._reports = []
        self._task_time_limit = task_time_limit
        self._clock = clock
        self._turns = turns
        self._time_limits = {}
        self._time_used = {}
        self._call_limits = {}
        self._calls_used = Counter()
        self._call_stops = []
        self._token_limits = {}
        self._tokens_used = Counter()
        self._hop_stops = []
        # Task đã dừng mà chưa báo, theo thứ tự dừng; giữ tới khi báo được (xem `_take_stops`).
        self._time_stops = {}
        self._tool_stops = {}
        self._token_stops = {}
        # (agent, task) đã được báo là câu trả lời bị bỏ và chưa trả lời đúng lần nào từ đó.
        self._refused = set()
        self._refused_again = []
        # (agent, task) mà chủ dự án đã nhắn: chỉ ở đó agent mới nhắn lại được cho họ (3.97).
        self._owner_talks = set()
        self._replies = []
        # Task đã có câu trả lời cho lời gần nhất của chủ dự án; hết việc thì chờ họ thay vì mãi `running`.
        self._answered = set()
        self._turn = None
        # Kết quả của các thao tác trong một câu trả lời kết thúc việc (`_finish_work`); `None` thì gửi thẳng cho agent.
        self._collected = None

    @property
    def pending(self):
        return len(self._queue)

    @property
    def held(self):
        return len(self._held)

    def task_state(self, task_id):
        if task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
        if task_id in self._killed_tasks:
            return "killed"
        if task_id in self._ended:
            return self._ended[task_id]
        if _TIME in self._pause_reasons.get(task_id, ()):
            return "paused_time"
        if task_id in self._pause_reasons:
            return "paused_budget"
        if any(entry.task_id == task_id and self._request_state(action_id) in _LIVE_REQUESTS
               for action_id, entry in self._waiting.items()):
            return "waiting_approval"
        return "running"

    def pause_reasons(self, task_id):
        """Các lý do task đang bị dừng (`calls`, `hop`, `time`, `tokens`, `tool`), đã sắp xếp; rỗng nếu không dừng. Chỉ đọc."""
        return tuple(sorted(self._pause_reasons.get(task_id, ())))

    def pending_approvals(self):
        """Id các yêu cầu đang chờ duyệt, đã sắp xếp. Chỉ đọc."""
        return sorted(action_id for action_id in self._waiting if self._request_state(action_id) in _LIVE_REQUESTS)

    @property
    def history(self):
        return tuple(self._history)

    def register(self, agent_id, role, adapter):
        if not (isinstance(agent_id, str) and agent_id.strip()):
            raise BusError("bad_agent", f"agent_id must be a non-empty string, got {type(agent_id).__name__}")
        if agent_id in (HUMAN_ID, HARNESS_ID, ALL_ID):
            raise BusError("bad_agent", "agent_id is reserved")
        if not isinstance(role, Role):
            raise BusError("bad_agent", f"role must be a Role, got {type(role).__name__}")
        if not isinstance(adapter, AgentAdapter):
            raise BusError("bad_agent", f"adapter must be an AgentAdapter, got {type(adapter).__name__}")
        if agent_id in self._agents:
            raise BusError("duplicate_agent", "agent_id is already registered")
        self._agents[agent_id] = _Registered(role, adapter)

    def post_human(self, to, body, task_id, type_=MessageType.TASK, refs=None):
        if not (isinstance(task_id, str) and task_id.strip()):
            raise BusError("bad_message", f"task_id must be a non-empty string, got {type(task_id).__name__}")
        raw = {
            "kind": "message",
            "to": to,
            "type": type_.value if isinstance(type_, MessageType) else type_,
            "body": body,
        }
        if refs is not None:
            raw["refs"] = refs
        item, _ = parse_agent_output(raw)
        if item.to not in self._agents:
            raise BusError("unknown_recipient", "recipient is not registered")
        if item.to in self._killed_agents:
            raise BusError("agent_killed", "recipient was killed")
        if task_id in self._killed_tasks:
            raise BusError("task_killed", "task was killed")
        if self._is_full():
            raise BusError("queue_full", "message queue is full")
        message = Message(
            id=self._next_id(), from_=HUMAN_ID, to=item.to, type=item.type,
            trust=TrustLevel.HUMAN, body=item.body, refs=item.refs,
            task_id=task_id, hop=0,
        )
        self._log.append("message", self._message_data(message))
        self._tasks.add(task_id)
        self._accept(message)
        self._owner_talks.add((item.to, task_id))
        self._next_question(item.to, task_id)
        if any((entry.agent_id, entry.task_id) == (item.to, task_id) for entry in self._waiting.values()):
            self._gateway.question_over(item.to, task_id, self._questions[(item.to, task_id)])
        self._answered.discard(task_id)
        if self._ended.pop(task_id, None) is not None:
            self._log.append("control", {"command": "reopen_task", "task_id": task_id})

    def run(self, max_steps=1000):
        steps = self._drain(max_steps)
        if self._queue:
            self._alert("max_steps_reached", steps=steps)
        return steps

    def step(self):
        """Giao đúng một tin, hoặc một nhóm tin kết quả gom chung (bỏ qua tin đang bị giữ); trả về 0 hoặc 1. Không ghi `max_steps_reached`:
        người gọi (console) chủ động đi từng bước để xen lệnh của chủ dự án vào giữa."""
        return self._drain(1)

    def _drain(self, max_steps):
        self._sweep_approvals()
        steps = 0
        while self._queue and steps < max_steps:
            message = self._queue.popleft()
            if self._blocked(message):
                self._held.append(message)
                continue
            if self._out_of_calls(message.task_id):
                self._held.append(message)
                self._stop_for_calls(message.task_id)
                continue
            if self._out_of_tokens(message.task_id):
                self._held.append(message)
                self._stop_for_tokens(message.task_id)
                continue
            steps += 1
            messages = [message, *self._take_results(message)]
            try:
                # Phần đi kèm không quay lại hàng đợi khi lỗi: lần giao sau tự lấy bản mới.
                self._deliver([*messages, *self._extras_for(message)])
            except GatewayError:
                # Chỉ lỗi log của Gateway lọt tới đây: giữ tin lại đầu hàng đợi, không để mất.
                self._queue.extendleft(reversed(messages))
                raise
        return steps

    def _extras_for(self, message):
        """Tin harness đi cùng việc mà agent khác giao: diff cho Verifier, tệp được nêu tên cho Coder; rỗng nếu không có gì hoặc agent không nhận gom."""
        entry = self._agents[message.to]
        limit = getattr(entry.adapter, "batch_chars", 0)
        collect = {Role.VERIFIER: self._changes_of, Role.CODER: self._files_of}.get(entry.role)
        if collect is None or message.from_ in (HUMAN_ID, HARNESS_ID) or not _is_int(limit) or limit < 1:
            return []
        fields = {"agent": message.to, "task_id": message.task_id}
        try:
            bodies, taints = collect(message)
        except Exception as exc:
            if isinstance(exc, GatewayError) and exc.code in _FATAL_GATEWAY_CODES:
                raise
            self._alert("gateway_error", **fields, error_type=type(exc).__name__)
            return []
        if not bodies or len(message.body) + sum(map(len, bodies)) > limit:
            return []
        extras = []
        for body in bodies:
            extra = Message(id=self._next_id(), from_=HARNESS_ID, to=message.to, type=MessageType.RESULT, trust=TrustLevel.UNTRUSTED_DATA,
                            body=body, refs=(), task_id=message.task_id, hop=message.hop)
            try:
                self._log.append("message", self._harness_message_data(extra))
            except _UNLOGGABLE:
                self._alert("unloggable_output", **fields)
                return []
            self._history.append(extra)
            extras.append(extra)
        if taints:
            self._untrusted_ids.update(extra.id for extra in extras)
            self._taint_task(message.task_id, extras[0].id)
        return extras

    def _changes_of(self, message):
        """(nội dung các tin, có taint không) mang thay đổi của bản nháp."""
        show = getattr(self._gateway, "diff_for", None)
        shown = show(self._agents[message.to].role, message.task_id) if callable(show) else None
        if shown is None:
            return [], False
        body = _changes_body(shown)
        return [body], shown.taints and json.loads(body)["data"] is not None

    def _files_of(self, message):
        """(nội dung các tin, có taint không) mang các tệp mà `message` nêu tên; tệp nào không vừa một tin thì không gửi tệp nào."""
        read = getattr(self._gateway, "named_files", None)
        found = read(self._engine_context(message.to, message.task_id), message.body) if callable(read) else ()
        if not all(isinstance(result, ToolResult) and result.meta is not None and _meta_valid(result) for _, result in found):
            raise GatewayError("bad_result", "the gateway returned something that is not the result of a reading")
        bodies = [_result_body(result, path) for path, result in found]
        if any(json.loads(body)["truncated"] for body in bodies):
            return [], False
        return bodies, any(result.taints is True for _, result in found)

    def _take_results(self, first):
        """Lấy khỏi hàng đợi các tin kết quả đi chung được với `first`: cùng agent, cùng task, vừa trần của adapter.

        Dừng ở tin đầu tiên của agent này mà không gom được, nên agent luôn nhận tin theo đúng thứ tự.
        """
        limit = getattr(self._agents[first.to].adapter, "batch_chars", 0)
        if not _is_int(limit) or limit < 1 or not self._is_result(first):
            return []
        taken, size = [], len(first.body)
        for message in self._queue:
            if message.to != first.to:
                continue
            size += len(message.body)
            if not self._is_result(message) or message.task_id != first.task_id or size > limit:
                break
            taken.append(message)
        if taken:
            chosen = {message.id for message in taken}
            self._queue = deque(message for message in self._queue if message.id not in chosen)
        return taken

    @staticmethod
    def _is_result(message):
        return message.from_ == HARNESS_ID and message.type is MessageType.RESULT

    # ---------- lệnh điều khiển của chủ dự án ----------
    # Agent không có đường nào gọi các hàm này: bus chỉ gọi adapter.receive.

    def pause(self, agent_id):
        if agent_id == ALL_ID:
            # Cờ riêng, không đụng tới `_paused_agents`: `resume all` giữ nguyên pause riêng từng agent.
            if self._all_paused:
                raise BusError("bad_state", "everything is already paused")
            self._all_paused = True
            self._log.append("control", {"command": "pause_all"})
            return
        self._require_live_agent(agent_id)
        if agent_id in self._paused_agents:
            raise BusError("bad_state", "agent is already paused")
        self._paused_agents.add(agent_id)
        self._log.append("control", {"command": "pause", "agent": agent_id})

    def resume(self, agent_id):
        if agent_id == ALL_ID:
            if not self._all_paused:
                raise BusError("bad_state", "everything is not paused")
            self._all_paused = False
            self._log.append("control", {"command": "resume_all"})
            self._release()
            return
        self._require_live_agent(agent_id)
        if agent_id not in self._paused_agents:
            raise BusError("bad_state", "agent is not paused")
        self._paused_agents.discard(agent_id)
        self._log.append("control", {"command": "resume", "agent": agent_id})
        self._release()

    def kill(self, agent_id):
        self._require_live_agent(agent_id)
        self._paused_agents.discard(agent_id)
        self._killed_agents.add(agent_id)
        before = len(self._queue) + len(self._held)
        self._queue = deque(m for m in self._queue if m.to != agent_id)
        self._held = [m for m in self._held if m.to != agent_id]
        dropped = before - len(self._queue) - len(self._held)
        self._log.append("control", {"command": "kill", "agent": agent_id, "dropped": dropped})
        for action_id in [a for a, entry in self._waiting.items() if entry.agent_id == agent_id]:
            del self._waiting[action_id]
        if self._gateway is not None:
            self._gateway.agent_killed(agent_id)

    def kill_task(self, task_id):
        """Hủy hẳn một task (trạng thái cuối): bỏ tin của task, xóa yêu cầu chờ duyệt, báo Gateway. Agent không bị kill."""
        if not isinstance(task_id, str) or task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
        if task_id in self._killed_tasks:
            raise BusError("bad_state", "task was already killed")
        # Đánh dấu và thu hồi trước, ghi log sau: log lỗi (hoặc Gateway lỗi) thì task vẫn đã bị hủy và vé không còn duyệt được.
        self._killed_tasks.add(task_id)
        dropped = self._drop_messages(task_id)
        try:
            for action_id in [a for a, entry in self._waiting.items() if entry.task_id == task_id]:
                del self._waiting[action_id]
            if self._gateway is not None:
                self._gateway.task_killed(task_id)
        finally:
            self._log.append("control", {"command": "kill_task", "task_id": task_id, "dropped": dropped})

    def resume_task(self, task_id, extra_hops):
        if task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
        if task_id in self._killed_tasks:
            raise BusError("task_killed", "task was killed")
        if not self._paused_for(task_id, _HOP):
            raise BusError("bad_state", "task is not paused for hops")
        if not _is_int(extra_hops) or extra_hops < 1:
            raise BusError("bad_extra_hops", "extra_hops must be an integer >= 1")
        new_limit = self._hop_limit(task_id) + extra_hops
        self._hop_limits[task_id] = new_limit
        self._unpause_task(task_id, _HOP)
        self._log.append("control", {
            "command": "resume_task", "task_id": task_id,
            "extra_hops": extra_hops, "new_limit": new_limit,
        })
        self._release()

    def set_task_hop_limit(self, task_id, hops):
        """Đặt trần hop riêng cho một task thay cho `max_hop` chung; `resume_task` cộng thêm vào trần này."""
        if task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
        if task_id in self._killed_tasks:
            raise BusError("task_killed", "task was killed")
        if not _is_int(hops) or not 1 <= hops <= MAX_TASK_HOPS:
            raise BusError("bad_config", "hops must be an integer from 1 to 100")
        if self._paused_for(task_id, _HOP):
            # Đặt lại ở đây sẽ đổi trần mà không thả tin: chỉ `resume_task` mới cho task chạy tiếp.
            raise BusError("bad_state", "task is paused for hops")
        self._hop_limits[task_id] = hops
        self._log.append("control", {"command": "set_task_hop_limit", "task_id": task_id, "hops": hops})

    def raise_tool_budget(self, role, task_id, extra, by):
        """Nới ngân sách lời gọi tool của (role, task) rồi gỡ lý do dừng `tool`. Trả về tổng đã nới."""
        if task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
        if task_id in self._killed_tasks:
            raise BusError("task_killed", "task was killed")
        if not self._paused_for(task_id, _TOOL):
            raise BusError("bad_state", "task is not paused for tool calls")
        total = self._gateway.raise_budget(role, task_id, extra, by)
        self._unpause_task(task_id, _TOOL)
        self._log.append("control", {
            "command": "raise_tool_budget", "task_id": task_id,
            "role": role.value, "extra": extra, "by": by,
        })
        self._release()
        return total

    def set_task_time_limit(self, task_id, seconds):
        """Đặt trần thời gian riêng cho một task (thay mặc định). Thời gian chỉ tính từ các lượt sau khi trần có hiệu lực."""
        if task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
        if task_id in self._killed_tasks:
            raise BusError("task_killed", "task was killed")
        if not _valid_seconds(seconds):
            raise BusError("bad_config", "seconds must be an integer from 1 to 86400")
        self._time_limits[task_id] = seconds
        self._log.append("control", {"command": "set_task_time_limit", "task_id": task_id, "seconds": seconds})
        self._check_time(task_id)

    def extend_task(self, task_id, seconds, by):
        """Chủ dự án gia hạn một task đã hết giờ rồi gỡ lý do dừng `time`. Trả về tổng trần mới (tính cả các lần trước)."""
        if by != HUMAN_ID:
            raise BusError("bad_approver", "only the project owner may extend a task")
        if task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
        if task_id in self._killed_tasks:
            raise BusError("task_killed", "task was killed")
        if not _is_int(seconds) or seconds < 1:
            raise BusError("bad_extra", "seconds must be an integer >= 1")
        if not self._paused_for(task_id, _TIME):
            raise BusError("bad_state", "task is not paused for time")
        total = self._limit_of(task_id) + seconds
        if total > MAX_TASK_SECONDS:
            raise BusError("bad_config", "the total time of a task cannot exceed 86400 seconds")
        self._time_limits[task_id] = total
        # Thời gian đã dùng có thể vượt trần mới (lượt bị hủy còn tốn thời gian dọn): khi đó task vẫn dừng, chờ gia hạn tiếp.
        if self._time_used.get(task_id, 0.0) < total:
            self._unpause_task(task_id, _TIME)
        else:
            self._time_stops[task_id] = None
        self._log.append("control", {
            "command": "extend", "task_id": task_id, "seconds": seconds, "total": total, "by": by,
        })
        self._release()
        return total

    def set_task_call_limit(self, task_id, calls):
        """Đặt trần tổng số lần gọi agent của một task, tính cả các lần đã gọi."""
        if task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
        if task_id in self._killed_tasks:
            raise BusError("task_killed", "task was killed")
        if not _valid_calls(calls):
            raise BusError("bad_config", "calls must be an integer from 1 to 100000")
        if self._paused_for(task_id, _CALLS):
            # Đặt lại ở đây sẽ đổi trần mà không thả tin: chỉ `raise_task_calls` mới cho task chạy tiếp.
            raise BusError("bad_state", "task is paused for calls")
        self._call_limits[task_id] = calls
        self._log.append("control", {"command": "set_task_call_limit", "task_id": task_id, "calls": calls})

    def raise_task_calls(self, task_id, extra, by):
        """Chủ dự án nới trần của một task đã hết số lần gọi rồi cho chạy tiếp. Trả về tổng trần mới."""
        if by != HUMAN_ID:
            raise BusError("bad_approver", "only the project owner may raise the calls of a task")
        if task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
        if task_id in self._killed_tasks:
            raise BusError("task_killed", "task was killed")
        if not _is_int(extra) or extra < 1:
            raise BusError("bad_extra", "extra must be an integer >= 1")
        if not self._paused_for(task_id, _CALLS):
            raise BusError("bad_state", "task is not paused for calls")
        total = self._call_limits[task_id] + extra
        if not _valid_calls(total):
            raise BusError("bad_config", "the total calls of a task cannot exceed 100000")
        self._call_limits[task_id] = total
        self._unpause_task(task_id, _CALLS)
        self._log.append("control", {"command": "raise_calls", "task_id": task_id, "extra": extra, "total": total, "by": by})
        self._release()
        return total

    def task_calls(self):
        """`(task_id, số lần đã gọi, trần hoặc None)` của mọi task, đã sắp xếp. Chỉ đọc."""
        return [(task_id, self._calls_used[task_id], self._call_limits.get(task_id)) for task_id in sorted(self._tasks)]

    def set_task_token_limit(self, task_id, limit):
        """Đặt trần tổng số token (vào cộng ra) của mọi agent trong một task, tính cả phần đã dùng."""
        if task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
        if task_id in self._killed_tasks:
            raise BusError("task_killed", "task was killed")
        if not _valid_tokens(limit):
            raise BusError("bad_config", "limit must be an integer from 1 to 100000000")
        if self._paused_for(task_id, _TOKENS):
            raise BusError("bad_state", "task is paused for tokens")
        self._token_limits[task_id] = limit
        # Khóa log không được chứa chữ "token": audit log sẽ che giá trị.
        self._log.append("control", {"command": "set_task_token_limit", "task_id": task_id, "limit": limit})

    def raise_task_tokens(self, task_id, extra, by):
        """Chủ dự án cho một task đã hết token chạy tiếp. Trần mới là số đã dùng cộng `extra`; trả về trần mới."""
        if by != HUMAN_ID:
            raise BusError("bad_approver", "only the project owner may raise the tokens of a task")
        if task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
        if task_id in self._killed_tasks:
            raise BusError("task_killed", "task was killed")
        if not _is_int(extra) or extra < 1:
            raise BusError("bad_extra", "extra must be an integer >= 1")
        if not self._paused_for(task_id, _TOKENS):
            raise BusError("bad_state", "task is not paused for tokens")
        # Lần gọi cuối thường vượt trần cũ, nên cộng từ số đã dùng: nới xong thì chắc chắn gọi được tiếp.
        total = self._tokens_used[task_id] + extra
        if not _valid_tokens(total):
            raise BusError("bad_config", "the total tokens of a task cannot exceed 100000000")
        self._token_limits[task_id] = total
        self._unpause_task(task_id, _TOKENS)
        self._log.append("control", {"command": "raise_tokens", "task_id": task_id, "extra": extra, "total": total, "by": by})
        self._release()
        return total

    def task_tokens(self):
        """`(task_id, số token đã dùng, trần hoặc None)` của mọi task, đã sắp xếp. Chỉ đọc."""
        return [(task_id, self._tokens_used[task_id], self._token_limits.get(task_id)) for task_id in sorted(self._tasks)]

    def _take_stops(self, stops, reason):
        """Lấy các lần dừng còn hiệu lực. Bỏ task đã hủy hoặc đã được gỡ; task đã báo cáo thì giữ lại, chờ chủ dự án mở lại."""
        taken = []
        for task_id in list(stops):
            if task_id in self._killed_tasks or not self._paused_for(task_id, reason):
                del stops[task_id]
            elif task_id not in self._ended:
                taken.append((task_id, stops.pop(task_id)))
        return taken

    def take_time_stops(self):
        """Các lần dừng vì hết giờ chưa báo cho chủ dự án: `(task_id, trần giây)`. Mỗi lần dừng chỉ trả một lần."""
        return [(task_id, self._limit_of(task_id)) for task_id, _ in self._take_stops(self._time_stops, _TIME)]

    def take_tool_stops(self):
        """Các lần dừng vì hết ngân sách tool chưa báo: `(task_id, role, đã dùng, trần)`. Mỗi lần dừng chỉ trả một lần."""
        return [(task_id, *stop) for task_id, stop in self._take_stops(self._tool_stops, _TOOL)]

    def take_token_stops(self):
        """Các lần dừng vì hết token chưa báo: `(task_id, đã dùng, trần)`. Mỗi lần dừng chỉ trả một lần."""
        return [(task_id, *stop) for task_id, stop in self._take_stops(self._token_stops, _TOKENS)]

    def take_hop_stops(self):
        """Các lần dừng vì vượt hop chưa báo cho chủ dự án: `(task_id, hop, trần)`. Mỗi lần chỉ trả về một lần."""
        stops, self._hop_stops = self._hop_stops, []
        return stops

    def take_call_stops(self):
        """Các lần dừng vì hết số lần gọi chưa lấy: `(task_id, đã gọi, trần)`. Mỗi lần dừng chỉ trả một lần."""
        stops, self._call_stops = self._call_stops, []
        return stops

    def take_refused_replies(self):
        """Các câu trả lời bị bỏ mà agent không được báo nữa: `(agent_id, task_id, mã lỗi)`. Mỗi lần chỉ trả một lần."""
        refused, self._refused_again = self._refused_again, []
        return refused

    def take_new_approvals(self):
        """Id các yêu cầu chờ duyệt chưa báo, theo thứ tự gửi; mỗi yêu cầu chỉ trả một lần, đã trả lời rồi thì bỏ."""
        new, self._new_approvals = self._new_approvals, []
        live = self.pending_approvals()
        return [action_id for action_id in new if action_id in live]

    def apply_changes(self, task_id, digest, by):
        """Đưa thay đổi đã xem của task vào workspace chính. Task còn tin hay yêu cầu chờ duyệt thì từ chối."""
        self._require_quiet(task_id)
        applied = self._gateway.apply_changes(task_id, digest, by)
        self._close_ended(task_id)
        return applied

    def resume_draft(self, task_id, draft_id, by):
        """Nhận lại bản nháp của phiên cũ. Task đứng chờ chủ dự án như sau báo cáo cuối; không agent nào được gọi.

        Không biết phiên trước đã đọc gì, nên task luôn bị coi là đã nhận dữ liệu không đáng tin."""
        if task_id in self._tasks:
            raise BusError("bad_state", "the task is already known in this session")
        resumed = self._gateway.resume_draft(task_id, draft_id, by)
        self._tasks.add(task_id)
        self._ended[task_id] = _REPORTED
        self._taint_task(task_id, None)
        return resumed

    def discard_draft(self, task_id, by):
        self._require_quiet(task_id)
        discarded = self._gateway.discard(task_id, by)
        self._close_ended(task_id)
        return discarded

    def approve(self, action_id, by):
        """Duyệt một lần rồi chạy tiếp. Trả về `ToolResult`; kết quả cũng đi về agent."""
        return self._approve(action_id, by, rest=False)

    def approve_rest(self, action_id, by):
        """Duyệt và cấp grant cho các yêu cầu sau cùng mẫu (hàng đợi quyết định mẫu), rồi chạy tiếp."""
        return self._approve(action_id, by, rest=True)

    def deny(self, action_id, by):
        entry = self._waiting_entry(action_id)
        self._gateway.deny(action_id, by)
        self._close_denied(action_id, entry)

    def deny_and_pause(self, action_id, by):
        entry = self._waiting_entry(action_id)
        self._gateway.deny_and_pause(action_id, by)
        if entry.agent_id not in self._paused_agents:
            self.pause(entry.agent_id)
        self._close_denied(action_id, entry)

    def take_reports(self):
        """Báo cáo cuối chưa lấy: `(task_id, agent_id, body, số tin bị bỏ)`, theo thứ tự nhận. Mỗi báo cáo chỉ trả một lần."""
        reports, self._reports = self._reports, []
        return reports

    def take_replies(self):
        """Các tin agent nhắn cho chủ dự án mà chưa lấy: `(task_id, agent_id, body)`. Mỗi tin chỉ trả một lần."""
        replies, self._replies = self._replies, []
        return replies

    # ---------- nội bộ ----------

    def _close_ended(self, task_id):
        # Spec 6.5: không đi từ `running` thẳng tới `done`; task chưa có báo cáo của Lead thì giữ nguyên trạng thái.
        if task_id in self._ended:
            self._ended[task_id] = _DONE

    def _drop_messages(self, task_id):
        before = len(self._queue) + len(self._held)
        self._queue = deque(m for m in self._queue if m.task_id != task_id)
        self._held = [m for m in self._held if m.task_id != task_id]
        return before - len(self._queue) - len(self._held)

    def _require_quiet(self, task_id):
        # Chạy giữa hai bước nên không có lượt nào đang mở; chỉ còn tin chưa giao và yêu cầu chờ duyệt.
        # Xét yêu cầu trước: nó giữ lại tin của agent, nên trả lời nó mới là việc chủ dự án cần làm.
        if any(self._waiting[action_id].task_id == task_id for action_id in self.pending_approvals()):
            raise BusError("approval_waiting", "the task has a request waiting for approval")
        if any(message.task_id == task_id for message in (*self._queue, *self._held)):
            raise BusError("task_busy", "the task still has messages to deliver")

    def _require_live_agent(self, agent_id):
        if agent_id not in self._agents:
            raise BusError("unknown_agent", "agent is not registered")
        if agent_id in self._killed_agents:
            raise BusError("bad_state", "agent was killed")

    def _hop_limit(self, task_id):
        return self._hop_limits.get(task_id, self._max_hop)

    def _is_full(self):
        return len(self._queue) + len(self._held) >= self._max_queue

    def _blocked(self, message):
        return (self._all_paused or message.task_id in self._pause_reasons or message.to in self._paused_agents
                or self._waits(message))

    def _waits(self, message):
        """Agent còn yêu cầu chờ duyệt trong task thì chưa được gọi tiếp, kẻo nó báo cáo khi chưa có kết quả. Lời của chủ dự án vẫn tới ngay."""
        return message.from_ != HUMAN_ID and any(
            entry.agent_id == message.to and entry.task_id == message.task_id for entry in self._waiting.values())

    def _out_of_calls(self, task_id):
        limit = self._call_limits.get(task_id)
        return limit is not None and self._calls_used[task_id] >= limit

    def _stop_for_calls(self, task_id):
        # Chỉ tới đây khi còn tin cần giao; dừng rồi thì các tin sau bị `_blocked` giữ, nên mỗi lần dừng báo đúng một lần.
        self._pause_task(task_id, _CALLS)
        used, limit = self._calls_used[task_id], self._call_limits[task_id]
        self._call_stops.append((task_id, used, limit))
        self._alert("call_limit_exceeded", task_id=task_id, used=used, limit=limit)

    def _out_of_tokens(self, task_id):
        limit = self._token_limits.get(task_id)
        return limit is not None and self._tokens_used[task_id] >= limit

    def _stop_for_tokens(self, task_id):
        self._pause_task(task_id, _TOKENS)
        used, limit = self._tokens_used[task_id], self._token_limits[task_id]
        self._token_stops[task_id] = (used, limit)
        self._alert("token_limit_exceeded", task_id=task_id, used=used, limit=limit)

    def _add_tokens(self, agent_id, task_id):
        """Cộng số token của lần gọi vừa xong, kể cả lần gọi lỗi. Adapter báo số sai thì cảnh báo và không cộng."""
        try:
            count = self._agents[agent_id].adapter.take_tokens()
            if not _is_int(count) or count < 0:
                raise ValueError("take_tokens must return an integer >= 0")
        except Exception as exc:
            self._alert("adapter_error", agent=agent_id, task_id=task_id, error_type=type(exc).__name__)
            return
        self._tokens_used[task_id] += count

    def _paused_for(self, task_id, reason):
        return reason in self._pause_reasons.get(task_id, ())

    def _pause_task(self, task_id, reason):
        """Thêm lý do dừng; trả về True nếu lý do này mới."""
        reasons = self._pause_reasons.setdefault(task_id, set())
        if reason in reasons:
            return False
        reasons.add(reason)
        return True

    def _unpause_task(self, task_id, reason):
        reasons = self._pause_reasons.get(task_id)
        if reasons is None:
            return
        reasons.discard(reason)
        if not reasons:
            del self._pause_reasons[task_id]

    def _release(self):
        still_held, released = [], []
        for message in self._held:
            (still_held if self._blocked(message) else released).append(message)
        self._held = still_held
        self._queue.extendleft(reversed(released))

    def _next_id(self):
        return f"msg_{len(self._history) + 1:03d}"

    @staticmethod
    def _message_data(message):
        return {
            "id": message.id, "from": message.from_, "to": message.to,
            "type": message.type.value, "trust": message.trust.value,
            "body": message.body, "refs": list(message.refs),
            "task_id": message.task_id, "hop": message.hop,
        }

    def _accept(self, message):
        self._history.append(message)
        self._queue.append(message)

    def _alert(self, reason, **fields):
        self._log.append("alert", {"reason": reason, **fields})

    def _peers_of(self, agent_id):
        role = self._agents[agent_id].role
        return tuple(sorted(
            ((aid, entry.role) for aid, entry in self._agents.items()
             if aid != agent_id and aid not in self._killed_agents and can_send(role, entry.role)),
            key=lambda pair: pair[0],
        ))

    # ---------- lượt: Event hủy và trần thời gian ----------

    def _limit_of(self, task_id):
        return self._time_limits.get(task_id, self._task_time_limit)

    def _open_turn(self, agent_id, task_id):
        limit = self._limit_of(task_id)
        if self._turns is not None:
            event = self._turns.begin(agent_id, task_id)
        else:
            event = threading.Event() if limit is not None else None
        start = self._clock()
        timer = None
        if limit is not None and event is not None:
            timer = threading.Timer(max(limit - self._time_used.get(task_id, 0.0), 0.0), event.set)
            timer.daemon = True
            timer.start()
        return _Turn(event, timer, start)

    def _close_turn(self, task_id, turn):
        if turn.timer is not None:
            turn.timer.cancel()
        if self._turns is not None and turn.event is not None:
            self._turns.end(turn.event)
        if self._limit_of(task_id) is not None:
            self._time_used[task_id] = self._time_used.get(task_id, 0.0) + max(self._clock() - turn.start, 0.0)
            self._check_time(task_id)

    def _check_time(self, task_id):
        limit = self._limit_of(task_id)
        if limit is not None and self._time_used.get(task_id, 0.0) >= limit and self._pause_task(task_id, _TIME):
            self._alert("time_limit_exceeded", task_id=task_id, limit=limit)
            self._time_stops[task_id] = None

    def _turn_over(self, task_id, turn):
        """Lượt phải dừng: bị hủy, hoặc thời gian đã dùng (kể cả lượt đang chạy) chạm trần."""
        if turn.cancelled():
            return True
        limit = self._limit_of(task_id)
        return limit is not None and self._time_used.get(task_id, 0.0) + (self._clock() - turn.start) >= limit

    def _report_cancelled(self, agent_id, task_id, turn):
        if turn.cancelled() and not turn.reported:
            turn.reported = True
            self._alert("turn_cancelled", agent=agent_id, task_id=task_id)

    def _deliver(self, messages):
        agent_id, task_id = messages[0].to, messages[0].task_id
        turn = self._open_turn(agent_id, task_id)
        self._turn = turn
        try:
            self._run_turn(messages, turn)
        finally:
            self._turn = None
            self._close_turn(task_id, turn)

    def _run_turn(self, messages, turn):
        # Câu trả lời cho cả nhóm mang hop cao nhất trong nhóm: gom tin không được nới giới hạn hop.
        parent = max(messages, key=lambda message: message.hop)
        agent_id, task_id = parent.to, parent.task_id
        entry = self._agents[agent_id]
        if turn.cancelled():
            self._report_cancelled(agent_id, task_id, turn)
            return
        context = AgentContext(
            agent_id=agent_id, role=entry.role, task_id=task_id,
            tainted=task_id in self._tainted_tasks, peers=self._peers_of(agent_id), cancel=turn.event,
            owner=(agent_id, task_id) in self._owner_talks,
        )
        self._calls_used[task_id] += 1  # tính trước khi gọi: lần gọi lỗi cũng tốn hạn mức
        try:
            if len(messages) == 1:
                outputs = entry.adapter.receive(parent, context)
            else:
                outputs = entry.adapter.receive_many(list(messages), context)  # bản sao: `_drain` còn cần danh sách gốc
        except Exception as exc:
            if turn.cancelled():
                self._report_cancelled(agent_id, task_id, turn)
            else:
                self._alert("adapter_error", agent=agent_id, task_id=task_id, error_type=type(exc).__name__)
                code = getattr(exc, "code", None)
                if code in REFUSED_REPLIES:
                    self._reply_refused(agent_id, parent, code)
            return
        finally:
            self._add_tokens(agent_id, task_id)
        self._refused.discard((agent_id, task_id))
        if not isinstance(outputs, list):
            self._alert("bad_output", agent=agent_id, task_id=task_id,
                        output_type=type(outputs).__name__)
            return
        if self._gateway is not None and _finishes(outputs):
            self._finish_work(agent_id, parent, outputs, turn)
            outputs = []
        for index, raw in enumerate(outputs):
            if self._turn_over(task_id, turn):
                self._report_cancelled(agent_id, task_id, turn)
                return
            if task_id in self._ended:
                self._alert("output_after_report", agent=agent_id, task_id=task_id, count=len(outputs) - index)
                return
            self._handle_output(agent_id, parent, raw)
        # Hủy đến sau output cuối: tin đã nhận và action đã chạy không thu hồi được; chỉ báo.
        self._report_cancelled(agent_id, task_id, turn)
        self._rest_if_answered(task_id)

    def _finish_work(self, agent_id, parent, outputs, turn):
        """Đổi tệp trước, gửi tin sau. Mọi thao tác chạy được và mọi tin tới nơi thì không gọi lại agent; không thì nó nhận các kết quả
        và biết tin nào chưa gửi.

        Tin cho agent khác bị giữ lại khi có thao tác chưa chạy được; tin cho chủ dự án thì không: họ có thể cần nó để duyệt."""
        task_id = parent.task_id
        changes = [raw for raw in outputs if raw["kind"] == "action"]
        messages = [raw for raw in outputs if raw["kind"] == "message"]
        self._collected = []
        try:
            for raw in changes:
                if self._turn_over(task_id, turn):
                    break
                self._handle_output(agent_id, parent, raw)
        finally:
            results, self._collected = self._collected, None
        for result in results:
            self._taint_if_needed(result, task_id)
        over = self._turn_over(task_id, turn)
        worked = not over and [result.status for result in results] == [Status.EXECUTED] * len(changes)
        lost = [number for number, raw in enumerate(messages, 1)
                if not ((worked or not over and raw.get("to") == HUMAN_ID) and self._handle_output(agent_id, parent, raw))]
        if worked and not lost:
            return
        for result in results:
            self._send_result(agent_id, parent, result)
        if not lost:
            return
        self._alert("message_not_sent", agent=agent_id, task_id=task_id, count=len(lost))
        body = _NOT_SENT if len(lost) == len(messages) else _dump({"status": "not_sent", "messages": lost, "note": _SOME_NOT_SENT})
        note = self._send_harness(agent_id, parent, body, TrustLevel.AGENT)
        if note is not None:
            self._check_hop(note)

    def _rest_if_answered(self, task_id):
        """Đã trả lời chủ dự án và không còn việc gì: task chờ họ như sau báo cáo cuối."""
        busy = any(message.task_id == task_id for message in (*self._queue, *self._held)) or any(entry.task_id == task_id for entry in self._waiting.values())
        if task_id in self._answered and not busy:
            self._ended.setdefault(task_id, _REPORTED)

    def _reply_refused(self, agent_id, parent, code):
        """Báo cho agent rằng câu trả lời bị bỏ; hỏng liền lần nữa thì chỉ báo chủ dự án, kẻo hai bên lặp mãi."""
        key = (agent_id, parent.task_id)
        if key in self._refused:
            self._refused_again.append((*key, code))
            return
        self._refused.add(key)
        body = json.dumps({"status": "reply_refused", "error": code, "note": _REFUSED_NOTE}, sort_keys=True, separators=(",", ":"))
        message = self._send_harness(agent_id, parent, body, TrustLevel.AGENT)
        if message is not None:
            self._check_hop(message)

    def _handle_output(self, sender_id, parent, raw):
        """Trả về True nếu `raw` là một tin và tin đó đã được gửi."""
        try:
            item, overridden = parse_agent_output(raw)
        except SchemaError as exc:
            # Chỉ ghi mã lỗi: detail có thể chứa tên khóa do agent gửi.
            self._alert(exc.code, agent=sender_id, task_id=parent.task_id)
            return False
        if overridden:
            self._alert("spoof_attempt", agent=sender_id, task_id=parent.task_id, fields=overridden)
        if isinstance(item, AgentAction):
            self._propose_action(sender_id, parent, item)
            return False
        return self._route_message(sender_id, parent, item)

    def _propose_action(self, sender_id, parent, item):
        if self._gateway is not None:
            self._submit_action(sender_id, parent, item)
            return
        claim = None if item.agent is None else item.agent == sender_id
        data = {
            "agent": sender_id, "role": self._agents[sender_id].role.value,
            "action": item.action, "args": item.args, "task_id": parent.task_id,
            "dry_run": True, "executed": False, "agent_claim_matches": claim,
        }
        try:
            self._log.append("action_proposed", data)
        except _UNLOGGABLE:
            self._alert("unloggable_output", agent=sender_id, task_id=parent.task_id)

    def _route_message(self, sender_id, parent, item):
        sender = self._agents[sender_id]
        task_id = parent.task_id
        if task_id in self._killed_tasks:
            self._alert("task_killed", agent=sender_id, task_id=task_id)
            return False
        if item.type is MessageType.CONTROL:
            self._alert("control_from_agent", agent=sender_id, task_id=task_id)
            return False
        if item.to == HUMAN_ID and (sender_id, task_id) in self._owner_talks:
            return self._tell_owner(sender, sender_id, parent, item)
        recipient = self._agents.get(item.to)
        if recipient is None:
            self._alert("unknown_recipient", agent=sender_id, task_id=task_id)
            return False
        if item.to in self._killed_agents:
            self._alert("recipient_killed", agent=sender_id, task_id=task_id)
            return False
        if not can_send(sender.role, recipient.role):
            self._alert("route_forbidden", agent=sender_id, task_id=task_id,
                        from_role=sender.role.value, to_role=recipient.role.value)
            return False
        if self._is_full():
            self._alert("queue_full", agent=sender_id, task_id=task_id)
            return False

        message = self._logged_message(sender, sender_id, parent, item)
        if message is None:
            return False
        self._accept(message)
        if message.trust is TrustLevel.UNTRUSTED_DATA:
            self._untrusted_ids.add(message.id)
            self._taint_task(task_id, message.id)
        self._check_hop(message)
        return True

    def _logged_message(self, sender, sender_id, parent, item):
        """Tin của agent, đã ghi log; `None` nếu log không ghi được."""
        untrusted = sender.role is Role.DOC_READER or any(r in self._untrusted_ids for r in item.refs)
        message = Message(
            id=self._next_id(), from_=sender_id, to=item.to, type=item.type,
            trust=TrustLevel.UNTRUSTED_DATA if untrusted else TrustLevel.AGENT,
            body=item.body, refs=item.refs, task_id=parent.task_id, hop=parent.hop + 1,
        )
        try:
            self._log.append("message", self._message_data(message))
        except _UNLOGGABLE:
            self._alert("unloggable_output", agent=sender_id, task_id=parent.task_id)
            return None
        return message

    def _tell_owner(self, sender, sender_id, parent, item):
        """Tin cho chủ dự án chỉ được ghi log và hiện ra: không vào hàng đợi, không gọi agent nào, không đổi quyền hay kết thúc task."""
        message = self._logged_message(sender, sender_id, parent, item)
        if message is None:
            return False
        if message.trust is TrustLevel.UNTRUSTED_DATA:
            self._untrusted_ids.add(message.id)
        self._history.append(message)
        self._replies.append((message.task_id, sender_id, message.body))
        self._answered.add(message.task_id)
        self._next_question(sender_id, message.task_id)
        return True

    def _next_question(self, agent_id, task_id):
        self._questions[(agent_id, task_id)] = self._questions.get((agent_id, task_id), 0) + 1

    def _taint_task(self, task_id, message_id):
        if task_id in self._tainted_tasks:
            return
        self._tainted_tasks.add(task_id)
        self._alert("task_tainted", task_id=task_id, message_id=message_id)
        if self._gateway is not None:
            self._gateway.task_tainted(task_id)

    def _check_hop(self, message):
        task_id = message.task_id
        limit = self._hop_limit(task_id)
        if message.hop > limit and self._pause_task(task_id, _HOP):
            # Tin vượt giới hạn vẫn được ghi và giữ lại; task chờ chủ dự án nới ngân sách.
            self._alert("hop_limit_exceeded", task_id=task_id, hop=message.hop, max_hop=limit)
            self._hop_stops.append((task_id, message.hop, limit))

    # ---------- action qua Gateway ----------

    def _engine_context(self, agent_id, task_id):
        if agent_id in self._killed_agents:
            status = AgentStatus.KILLED
        elif self._all_paused or agent_id in self._paused_agents:
            status = AgentStatus.PAUSED
        else:
            status = AgentStatus.ACTIVE
        return EngineContext(
            agent_id=agent_id, role=self._agents[agent_id].role, task_id=task_id,
            tainted=task_id in self._tainted_tasks, status=status,
            agents={aid: entry.role for aid, entry in self._agents.items() if aid not in self._killed_agents},
            question=self._questions.get((agent_id, task_id), 0),
        )

    def _submit_action(self, sender_id, parent, item):
        task_id = parent.task_id
        if task_id in self._killed_tasks:
            self._alert("task_killed", agent=sender_id, task_id=task_id)
            return
        try:
            # Sao chép sâu: adapter còn giữ tham chiếu tới dữ liệu thô, không được sửa `args` sau khi đã đề xuất.
            action = copy.deepcopy(item)
        except Exception:
            self._alert("unloggable_output", agent=sender_id, task_id=task_id)
            return
        try:
            result = self._gateway.execute(self._engine_context(sender_id, task_id), action, **self._cancel_kwargs())
        except GatewayError as exc:
            if exc.code in _FATAL_GATEWAY_CODES:
                raise
            self._alert("gateway_error", agent=sender_id, task_id=task_id, code=exc.code)
            return
        except Exception as exc:
            self._alert("gateway_error", agent=sender_id, task_id=task_id, error_type=type(exc).__name__)
            return
        if not isinstance(result, ToolResult) or not _meta_valid(result):
            self._alert("gateway_error", agent=sender_id, task_id=task_id, code="bad_result")
            return
        if result.status is Status.PENDING:
            if not isinstance(result.action_id, str) or not result.action_id:
                self._alert("gateway_error", agent=sender_id, task_id=task_id, code="bad_result")
                return
            self._waiting[result.action_id] = _Waiting(sender_id, task_id, action, parent)
            self._new_approvals.append(result.action_id)
            return
        self._settle(sender_id, parent, action, result)

    def _settle(self, agent_id, parent, action, result):
        """Kết quả của một action đã chạy (ngay, hoặc sau khi được duyệt): báo cáo cuối của Lead thì kết thúc task."""
        if result.status is Status.RECORDED and action.action == _FINISH and self._agents[agent_id].role is Role.LEAD:
            self._end_task(agent_id, parent, action.args["body"], result)
        else:
            self._finish_result(agent_id, parent, result)

    def _end_task(self, agent_id, parent, body, result):
        """Lead báo cáo cuối: bỏ tin chưa giao của task rồi chờ chủ dự án. Lead không nhận tin kết quả, nên không bị gọi lại."""
        task_id = parent.task_id
        # Vé vừa hết hạn phải được dọn trước, kẻo tin kết quả của nó đánh thức task đã kết thúc.
        self._sweep_approvals()
        code = self._unfinished(task_id)
        if code is not None:
            self._alert("finish_refused", agent=agent_id, task_id=task_id, code=code)
            self._send_result(agent_id, parent, ToolResult(Status.DENIED, None, result.action_id, error=code))
            return
        dropped = sum(message.task_id == task_id for message in (*self._queue, *self._held))
        try:
            self._log.append("task_reported", {
                "task_id": task_id, "agent": agent_id, "action_id": result.action_id, "body": body, "dropped": dropped,
            })
        except _UNLOGGABLE:
            self._alert("unloggable_output", agent=agent_id, task_id=task_id)
            return
        self._drop_messages(task_id)
        self._ended[task_id] = _REPORTED
        self._reports.append((task_id, agent_id, body, dropped))

    def _unfinished(self, task_id):
        """Lý do task chưa kết thúc được: chủ dự án còn việc phải trả lời, hoặc lời của họ chưa tới agent."""
        # Gọi ngay sau `_sweep_approvals`: xét thẳng danh sách còn lại, không hỏi lại hạn (đồng hồ có thể vừa qua mốc).
        if any(entry.task_id == task_id for entry in self._waiting.values()):
            return "approval_waiting"
        if any(m.task_id == task_id and m.from_ == HUMAN_ID for m in (*self._queue, *self._held)):
            return "owner_message_waiting"
        return None

    def _cancel_kwargs(self):
        turn = self._turn
        return {} if turn is None or turn.event is None else {"cancel": turn.event}

    def _finish_result(self, agent_id, parent, result):
        """Gửi kết quả cho agent; hết ngân sách tool thì task dừng (tin kết quả bị giữ cùng task)."""
        if result.status is Status.PAUSED and self._pause_task(parent.task_id, _TOOL):
            self._alert("tool_budget_exceeded", agent=agent_id, task_id=parent.task_id)
            if result.budget is not None:
                self._tool_stops[parent.task_id] = (self._agents[agent_id].role.value, *result.budget)
        self._send_result(agent_id, parent, result)

    # ---------- yêu cầu chờ duyệt ----------

    def _request_state(self, action_id):
        snapshot = self._gateway.request(action_id)
        return None if snapshot is None else snapshot.state

    def _waiting_entry(self, action_id):
        entry = self._waiting.get(action_id) if isinstance(action_id, str) else None
        if entry is None:
            raise BusError("unknown_request", "no such request is waiting")
        return entry

    def _approve(self, action_id, by, rest):
        entry = self._waiting_entry(action_id)
        # Kiểm tra trước khi gọi Gateway: duyệt lúc agent hoặc task đang dừng sẽ đốt lần duyệt vô ích.
        if self._all_paused or entry.agent_id in self._paused_agents or entry.task_id in self._pause_reasons:
            raise BusError("bad_state", "the agent or the task is paused")
        turn = self._open_turn(entry.agent_id, entry.task_id)
        self._turn = turn
        try:
            # Có lệnh hủy đang chờ xử lý: không duyệt (vé vẫn chờ), kẻo ghi hoặc xóa file sau khi chủ dự án đã hủy.
            if turn.cancelled():
                self._report_cancelled(entry.agent_id, entry.task_id, turn)
                raise BusError("bad_state", "a cancel is pending for this turn")
            (self._gateway.approve_rest if rest else self._gateway.approve)(action_id, by)
            # Câu trả lời cho Lead đọc tệp duyệt luôn các tệp khác mà nó đang xin cho cùng câu hỏi.
            ready = [(action_id, entry), *self._also(action_id, entry, RequestState.APPROVED)]
            done = [(name, item, self._gateway.resume(name, self._engine_context(item.agent_id, item.task_id), item.action, **self._cancel_kwargs()))
                    for name, item in ready]
        finally:
            self._turn = None
            self._close_turn(entry.task_id, turn)
        for name, item, result in done:
            if not isinstance(result, ToolResult) or not _meta_valid(result):
                raise BusError("bad_result", "the gateway did not return a tool result")
            del self._waiting[name]
            self._settle(item.agent_id, item.parent, item.action, result)
        self._release()
        return done[0][2]

    def _also(self, action_id, entry, state):
        """Các yêu cầu khác của cùng agent, cùng task mà hàng đợi vừa cho cùng câu trả lời."""
        return [(name, item) for name, item in sorted(self._waiting.items())
                if name != action_id and (item.agent_id, item.task_id) == (entry.agent_id, entry.task_id) and self._request_state(name) is state]

    def _close_denied(self, action_id, entry):
        for name, item in [(action_id, entry), *self._also(action_id, entry, RequestState.DENIED)]:
            self._close_request(name, item, "denied")

    def _close_request(self, action_id, entry, error):
        del self._waiting[action_id]
        self._finish_result(entry.agent_id, entry.parent, ToolResult(Status.DENIED, None, action_id, error=error))
        self._release()

    def _sweep_approvals(self):
        """Dọn các yêu cầu không còn hiệu lực; hết hạn thì báo cho agent."""
        if self._gateway is None:
            return
        for action_id in sorted(self._waiting):
            state = self._request_state(action_id)
            if state in _LIVE_REQUESTS:
                continue
            entry = self._waiting.pop(action_id)
            if state is RequestState.EXPIRED:
                self._finish_result(entry.agent_id, entry.parent, ToolResult(Status.DENIED, None, action_id, error="expired"))
            self._release()

    def _send_result(self, agent_id, parent, result):
        if self._collected is not None:
            self._collected.append(result)
            return
        untrusted = result.trust == TrustLevel.UNTRUSTED_DATA.value
        trust = TrustLevel.UNTRUSTED_DATA if untrusted else TrustLevel.AGENT
        message = self._send_harness(agent_id, parent, _result_body(result), trust)
        if message is None:
            self._taint_if_needed(result, parent.task_id)
            return
        if result.taints is True:
            self._untrusted_ids.add(message.id)
            self._taint_task(parent.task_id, message.id)
        self._check_hop(message)

    def _send_harness(self, agent_id, parent, body, trust):
        """Xếp một tin của harness cho agent; trả về tin đó, hoặc `None` nếu tin bị bỏ. Người gọi tự kiểm tra hop."""
        task_id = parent.task_id
        if agent_id in self._killed_agents or task_id in self._killed_tasks or self._is_full():
            self._alert("result_dropped", agent=agent_id, task_id=task_id)
            return None
        message = Message(
            id=self._next_id(), from_=HARNESS_ID, to=agent_id, type=MessageType.RESULT, trust=trust,
            body=body, refs=(), task_id=task_id, hop=parent.hop + 1,
        )
        try:
            self._log.append("message", self._harness_message_data(message))
        except _UNLOGGABLE:
            self._alert("unloggable_output", agent=agent_id, task_id=task_id)
            return None
        self._accept(message)
        return message

    def _taint_if_needed(self, result, task_id):
        # Kết quả không tin được vẫn taint task khi bị bỏ: agent không thấy nó nhưng lệnh đã chạy.
        if result.taints is True:
            self._taint_task(task_id, None)

    def _harness_message_data(self, message):
        # Body của kết quả có thể chứa nội dung file: mặc định log chỉ giữ độ dài và hash.
        # Chỉ khi chủ dự án bật `log_content` mới ghi thêm phần đầu của body (tối đa LOG_BODY_MAX ký tự).
        data = {
            "id": message.id, "from": message.from_, "to": message.to,
            "type": message.type.value, "trust": message.trust.value, "refs": list(message.refs),
            "task_id": message.task_id, "hop": message.hop, "body_length": len(message.body),
            "body_sha256": hashlib.sha256(message.body.encode("utf-8", "surrogatepass")).hexdigest(),
        }
        if self._log_content:
            data["body"] = message.body[:LOG_BODY_MAX]
            data["body_truncated"] = len(message.body) > LOG_BODY_MAX
        return data
