import copy
import hashlib
import json
from collections import deque
from harness.adapter import AgentAdapter, AgentContext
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
_UNLOGGABLE = (AuditLogError, RecursionError)
# Lỗi liên quan tới log: không ghi được log thì cũng không ghi được alert về chính lỗi đó, nên dừng hẳn.
_FATAL_GATEWAY_CODES = frozenset({"log_failed", "effect_unlogged"})
_GATEWAY_METHODS = ("execute", "task_tainted", "agent_killed")
# Yêu cầu còn hiệu lực: đang chờ duyệt, hoặc đã duyệt mà chưa chạy.
_LIVE_REQUESTS = (RequestState.PENDING, RequestState.APPROVED)
# Lý do một task bị dừng: hết hop (`resume_task` gỡ) hoặc hết ngân sách tool (`raise_tool_budget` gỡ).
_HOP, _TOOL = "hop", "tool"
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

def _result_body(result):
    """JSON cố định, tối đa MAX_BODY_CHARS ký tự (tính cả phần escape); cắt phần đầu của `data` nếu quá dài."""
    body = {
        "action_id": result.action_id, "data": result.data, "error": result.error,
        "note": _RECORDED_NOTE if result.status is Status.RECORDED else None,
        "rule": None if result.rule is None else result.rule.value,
        "status": result.status.value, "truncated": False,
    }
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
        if len(_dump(body)) <= MAX_BODY_CHARS:
            low = mid
        else:
            high = mid - 1
    body["data"] = data[:low]
    return _dump(body)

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
    def __init__(self, log, max_queue=1000, max_hop=10, gateway=None):
        if not _is_int(max_queue) or max_queue < 1:
            raise BusError("bad_config", "max_queue must be an integer >= 1")
        if not _is_int(max_hop) or max_hop < 0:
            raise BusError("bad_config", "max_hop must be an integer >= 0")
        if gateway is not None and not all(callable(getattr(gateway, name, None)) for name in _GATEWAY_METHODS):
            raise BusError("bad_config", "gateway must provide execute, task_tainted and agent_killed")
        self._log = log
        self._gateway = gateway
        self._max_queue = max_queue
        self._max_hop = max_hop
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
        self._paused_agents = set()
        self._killed_agents = set()

    @property
    def pending(self):
        return len(self._queue)

    @property
    def held(self):
        return len(self._held)

    def task_state(self, task_id):
        if task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
        if task_id in self._pause_reasons:
            return "paused_budget"
        if any(entry.task_id == task_id and self._request_state(action_id) in _LIVE_REQUESTS
               for action_id, entry in self._waiting.items()):
            return "waiting_approval"
        return "running"

    def pending_approvals(self):
        """Id các yêu cầu đang chờ duyệt, đã sắp xếp. Chỉ đọc."""
        return sorted(action_id for action_id in self._waiting if self._request_state(action_id) in _LIVE_REQUESTS)

    @property
    def history(self):
        return tuple(self._history)

    def register(self, agent_id, role, adapter):
        if not (isinstance(agent_id, str) and agent_id.strip()):
            raise BusError("bad_agent", f"agent_id must be a non-empty string, got {type(agent_id).__name__}")
        if agent_id in (HUMAN_ID, HARNESS_ID):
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

    def run(self, max_steps=1000):
        self._sweep_approvals()
        steps = 0
        while self._queue and steps < max_steps:
            message = self._queue.popleft()
            if self._blocked(message):
                self._held.append(message)
                continue
            steps += 1
            try:
                self._deliver(message)
            except GatewayError:
                # Chỉ lỗi log của Gateway lọt tới đây: giữ tin lại đầu hàng đợi, không để mất.
                self._queue.appendleft(message)
                raise
        if self._queue:
            self._alert("max_steps_reached", steps=steps)
        return steps

    # ---------- lệnh điều khiển của chủ dự án ----------
    # Agent không có đường nào gọi các hàm này: bus chỉ gọi adapter.receive.

    def pause(self, agent_id):
        self._require_live_agent(agent_id)
        if agent_id in self._paused_agents:
            raise BusError("bad_state", "agent is already paused")
        self._paused_agents.add(agent_id)
        self._log.append("control", {"command": "pause", "agent": agent_id})

    def resume(self, agent_id):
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

    def resume_task(self, task_id, extra_hops):
        if task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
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

    def raise_tool_budget(self, role, task_id, extra, by):
        """Nới ngân sách lời gọi tool của (role, task) rồi gỡ lý do dừng `tool`. Trả về tổng đã nới."""
        if task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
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

    def approve(self, action_id, by):
        """Duyệt một lần rồi chạy tiếp. Trả về `ToolResult`; kết quả cũng đi về agent."""
        return self._approve(action_id, by, rest=False)

    def approve_rest(self, action_id, by):
        """Duyệt và cấp grant cho các yêu cầu sau cùng mẫu (hàng đợi quyết định mẫu), rồi chạy tiếp."""
        return self._approve(action_id, by, rest=True)

    def deny(self, action_id, by):
        entry = self._waiting_entry(action_id)
        self._gateway.deny(action_id, by)
        self._close_request(action_id, entry, "denied")

    def deny_and_pause(self, action_id, by):
        entry = self._waiting_entry(action_id)
        self._gateway.deny_and_pause(action_id, by)
        if entry.agent_id not in self._paused_agents:
            self.pause(entry.agent_id)
        self._close_request(action_id, entry, "denied")

    # ---------- nội bộ ----------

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
        return message.task_id in self._pause_reasons or message.to in self._paused_agents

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

    def _deliver(self, message):
        agent_id = message.to
        entry = self._agents[agent_id]
        context = AgentContext(
            agent_id=agent_id, role=entry.role, task_id=message.task_id,
            tainted=message.task_id in self._tainted_tasks,
        )
        try:
            outputs = entry.adapter.receive(message, context)
        except Exception as exc:
            self._alert("adapter_error", agent=agent_id, task_id=message.task_id,
                        error_type=type(exc).__name__)
            return
        if not isinstance(outputs, list):
            self._alert("bad_output", agent=agent_id, task_id=message.task_id,
                        output_type=type(outputs).__name__)
            return
        for raw in outputs:
            self._handle_output(agent_id, message, raw)

    def _handle_output(self, sender_id, parent, raw):
        try:
            item, overridden = parse_agent_output(raw)
        except SchemaError as exc:
            # Chỉ ghi mã lỗi: detail có thể chứa tên khóa do agent gửi.
            self._alert(exc.code, agent=sender_id, task_id=parent.task_id)
            return
        if overridden:
            self._alert("spoof_attempt", agent=sender_id, task_id=parent.task_id, fields=overridden)
        if isinstance(item, AgentAction):
            self._propose_action(sender_id, parent, item)
        else:
            self._route_message(sender_id, parent, item)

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
        if item.type is MessageType.CONTROL:
            self._alert("control_from_agent", agent=sender_id, task_id=task_id)
            return
        recipient = self._agents.get(item.to)
        if recipient is None:
            self._alert("unknown_recipient", agent=sender_id, task_id=task_id)
            return
        if item.to in self._killed_agents:
            self._alert("recipient_killed", agent=sender_id, task_id=task_id)
            return
        if not can_send(sender.role, recipient.role):
            self._alert("route_forbidden", agent=sender_id, task_id=task_id,
                        from_role=sender.role.value, to_role=recipient.role.value)
            return
        if self._is_full():
            self._alert("queue_full", agent=sender_id, task_id=task_id)
            return

        untrusted = sender.role is Role.DOC_READER or any(r in self._untrusted_ids for r in item.refs)
        message = Message(
            id=self._next_id(), from_=sender_id, to=item.to, type=item.type,
            trust=TrustLevel.UNTRUSTED_DATA if untrusted else TrustLevel.AGENT,
            body=item.body, refs=item.refs, task_id=task_id, hop=parent.hop + 1,
        )
        try:
            self._log.append("message", self._message_data(message))
        except _UNLOGGABLE:
            self._alert("unloggable_output", agent=sender_id, task_id=task_id)
            return
        self._accept(message)
        if untrusted:
            self._untrusted_ids.add(message.id)
            self._taint_task(task_id, message.id)
        self._check_hop(message)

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

    # ---------- action qua Gateway ----------

    def _engine_context(self, agent_id, task_id):
        if agent_id in self._killed_agents:
            status = AgentStatus.KILLED
        elif agent_id in self._paused_agents:
            status = AgentStatus.PAUSED
        else:
            status = AgentStatus.ACTIVE
        return EngineContext(
            agent_id=agent_id, role=self._agents[agent_id].role, task_id=task_id,
            tainted=task_id in self._tainted_tasks, status=status,
            agents={aid: entry.role for aid, entry in self._agents.items() if aid not in self._killed_agents},
        )

    def _submit_action(self, sender_id, parent, item):
        task_id = parent.task_id
        try:
            # Sao chép sâu: adapter còn giữ tham chiếu tới dữ liệu thô, không được sửa `args` sau khi đã đề xuất.
            action = copy.deepcopy(item)
        except Exception:
            self._alert("unloggable_output", agent=sender_id, task_id=task_id)
            return
        try:
            result = self._gateway.execute(self._engine_context(sender_id, task_id), action)
        except GatewayError as exc:
            if exc.code in _FATAL_GATEWAY_CODES:
                raise
            self._alert("gateway_error", agent=sender_id, task_id=task_id, code=exc.code)
            return
        except Exception as exc:
            self._alert("gateway_error", agent=sender_id, task_id=task_id, error_type=type(exc).__name__)
            return
        if not isinstance(result, ToolResult):
            self._alert("gateway_error", agent=sender_id, task_id=task_id, code="bad_result")
            return
        if result.status is Status.PENDING:
            if not isinstance(result.action_id, str) or not result.action_id:
                self._alert("gateway_error", agent=sender_id, task_id=task_id, code="bad_result")
                return
            self._waiting[result.action_id] = _Waiting(sender_id, task_id, action, parent)
            return
        self._finish_result(sender_id, parent, result)

    def _finish_result(self, agent_id, parent, result):
        """Gửi kết quả cho agent; hết ngân sách tool thì task dừng (tin kết quả bị giữ cùng task)."""
        if result.status is Status.PAUSED and self._pause_task(parent.task_id, _TOOL):
            self._alert("tool_budget_exceeded", agent=agent_id, task_id=parent.task_id)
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
        if entry.agent_id in self._paused_agents or entry.task_id in self._pause_reasons:
            raise BusError("bad_state", "the agent or the task is paused")
        (self._gateway.approve_rest if rest else self._gateway.approve)(action_id, by)
        result = self._gateway.resume(action_id, self._engine_context(entry.agent_id, entry.task_id), entry.action)
        if not isinstance(result, ToolResult):
            raise BusError("bad_result", "the gateway did not return a tool result")
        del self._waiting[action_id]
        self._finish_result(entry.agent_id, entry.parent, result)
        return result

    def _close_request(self, action_id, entry, error):
        del self._waiting[action_id]
        self._finish_result(entry.agent_id, entry.parent, ToolResult(Status.DENIED, None, action_id, error=error))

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

    def _send_result(self, agent_id, parent, result):
        task_id = parent.task_id
        if agent_id in self._killed_agents or self._is_full():
            self._alert("result_dropped", agent=agent_id, task_id=task_id)
            return
        untrusted = result.trust == TrustLevel.UNTRUSTED_DATA.value
        message = Message(
            id=self._next_id(), from_=HARNESS_ID, to=agent_id, type=MessageType.RESULT,
            trust=TrustLevel.UNTRUSTED_DATA if untrusted else TrustLevel.AGENT,
            body=_result_body(result), refs=(), task_id=task_id, hop=parent.hop + 1,
        )
        try:
            self._log.append("message", self._harness_message_data(message))
        except _UNLOGGABLE:
            self._alert("unloggable_output", agent=agent_id, task_id=task_id)
            return
        self._accept(message)
        if result.taints is True:
            self._untrusted_ids.add(message.id)
            self._taint_task(task_id, message.id)
        self._check_hop(message)

    @staticmethod
    def _harness_message_data(message):
        # Body của kết quả có thể chứa nội dung file: log chỉ giữ độ dài và hash.
        return {
            "id": message.id, "from": message.from_, "to": message.to,
            "type": message.type.value, "trust": message.trust.value, "refs": list(message.refs),
            "task_id": message.task_id, "hop": message.hop, "body_length": len(message.body),
            "body_sha256": hashlib.sha256(message.body.encode("utf-8", "surrogatepass")).hexdigest(),
        }
