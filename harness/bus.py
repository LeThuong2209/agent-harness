from collections import deque
from harness.adapter import AgentAdapter, AgentContext
from harness.auditlog import AuditLogError
from harness.roles import Role, can_send
from harness.schema import (
    AgentAction,
    Message,
    MessageType,
    SchemaError,
    TrustLevel,
    parse_agent_output,
)

HUMAN_ID = "human"
_UNLOGGABLE = (AuditLogError, RecursionError)

def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)

class BusError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail

class _Registered:
    def __init__(self, role, adapter):
        self.role = role
        self.adapter = adapter

class Bus:
    def __init__(self, log, max_queue=1000, max_hop=10):
        if not _is_int(max_queue) or max_queue < 1:
            raise BusError("bad_config", "max_queue must be an integer >= 1")
        if not _is_int(max_hop) or max_hop < 0:
            raise BusError("bad_config", "max_hop must be an integer >= 0")
        self._log = log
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
        self._paused_tasks = set()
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
        return "paused_budget" if task_id in self._paused_tasks else "running"

    @property
    def history(self):
        return tuple(self._history)

    def register(self, agent_id, role, adapter):
        if not (isinstance(agent_id, str) and agent_id.strip()):
            raise BusError("bad_agent", f"agent_id must be a non-empty string, got {type(agent_id).__name__}")
        if agent_id == HUMAN_ID:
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
        steps = 0
        while self._queue and steps < max_steps:
            message = self._queue.popleft()
            if self._blocked(message):
                self._held.append(message)
                continue
            steps += 1
            self._deliver(message)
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

    def resume_task(self, task_id, extra_hops):
        if task_id not in self._tasks:
            raise BusError("unknown_task", "task is not known")
        if task_id not in self._paused_tasks:
            raise BusError("bad_state", "task is not paused")
        if not _is_int(extra_hops) or extra_hops < 1:
            raise BusError("bad_extra_hops", "extra_hops must be an integer >= 1")
        new_limit = self._hop_limit(task_id) + extra_hops
        self._hop_limits[task_id] = new_limit
        self._paused_tasks.discard(task_id)
        self._log.append("control", {
            "command": "resume_task", "task_id": task_id,
            "extra_hops": extra_hops, "new_limit": new_limit,
        })
        self._release()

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
        return message.task_id in self._paused_tasks or message.to in self._paused_agents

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
            if task_id not in self._tainted_tasks:
                self._tainted_tasks.add(task_id)
                self._alert("task_tainted", task_id=task_id, message_id=message.id)
        limit = self._hop_limit(task_id)
        if message.hop > limit and task_id not in self._paused_tasks:
            # Tin vượt giới hạn vẫn được ghi và giữ lại; task chờ chủ dự án nới ngân sách.
            self._paused_tasks.add(task_id)
            self._alert("hop_limit_exceeded", task_id=task_id, hop=message.hop, max_hop=limit)
