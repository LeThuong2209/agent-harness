import io
import json
import queue
import threading
import time
from types import SimpleNamespace
import pytest
from fakes import output_text
from harness.approvals import ApprovalQueue
from harness.auditlog import AuditLogError
from harness.bus import HUMAN_ID, Bus, BusError
from harness.console import EOF, MAX_LINE, MAX_SHOW, Console, ScenarioError, apply_overrides, start_reader
from harness.gateway import GatewayError, Status, ToolGateway, ToolResult
from harness.llm import AdapterError, LlmAdapter
from harness.mock import MockAgent
from harness.policy import parse_policy
from harness.policy_engine import Rule
from harness.adapter import AgentContext
from harness.roles import Role
from harness.normalize import MAX_URL_CHARS
from harness.schema import Message, MessageType, TrustLevel

MARKER = "SECRET-MARKER-123"
FILE = "workspace/src/a.py"

class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

class FakeBus:
    """Bus giả: ghi lại lệnh nhận được; lỗi gắn sẵn trong `errors` sẽ được ném ở lần gọi tương ứng."""
    def __init__(self):
        self.calls = []
        self.errors = {}
        self.pending = 0
        self.waiting = []

    def _call(self, *call):
        self.calls.append(call)
        if call[0] in self.errors:
            raise self.errors[call[0]]

    def approve(self, action_id, by):
        self._call("approve", action_id, by)
        return ToolResult(Status.EXECUTED, Rule.ALLOWED, action_id)

    def approve_rest(self, action_id, by):
        self._call("approve_rest", action_id, by)
        return ToolResult(Status.EXECUTED, Rule.ALLOWED, action_id)

    def deny(self, action_id, by):
        self._call("deny", action_id, by)

    def deny_and_pause(self, action_id, by):
        self._call("deny_and_pause", action_id, by)

    def pause(self, agent_id):
        self._call("pause", agent_id)

    def resume(self, agent_id):
        self._call("resume", agent_id)

    def kill(self, agent_id):
        self._call("kill", agent_id)

    def kill_task(self, task_id):
        self._call("kill_task", task_id)

    def resume_task(self, task_id, extra_hops):
        self._call("resume_task", task_id, extra_hops)

    def raise_tool_budget(self, role, task_id, extra, by):
        self._call("raise_tool_budget", role, task_id, extra, by)
        return 7

    def task_state(self, task_id):
        self._call("task_state", task_id)
        return "running"

    def pause_reasons(self, task_id):
        return ()

    def pending_approvals(self):
        self._call("pending_approvals")
        return list(self.waiting)

    def post_human(self, to, body, task_id, type_=MessageType.TASK, refs=None):
        self._call("post_human", to, body, task_id, type_)

    def step(self):
        self._call("step")
        return 0

    def take_reports(self):
        return []

    def take_replies(self):
        return []

    def take_call_stops(self):
        return []

    def take_refused_replies(self):
        return []

    def take_token_stops(self):
        return []

    def take_hop_stops(self):
        return []

    def take_time_stops(self):
        return []

    def take_tool_stops(self):
        return []

    def take_new_approvals(self):
        return []

    def task_calls(self):
        return []

    def task_tokens(self):
        return []

class FakeGateway:
    def __init__(self, requests=None):
        self.requests = requests or {}

    def request(self, action_id):
        return self.requests.get(action_id)

    def last_check(self, task_id):
        return None

    def unapplied(self):
        return []

class FakeLog:
    def __init__(self, fail=False):
        self.entries = []
        self.fail = fail

    @property
    def head(self):
        return len(self.entries), "f" * 64

    def append(self, type_, data):
        if self.fail:
            raise AuditLogError("bad_entry", "injected failure")
        self.entries.append((type_, data))

def act(name, **args):
    return {"kind": "action", "action": name, "args": args}

def say(to):
    return {"kind": "message", "to": to, "type": "task", "body": "hi"}

def make_policy(max_calls=100):
    return parse_policy({
        "version": 1,
        "forbidden_paths": ["policy/**", "secrets/**", ".harness/**", "audit/**"],
        "roles": {
            "coder": {
                "actions": ["msg.send", "task.report", "fs.read", "fs.write", "fs.delete", "git.commit"],
                "fs_read": ["workspace/**"],
                "fs_write": ["workspace/src/**"],
                "needs_approval": ["fs.delete", "git.commit"],
                "max_tool_calls": max_calls,
            },
            "lead": {"actions": ["msg.send", "task.report"], "max_tool_calls": 100},
        },
    })

@pytest.fixture
def world(tmp_path, log):
    def build(coder=None, lead=None, max_hop=10, max_calls=100, ttl=600, drafts=False, policy=None):
        root = tmp_path / "ws"
        (root / "workspace" / "src").mkdir(parents=True)
        (root / FILE).write_text("x", encoding="utf-8")
        clock = Clock()
        approvals = ApprovalQueue(log, root, clock, ttl=ttl)
        gateway = ToolGateway(policy or make_policy(max_calls), root, approvals, log, drafts=drafts)
        bus = Bus(log, max_hop=max_hop, gateway=gateway)
        coder_agent = MockAgent([] if coder is None else coder)
        lead_agent = MockAgent([] if lead is None else lead)
        bus.register("coder_1", Role.CODER, coder_agent)
        bus.register("lead_1", Role.LEAD, lead_agent)
        out = io.StringIO()
        return SimpleNamespace(
            bus=bus, gateway=gateway, coder=coder_agent, lead=lead_agent, clock=clock, root=root,
            out=out, console=Console(bus, gateway, log, out),
        )
    return build

def start(w, to="coder_1", task="task_1"):
    w.bus.post_human(to, "go", task)
    w.bus.run()

def type_(w, line):
    """Gõ một dòng lệnh; trả về chữ đã in ra (và xóa bộ đệm cho lần sau)."""
    w.out.seek(0)
    w.out.truncate()
    w.console.handle(line)
    return w.out.getvalue()

@pytest.fixture
def waiting(world):
    w = world(coder=[[act("fs.delete", path=FILE)]])
    start(w)
    return w, w.bus.pending_approvals()[0]

def fake_console(bus=None, log=None, gateway=None, adapters=None):
    bus = FakeBus() if bus is None else bus
    out = io.StringIO()
    console = Console(bus, FakeGateway() if gateway is None else gateway, FakeLog() if log is None else log, out, adapters)
    return bus, out, console

# ---------- ánh xạ lệnh vào bus (bus giả) ----------

MAPPING = [
    ("approve gw_1", ("approve", "gw_1", HUMAN_ID), "ok approve gw_1 status=executed"),
    ("approve-rest gw_1", ("approve_rest", "gw_1", HUMAN_ID), "ok approve-rest gw_1 status=executed"),
    ("deny gw_1", ("deny", "gw_1", HUMAN_ID), "ok deny gw_1"),
    ("deny-pause gw_1", ("deny_and_pause", "gw_1", HUMAN_ID), "ok deny-pause gw_1"),
    ("pause coder_1", ("pause", "coder_1"), "ok pause coder_1"),
    ("resume coder_1", ("resume", "coder_1"), "ok resume coder_1"),
    ("kill coder_1", ("kill", "coder_1"), "ok kill coder_1"),
    ("killtask task_1", ("kill_task", "task_1"), "ok killtask task_1"),
    ("pause all", ("pause", "all"), "ok pause all"),
    ("resume all", ("resume", "all"), "ok resume all"),
    ("resume-task task_1 5", ("resume_task", "task_1", 5), "ok resume-task task_1 5"),
    ("raise-budget coder task_1 3", ("raise_tool_budget", Role.CODER, "task_1", 3, HUMAN_ID), "ok raise-budget coder task_1 total=7"),
    ("state task_1", ("task_state", "task_1"), "ok state task_1 running"),
    ("task coder_1 task_2 write a file", ("post_human", "coder_1", "write a file", "task_2", MessageType.TASK),
     "ok task coder_1 task_2"),
    ("say lead_1 task_1 how is it going?", ("post_human", "lead_1", "how is it going?", "task_1", MessageType.QUESTION),
     "ok say lead_1 task_1"),
]

@pytest.mark.parametrize("line, call, output", MAPPING)
def test_command_calls_the_matching_bus_method_and_reports_ok(line, call, output):
    bus, out, console = fake_console()
    assert console.handle(line) is True
    assert bus.calls == [call]
    assert out.getvalue() == output + "\n"

@pytest.mark.parametrize("line, name", [(line, call[0]) for line, call, _ in MAPPING if call[0] != "task_state"])
def test_a_refused_command_prints_only_the_error_code(line, name):
    bus, out, console = fake_console()
    # Yêu cầu vẫn còn chờ (agent đang dừng), nên không có thêm dòng nào.
    bus.waiting = ["gw_1"]
    bus.errors[name] = BusError("bad_state", f"detail {MARKER}")
    assert console.handle(line) is True
    assert out.getvalue() == "error bad_state\n"

def test_quit_is_the_only_command_that_returns_false():
    _, _, console = fake_console()
    assert console.handle("quit") is False
    assert console.handle("help") is True
    assert console.handle("") is True

def test_quit_does_not_touch_the_bus():
    bus, _, console = fake_console()
    console.handle("quit")
    assert bus.calls == []

def test_help_lists_every_command():
    _, out, console = fake_console()
    console.handle("help")
    text = out.getvalue()
    for name in ["approve", "approve-rest", "deny", "deny-pause", "pause", "resume", "kill", "killtask",
                 "resume-task", "raise-budget", "pending", "state", "help", "quit"]:
        assert name in text

@pytest.mark.parametrize("line, code", [
    ("", None),
    ("delete gw_1", "unknown_command"),
    ("pause", "bad_arguments"),
    ("pause a b", "bad_arguments"),
    ("approve gw\x1b1", "bad_line"),
    ("approve " + "x" * (MAX_LINE + 1), "line_too_long"),
])
def test_unparsable_lines_never_reach_the_bus(line, code):
    bus, out, console = fake_console()
    assert console.handle(line) is True
    assert bus.calls == []
    assert out.getvalue() == ("" if code is None else f"error {code}\n")

def test_unexpected_exception_prints_a_generic_error_without_its_message():
    bus, out, console = fake_console()
    bus.errors["pause"] = RuntimeError(MARKER)
    assert console.handle("pause coder_1") is True
    assert out.getvalue() == "error internal\n"

@pytest.mark.parametrize("error", [
    GatewayError("log_failed", f"x {MARKER}"),
    GatewayError("effect_unlogged", "x"),
    AuditLogError("bad_entry", "x"),
])
def test_log_failures_are_fatal_and_propagate(error):
    bus, out, console = fake_console()
    bus.errors["approve"] = error
    with pytest.raises(type(error)):
        console.handle("approve gw_1")

def test_other_gateway_errors_are_reported_and_not_fatal():
    bus, out, console = fake_console()
    bus.errors["approve"] = GatewayError("halted", "x")
    assert console.handle("approve gw_1") is True
    assert out.getvalue() == "error halted\n"

# ---------- trên bus và gateway thật ----------

def test_pending_skips_a_request_that_vanished_in_the_meantime():
    bus, out, console = fake_console()
    bus.waiting = ["act_9"]
    console.handle("pending")
    assert out.getvalue() == "no pending requests\n"

def test_pending_neutralizes_escapes_in_the_ids_too():
    request = SimpleNamespace(agent_id="\x1b[2J", task_id="\x07", action="a\x1b", args_hash="a" * 64, args={})
    bus, out, console = fake_console(gateway=FakeGateway({"act_9": request}))
    bus.waiting = ["act_9"]
    console.handle("pending")
    text = out.getvalue()
    assert text.startswith("act_9 ")
    assert "\x1b" not in text and "\x07" not in text

def test_an_error_code_that_is_not_a_plain_identifier_is_not_printed():
    bus, out, console = fake_console()
    bus.errors["pause"] = BusError("bad\x1b[2Jcode", "x")
    console.handle("pause coder_1")
    assert out.getvalue() == "error internal\n"

def test_pending_says_so_when_nothing_waits(world):
    w = world()
    assert type_(w, "pending") == "no pending requests\n"

def test_pending_shows_who_what_and_the_hash(waiting):
    w, action_id = waiting
    request = w.gateway.request(action_id)
    line = type_(w, "pending").strip()
    assert line.startswith(action_id)
    assert "agent=coder_1" in line
    assert "task=task_1" in line
    assert "action=fs.delete" in line
    assert f"hash={request.args_hash[:16]}" in line
    assert FILE in line

def test_pending_lists_one_line_per_request_sorted(world):
    w = world(coder=[[act("fs.delete", path=FILE), act("git.commit", message="m")]])
    start(w)
    ids = w.bus.pending_approvals()
    lines = type_(w, "pending").splitlines()
    assert [line.split()[0] for line in lines] == ids
    assert len(ids) == 2

def test_pending_neutralizes_terminal_escapes_in_args(world):
    w = world(coder=[[act("git.commit", message="\x1b[2J\x1b]0;pwned\x07 " + MARKER)]])
    start(w)
    assert w.bus.pending_approvals() != []
    text = type_(w, "pending")
    assert "\x1b" not in text
    assert "\x07" not in text
    assert text.endswith("\n")
    assert text[:-1].isprintable()

def test_pending_truncates_long_args(world):
    w = world(coder=[[act("git.commit", message="z" * 1900)]])
    start(w)
    assert w.bus.pending_approvals() != []
    assert len(type_(w, "pending")) < MAX_SHOW + 400

def pending_text(action, args):
    request = SimpleNamespace(agent_id="doc_1", task_id="task_1", action=action, args_hash="a" * 64, args=args)
    bus, out, console = fake_console(gateway=FakeGateway({"act_9": request}))
    bus.waiting = ["act_9"]
    console.handle("pending")
    return out.getvalue()

def test_pending_shows_a_long_url_to_its_end():
    url = "https://example.com/" + "a" * 2000 + "?d=TAIL"
    text = pending_text("net.fetch", {"url": url, "offset": 5, "sha256": "b" * 64})
    assert url in text and "b" * 64 in text and "...[+" not in text

def test_pending_shows_a_url_full_of_escapes_to_its_end():
    text = pending_text("net.fetch", {"url": "https://example.com/" + "\U000e0001" * 2000 + "TAIL"})
    assert text.count("\\U000e0001") == 2000 and "TAIL" in text
    assert text[:-1].isprintable()

def test_a_huge_offset_does_not_push_the_url_out_of_sight():
    url = "https://example.com/" + "\U000e0001" * 2024 + "TAIL"
    assert len(url) == MAX_URL_CHARS
    text = pending_text("net.fetch", {"url": url, "offset": 10 ** 4299, "sha256": "b" * 64})
    assert "TAIL" in text and "...[+" not in text

def test_pending_does_not_change_anything(waiting):
    w, action_id = waiting
    type_(w, "pending")
    assert w.bus.pending_approvals() == [action_id]

def test_approve_runs_the_action_and_reports_the_status(waiting):
    w, action_id = waiting
    assert type_(w, f"approve {action_id}") == f"ok approve {action_id} status=executed\n"
    assert not (w.root / FILE).exists()

def test_approve_records_the_human_as_the_approver(waiting, events):
    w, action_id = waiting
    type_(w, f"approve {action_id}")
    approved = [e["data"] for e in events("approval") if e["data"]["event"] == "approved"]
    assert [d["by"] for d in approved if d["action_id"] == action_id] == [HUMAN_ID]

def test_approve_sends_the_result_back_to_the_agent(waiting):
    w, action_id = waiting
    type_(w, f"approve {action_id}")
    w.bus.run()
    assert len(w.coder.received) == 2

def test_approve_rest_reports_the_status(waiting):
    w, action_id = waiting
    assert type_(w, f"approve-rest {action_id}") == f"ok approve-rest {action_id} status=executed\n"

def test_deny_keeps_the_file_and_tells_the_agent(waiting):
    w, action_id = waiting
    assert type_(w, f"deny {action_id}") == f"ok deny {action_id}\n"
    w.bus.run()
    assert (w.root / FILE).exists()
    assert "denied" in w.coder.received[1][0].body

def test_deny_pause_also_pauses_the_agent(waiting):
    w, action_id = waiting
    assert type_(w, f"deny-pause {action_id}") == f"ok deny-pause {action_id}\n"
    w.bus.post_human("coder_1", "again", "task_2")
    w.bus.run()
    assert len(w.coder.received) == 1
    assert w.bus.held >= 1

def test_pause_holds_messages_and_resume_releases_them(world):
    w = world()
    assert type_(w, "pause coder_1") == "ok pause coder_1\n"
    start(w)
    assert w.coder.received == []
    assert type_(w, "resume coder_1") == "ok resume coder_1\n"
    w.bus.run()
    assert len(w.coder.received) == 1

def test_kill_stops_the_agent_for_good(world):
    w = world()
    assert type_(w, "kill coder_1") == "ok kill coder_1\n"
    with pytest.raises(BusError) as info:
        w.bus.post_human("coder_1", "go", "task_1")
    assert info.value.code == "agent_killed"

def test_state_reports_the_task_state(waiting):
    w, _ = waiting
    assert type_(w, "state task_1") == "ok state task_1 waiting_approval\n"

def test_resume_task_lifts_a_hop_pause(world):
    w = world(coder=lambda m, c: [say("lead_1")], lead=lambda m, c: [say("coder_1")], max_hop=2)
    start(w)
    assert w.bus.task_state("task_1") == "paused_budget"
    assert type_(w, "resume-task task_1 3") == "ok resume-task task_1 3\n"
    assert w.bus.task_state("task_1") == "running"

def test_raise_budget_lifts_a_tool_pause(world):
    w = world(coder=[[act("fs.read", path=FILE), act("fs.read", path=FILE)]], max_calls=1)
    start(w)
    assert w.bus.task_state("task_1") == "paused_budget"
    assert type_(w, "raise-budget coder task_1 5") == "ok raise-budget coder task_1 total=5\n"
    assert w.bus.task_state("task_1") == "running"

@pytest.mark.parametrize("line, code", [
    ("pause nobody", "unknown_agent"),
    ("resume nobody", "unknown_agent"),
    ("kill nobody", "unknown_agent"),
    ("killtask nope", "unknown_task"),
    ("resume coder_1", "bad_state"),
    ("state nope", "unknown_task"),
    ("resume-task nope 1", "unknown_task"),
    ("raise-budget coder nope 1", "unknown_task"),
])
def test_refusals_from_the_bus_print_their_code(world, line, code):
    w = world()
    assert type_(w, line) == f"error {code}\n"

def test_approving_twice_is_refused(waiting):
    w, action_id = waiting
    type_(w, f"approve {action_id}")
    assert type_(w, f"approve {action_id}") == f"error unknown_request\n{action_id} is not waiting for approval\nnothing is waiting for approval\n"

@pytest.mark.parametrize("name", ["approve", "approve-rest", "deny", "deny-pause"])
def test_an_unknown_request_is_refused_by_the_bus(world, name):
    assert type_(world(), f"{name} nope").splitlines() == ["error unknown_request", "nope is not waiting for approval", "nothing is waiting for approval"]

def test_approving_while_the_agent_is_paused_is_refused_and_keeps_the_request(waiting):
    w, action_id = waiting
    type_(w, "pause coder_1")
    assert type_(w, f"approve {action_id}") == "error bad_state\n"
    assert w.bus.pending_approvals() == [action_id]

# ---------- serve ----------

class IdleQueue(queue.Queue):
    """Hàng đợi lệnh giả: mỗi lần phải chờ lệnh thì gọi `on_idle`; từ lần thứ hai trở đi trả EOF."""
    def __init__(self, on_idle=lambda n: None, items=()):
        super().__init__()
        for item in items:
            self.put(item)
        self.idles = 0
        self.on_idle = on_idle

    def get_nowait(self):
        return super().get(block=False)

    def get(self, block=True, timeout=None):
        try:
            return super().get(block=False)
        except queue.Empty:
            self.idles += 1
            self.on_idle(self.idles)
            if self.idles >= 2:
                return EOF
            raise

def shutdown_reasons(events):
    return [e["data"]["reason"] for e in events("control") if e["data"].get("command") == "shutdown"]

def test_commands_waiting_in_the_queue_run_before_the_first_step(world, events):
    w = world()
    w.bus.post_human("coder_1", "go", "task_1")
    assert w.console.serve(IdleQueue(items=["quit"])) == 0
    assert w.coder.received == []
    assert shutdown_reasons(events) == ["quit"]

def test_end_of_input_finishes_the_queued_messages_then_stops(world, events):
    w = world()
    w.bus.post_human("coder_1", "a", "task_1")
    w.bus.post_human("coder_1", "b", "task_2")
    assert w.console.serve(IdleQueue(items=[EOF])) == 0
    assert len(w.coder.received) == 2
    assert shutdown_reasons(events) == ["eof"]

def test_a_command_typed_during_a_step_runs_before_the_next_step(world):
    lines = IdleQueue()
    w = world(coder=lambda m, c: lines.put("pause lead_1") or [say("lead_1")])
    w.bus.post_human("coder_1", "go", "task_1")
    assert w.console.serve(lines) == 0
    assert w.lead.received == []
    assert "ok pause lead_1" in w.out.getvalue()

def test_an_idle_wake_up_expires_stale_requests_and_tells_the_agent(world):
    w = world(coder=[[act("fs.delete", path=FILE)]], ttl=10)
    start(w)
    lines = IdleQueue(on_idle=lambda n: setattr(w.clock, "now", w.clock.now + 100) if n == 1 else None)
    assert w.console.serve(lines, idle=0.01) == 0
    assert w.bus.pending_approvals() == []
    assert len(w.coder.received) == 2
    assert "expired" in w.coder.received[1][0].body

def test_an_idle_wake_up_with_nothing_to_do_raises_no_alert(world, alerts):
    w = world()
    assert w.console.serve(IdleQueue(), idle=0.01) == 0
    assert alerts() == []

def test_a_backlog_of_messages_raises_no_max_steps_alert(world, alerts):
    w = world(coder=lambda m, c: [say("lead_1"), say("lead_1")])
    w.bus.post_human("coder_1", "go", "task_1")
    assert w.console.serve(IdleQueue(items=[EOF])) == 0
    assert len(w.lead.received) == 2
    assert alerts("max_steps_reached") == []

def test_a_refused_command_does_not_stop_the_loop(world):
    w = world()
    assert w.console.serve(IdleQueue(items=["approve nope", "bogus", "pending", EOF])) == 0
    lines = w.out.getvalue().splitlines()
    assert lines[0] == "error unknown_request" and lines[3:5] == ["error unknown_command", "no pending requests"]
    assert len(lines) == 6 and lines[5].startswith("anchor ")

def test_a_fatal_error_in_run_stops_with_exit_1_and_names_the_code():
    bus, out, console = fake_console()
    bus.pending = 1
    bus.errors["step"] = GatewayError("log_failed", MARKER)
    assert console.serve(IdleQueue()) == 1
    assert "log_failed" in out.getvalue()
    assert MARKER not in out.getvalue()

def test_a_log_error_in_run_stops_with_exit_1():
    bus, out, console = fake_console()
    bus.pending = 1
    bus.errors["step"] = AuditLogError("bad_entry", MARKER)
    assert console.serve(IdleQueue()) == 1
    assert "bad_entry" in out.getvalue()
    assert MARKER not in out.getvalue()

def test_a_fatal_error_in_a_command_stops_with_exit_1():
    bus, out, console = fake_console()
    bus.errors["approve"] = GatewayError("effect_unlogged", "x")
    assert console.serve(IdleQueue(items=["approve gw_1"])) == 1
    assert "effect_unlogged" in out.getvalue()

def test_a_fatal_stop_survives_a_log_that_cannot_record_the_shutdown():
    bus, out, console = fake_console(log=FakeLog(fail=True))
    bus.pending = 1
    bus.errors["step"] = GatewayError("log_failed", "x")
    assert console.serve(IdleQueue()) == 1

def test_interrupt_stops_with_exit_130_and_records_it():
    log = FakeLog()
    bus, out, console = fake_console(log=log)
    bus.pending = 1
    bus.errors["step"] = KeyboardInterrupt()
    assert console.serve(IdleQueue()) == 130
    assert ("control", {"command": "shutdown", "reason": "interrupt"}) in log.entries

def test_a_quit_that_cannot_be_recorded_exits_1():
    bus, out, console = fake_console(log=FakeLog(fail=True))
    assert console.serve(IdleQueue(items=["quit"])) == 1

def test_a_stop_after_a_fatal_error_is_recorded_as_such():
    log = FakeLog()
    bus, out, console = fake_console(log=log)
    bus.pending = 1
    bus.errors["step"] = GatewayError("log_failed", "x")
    console.serve(IdleQueue())
    assert ("control", {"command": "shutdown", "reason": "fatal"}) in log.entries

# ---------- đọc lệnh từ luồng vào ----------

def drain(lines):
    items = []
    while True:
        item = lines.get(timeout=5)
        items.append(item)
        if item is EOF:
            return items

def test_reader_delivers_lines_without_newline_then_eof():
    assert drain(start_reader(io.StringIO("a\nb\n"))) == ["a", "b", EOF]

def test_reader_delivers_a_last_line_that_has_no_newline():
    assert drain(start_reader(io.StringIO("a\nb"))) == ["a", "b", EOF]

def test_reader_delivers_eof_for_empty_input():
    assert drain(start_reader(io.StringIO(""))) == [EOF]

def test_reader_cuts_an_overlong_line_and_drops_the_rest_of_it():
    items = drain(start_reader(io.StringIO("x" * 100_000 + "\nok\n")))
    assert len(items[0]) == MAX_LINE + 1
    assert items[1:] == ["ok", EOF]

def drain_quietly(stream, monkeypatch):
    """Như `drain`, nhưng đòi luồng đọc kết thúc mà không có ngoại lệ chưa bắt."""
    raised = []
    monkeypatch.setattr(threading, "excepthook", lambda args: raised.append(args.exc_type))
    before = threading.active_count()
    items = drain(start_reader(stream))
    deadline = time.monotonic() + 5
    while threading.active_count() > before and time.monotonic() < deadline:
        time.sleep(0.01)
    assert raised == []
    return items

def test_reader_stops_cleanly_on_undecodable_input(monkeypatch):
    stream = io.TextIOWrapper(io.BytesIO(b"ok\n\xff\xfe\nlater\n"), encoding="utf-8", errors="strict")
    items = drain_quietly(stream, monkeypatch)
    assert items[-1] is EOF
    assert "later" not in items

def test_reader_stops_cleanly_when_the_stream_is_closed(monkeypatch):
    stream = io.StringIO("a\n")
    stream.close()
    assert drain_quietly(stream, monkeypatch) == [EOF]

# ---------- model, models, usage ----------

class FakeLlm(LlmAdapter):
    """Adapter model giả: không gọi gì cả, chỉ để Console đọc và đổi cài đặt."""
    def __init__(self, models=(), **kwargs):
        options = {"agent_id": "coder_1", "role": Role.CODER, "kind": "fake", "model": "m1", "effort": "medium",
                   "actions": ("fs.read",), "log": FakeLog()}
        options.update(kwargs)
        super().__init__(**options)
        self.models = list(models)

    def _complete(self, system, messages, model, effort, timeout):
        return output_text()

    def available_models(self):
        return list(self.models)

def llm_console(**adapters):
    log = FakeLog()
    bus, out, console = fake_console(log=log, adapters=adapters)
    return out, console, log, adapters

def test_model_shows_the_current_settings():
    out, console, log, _ = llm_console(coder_1=FakeLlm())
    console.handle("model coder_1")
    assert out.getvalue() == "ok model coder_1 kind=fake model=m1 effort=medium\n"
    assert log.entries == []

def test_model_shows_a_dash_when_there_is_no_effort():
    out, console, _, _ = llm_console(coder_1=FakeLlm(effort=None))
    console.handle("model coder_1")
    assert out.getvalue().endswith("effort=-\n")

def test_model_changes_the_model_and_the_effort_and_records_it():
    out, console, log, adapters = llm_console(coder_1=FakeLlm())
    console.handle("model coder_1 m2 high")
    assert out.getvalue() == "ok model coder_1 kind=fake model=m2 effort=high\n"
    assert (adapters["coder_1"].model, adapters["coder_1"].effort) == ("m2", "high")
    assert log.entries == [("control", {"command": "model", "agent": "coder_1", "model": "m2", "effort": "high", "by": HUMAN_ID})]

def test_model_without_effort_keeps_the_current_one():
    out, console, log, adapters = llm_console(coder_1=FakeLlm())
    console.handle("model coder_1 m2")
    assert adapters["coder_1"].effort == "medium"
    assert log.entries[0][1]["effort"] == "medium"

def test_ultra_is_refused_and_nothing_changes():
    out, console, log, adapters = llm_console(coder_1=FakeLlm())
    console.handle("model coder_1 m2 ultra")
    assert out.getvalue() == "error effort_not_allowed\n"
    assert adapters["coder_1"].model == "m1"
    assert log.entries == []

def test_ultra_works_when_the_adapter_allows_it():
    out, console, _, adapters = llm_console(coder_1=FakeLlm(allow_ultra=True))
    console.handle("model coder_1 m2 ultra")
    assert adapters["coder_1"].effort == "ultra"

@pytest.mark.parametrize("line, code", [
    ("model nobody", "unknown_agent"),
    ("model nobody m2", "unknown_agent"),
    ("model lead_1 m2", "not_supported"),
])
def test_model_refuses_agents_that_have_no_model(line, code):
    out, console, log, _ = llm_console(coder_1=FakeLlm(), lead_1=MockAgent([]))
    console.handle(line)
    assert out.getvalue() == f"error {code}\n"
    assert log.entries == []

def test_model_without_any_adapters_is_unknown_agent():
    bus, out, console = fake_console()
    console.handle("model coder_1")
    assert out.getvalue() == "error unknown_agent\n"

def test_models_lists_each_agents_models_sorted():
    out, console, _, _ = llm_console(coder_1=FakeLlm(models=["b", "a"]), lead_1=FakeLlm(agent_id="lead_1", role=Role.LEAD, models=["c"]), mock_1=MockAgent([]))
    console.handle("models")
    assert out.getvalue().splitlines() == ["coder_1 a", "coder_1 b", "lead_1 c"]

def test_models_says_so_when_nothing_is_listed():
    out, console, _, _ = llm_console(coder_1=FakeLlm())
    console.handle("models")
    assert out.getvalue() == "no models listed\n"

def test_models_neutralizes_escapes_in_names():
    out, console, _, _ = llm_console(coder_1=FakeLlm(models=["x\x1b[2J"]))
    console.handle("models")
    assert "\x1b" not in out.getvalue()

def test_usage_shows_one_line_per_model_agent():
    out, console, _, adapters = llm_console(lead_1=FakeLlm(agent_id="lead_1", role=Role.LEAD, effort=None, max_calls=5), coder_1=FakeLlm(), mock_1=MockAgent([]))
    console.handle("usage")
    assert out.getvalue().splitlines() == [
        "coder_1 kind=fake model=m1 effort=medium calls=0/20 circuit=closed",
        "lead_1 kind=fake model=m1 effort=- calls=0/5 circuit=closed",
    ]

def test_usage_counts_calls():
    out, console, _, adapters = llm_console(coder_1=FakeLlm())
    adapters["coder_1"].receive(
        Message(id="msg_001", from_="human", to="coder_1", type=MessageType.TASK, trust=TrustLevel.HUMAN, body="x", refs=(), task_id="task_1", hop=0),
        AgentContext(agent_id="coder_1", role=Role.CODER, task_id="task_1", tainted=False),
    )
    console.handle("usage")
    assert "calls=1/20" in out.getvalue()

def test_usage_shows_the_turns_only_when_the_program_reports_them():
    out, console, _, adapters = llm_console(coder_1=FakeLlm(), lead_1=FakeLlm(agent_id="lead_1", role=Role.LEAD))
    adapters["coder_1"].describe = lambda: {"kind": "fake", "model": "m1", "effort": None, "calls": 3, "max_calls": 8,
                                            "circuit": "closed", "turns": 4}
    console.handle("usage")
    assert out.getvalue().splitlines() == [
        "coder_1 kind=fake model=m1 effort=- calls=3/8 turns=4 circuit=closed",
        "lead_1 kind=fake model=m1 effort=medium calls=0/20 circuit=closed",
    ]

def test_usage_says_so_without_model_agents():
    out, console, _, _ = llm_console(mock_1=MockAgent([]))
    console.handle("usage")
    assert out.getvalue() == "no model adapters\n"

def test_help_lists_the_model_commands():
    bus, out, console = fake_console()
    console.handle("help")
    for name in ("model", "models", "usage"):
        assert name in out.getvalue()

# ---------- cờ --model và --effort lúc khởi động ----------

def test_overrides_set_the_model_and_the_effort_and_record_one_event_each():
    log = FakeLog()
    adapters = {"coder_1": FakeLlm(), "lead_1": FakeLlm(agent_id="lead_1", role=Role.LEAD)}
    apply_overrides(adapters, log, {"coder_1": "m2"}, {"coder_1": "high", "lead_1": "low"})
    assert (adapters["coder_1"].model, adapters["coder_1"].effort) == ("m2", "high")
    assert (adapters["lead_1"].model, adapters["lead_1"].effort) == ("m1", "low")
    assert log.entries == [
        ("control", {"command": "model", "agent": "coder_1", "model": "m2", "effort": "high", "by": HUMAN_ID}),
        ("control", {"command": "model", "agent": "lead_1", "model": "m1", "effort": "low", "by": HUMAN_ID}),
    ]

def test_overrides_with_nothing_to_change_record_nothing():
    log = FakeLog()
    apply_overrides({"coder_1": FakeLlm()}, log, {}, {})
    assert log.entries == []

@pytest.mark.parametrize("models, efforts", [({"nobody": "m2"}, {}), ({}, {"nobody": "low"}), ({"mock_1": "m2"}, {})])
def test_overrides_for_an_unknown_or_non_model_agent_are_refused(models, efforts):
    with pytest.raises(ScenarioError) as info:
        apply_overrides({"coder_1": FakeLlm(), "mock_1": MockAgent([])}, FakeLog(), models, efforts)
    assert info.value.code == "scenario_invalid"

@pytest.mark.parametrize("models, efforts, code", [({"coder_1": "-x"}, {}, "bad_model"), ({}, {"coder_1": "bogus"}, "bad_effort"), ({}, {"coder_1": "ultra"}, "effort_not_allowed")])
def test_overrides_with_bad_values_are_refused_and_change_nothing(models, efforts, code):
    log = FakeLog()
    adapters = {"coder_1": FakeLlm()}
    with pytest.raises(AdapterError) as info:
        apply_overrides(adapters, log, models, efforts)
    assert info.value.code == code
    assert (adapters["coder_1"].model, adapters["coder_1"].effort) == ("m1", "medium")
    assert log.entries == []

# ---------- hủy khi kill hoặc quit (7b-4) ----------

def test_the_reader_passes_every_line_to_on_line_in_order():
    seen = []
    items = drain(start_reader(io.StringIO("a\nb\n"), seen.append))
    assert items == ["a", "b", EOF]
    assert seen == ["a", "b"]

def test_the_reader_calls_on_line_before_the_line_is_queued():
    seen = []

    def slow(line):
        time.sleep(0.3)
        seen.append(line)

    lines = start_reader(io.StringIO("a\n"), slow)
    assert lines.get(timeout=5) == "a"
    assert seen == ["a"]

def test_the_reader_calls_on_line_from_its_own_thread():
    threads = []
    drain(start_reader(io.StringIO("a\n"), lambda line: threads.append(threading.current_thread())))
    assert threads and threads[0] is not threading.current_thread()

def test_a_failing_on_line_does_not_stop_the_reader(monkeypatch):
    seen = []

    def failing(line):
        seen.append(line)
        raise RuntimeError(line)

    raised = []
    monkeypatch.setattr(threading, "excepthook", lambda args: raised.append(args.exc_type))
    assert drain(start_reader(io.StringIO("a\nb\n"), failing)) == ["a", "b", EOF]
    assert seen == ["a", "b"]
    assert raised == []

def test_on_line_gets_the_same_cut_line_as_the_queue():
    seen = []
    items = drain(start_reader(io.StringIO("x" * 100_000 + "\nok\n"), seen.append))
    assert seen == items[:2]
    assert len(seen[0]) == MAX_LINE + 1

def urgent_console(**adapters):
    bus, out, console = fake_console(log=FakeLog(), adapters=adapters)
    return bus, out, console

def test_urgent_kill_cancels_that_agents_adapter_only():
    coder, lead = FakeLlm(), FakeLlm(agent_id="lead_1")
    _, _, console = urgent_console(coder_1=coder, lead_1=lead)
    console.urgent("kill coder_1")
    assert coder.cancel_event.is_set()
    assert not lead.cancel_event.is_set()

def test_urgent_quit_cancels_every_model_adapter():
    coder, lead = FakeLlm(), FakeLlm(agent_id="lead_1")
    _, _, console = urgent_console(coder_1=coder, lead_1=lead)
    console.urgent("quit")
    assert coder.cancel_event.is_set() and lead.cancel_event.is_set()

def test_urgent_accepts_extra_whitespace():
    coder = FakeLlm()
    _, _, console = urgent_console(coder_1=coder)
    console.urgent("  kill   coder_1 \t")
    assert coder.cancel_event.is_set()

def test_urgent_kill_twice_is_harmless():
    coder = FakeLlm()
    _, _, console = urgent_console(coder_1=coder)
    console.urgent("kill coder_1")
    console.urgent("kill coder_1")
    assert coder.cancel_event.is_set()

@pytest.mark.parametrize("line", [
    "pause coder_1", "resume coder_1", "kill lead_1", "kill", "kill coder_1 extra", "kill bad!id", "kill coder_1\x00",
    "KILL coder_1", "quit now", "approve gw_1", "pending", "state task_1", "model coder_1", "model coder_1 m2",
    "models", "usage", "help", "task coder_1 task_1 go", "bogus", "", "   ", "x" * 500, "kill " + "x" * 500, "kill\ncoder_1",
])
def test_urgent_ignores_everything_except_kill_of_a_known_agent_and_quit(line):
    coder = FakeLlm()
    _, _, console = urgent_console(coder_1=coder)
    console.urgent(line)
    assert not coder.cancel_event.is_set()

def test_urgent_ignores_an_agent_that_is_not_a_model_adapter():
    coder = FakeLlm()
    _, _, console = urgent_console(coder_1=coder, mock_1=object())
    console.urgent("kill mock_1")
    console.urgent("quit")
    assert coder.cancel_event.is_set()

def test_urgent_with_no_adapters_does_nothing():
    _, _, console = fake_console()
    console.urgent("kill coder_1")
    console.urgent("quit")

def test_urgent_survives_an_adapter_whose_cancel_fails():
    class Broken(FakeLlm):
        def cancel(self):
            raise RuntimeError(MARKER)

    coder = FakeLlm(agent_id="lead_1")
    _, _, console = urgent_console(coder_1=Broken(), lead_1=coder)
    console.urgent("quit")
    assert coder.cancel_event.is_set()

def test_urgent_writes_nothing_to_the_log_or_the_output_and_does_not_touch_the_bus():
    coder = FakeLlm()
    bus, out, console = fake_console(log=(log := FakeLog()), adapters={"coder_1": coder})
    console.urgent("kill coder_1")
    console.urgent("quit")
    assert (log.entries, out.getvalue(), bus.calls) == ([], "", [])

def test_the_kill_command_itself_still_goes_through_the_bus_after_urgent():
    coder = FakeLlm()
    bus, out, console = fake_console(log=FakeLog(), adapters={"coder_1": coder})
    console.urgent("kill coder_1")
    console.handle("kill coder_1")
    assert bus.calls == [("kill", "coder_1")]
    assert out.getvalue() == "ok kill coder_1\n"

def test_urgent_never_calls_cancel_on_something_that_is_not_a_model_adapter():
    class Spy:
        cancelled = 0

        def cancel(self):
            self.cancelled += 1

    spy = Spy()
    _, _, console = urgent_console(mock_1=spy)
    console.urgent("kill mock_1")
    console.urgent("quit")
    assert spy.cancelled == 0

# ---------- task và say với bus thật ----------

def messages_to(agent):
    return [m for m, _ in agent.received]

def test_task_gives_the_agent_a_human_task_message(world, events):
    w = world()
    assert "ok task coder_1 task_2" in type_(w, "task coder_1 task_2 write a file")
    w.bus.run()
    (message,) = messages_to(w.coder)
    assert (message.from_, message.type, message.trust) == (HUMAN_ID, MessageType.TASK, TrustLevel.HUMAN)
    assert (message.task_id, message.body, message.hop) == ("task_2", "write a file", 0)
    logged = [e["data"] for e in events("message")]
    assert [(d["from"], d["to"], d["body"]) for d in logged] == [(HUMAN_ID, "coder_1", "write a file")]

def test_say_gives_the_agent_a_human_question_message(world):
    w = world()
    start(w)
    assert "ok say lead_1 task_1" in type_(w, "say lead_1 task_1 is it done?")
    w.bus.run()
    (message,) = messages_to(w.lead)
    assert (message.from_, message.type, message.trust) == (HUMAN_ID, MessageType.QUESTION, TrustLevel.HUMAN)
    assert (message.task_id, message.body) == ("task_1", "is it done?")

@pytest.mark.parametrize("name", ["task", "say"])
def test_a_killed_agent_is_refused_and_the_console_keeps_working(world, name):
    w = world()
    type_(w, "kill coder_1")
    assert type_(w, f"{name} coder_1 task_1 hi") == "error agent_killed\n"
    assert "ok state task_1" not in type_(w, "pending")
    assert type_(w, "pause lead_1") == "ok pause lead_1\n"

@pytest.mark.parametrize("name", ["task", "say"])
def test_an_unknown_agent_is_refused_with_its_code_only(world, name):
    w = world()
    assert type_(w, f"{name} ghost_1 task_1 {MARKER}") == "error unknown_recipient\n"

def test_a_task_typed_while_running_is_delivered_by_the_serve_loop(world):
    lines = IdleQueue(items=["task lead_1 task_9 please review"])
    w = world()
    assert w.console.serve(lines) == 0
    (message,) = messages_to(w.lead)
    assert (message.task_id, message.body, message.trust) == ("task_9", "please review", TrustLevel.HUMAN)

def test_help_lists_task_and_say():
    _, out, console = fake_console()
    console.handle("help")
    assert "task <agent>" in out.getvalue()
    assert "say <agent>" in out.getvalue()

# ---------- neo hash cuối lúc tắt phiên (quyết định #1) ----------

@pytest.mark.parametrize("script, expected_code", [(["quit"], 0), ([EOF], 0)])
def test_a_clean_stop_prints_the_anchor_of_the_shutdown_entry(script, expected_code):
    log = FakeLog()
    bus, out, console = fake_console(log=log)
    assert console.serve(IdleQueue(items=script)) == expected_code
    assert out.getvalue().splitlines()[-1] == "anchor 1 " + "f" * 64

def test_an_interrupt_prints_the_anchor_too():
    bus, out, console = fake_console()
    bus.pending = 1
    bus.errors["step"] = KeyboardInterrupt()
    assert console.serve(IdleQueue()) == 130
    assert out.getvalue().splitlines()[-1].startswith("anchor 1 ")

def test_a_fatal_stop_prints_the_anchor_too():
    bus, out, console = fake_console()
    bus.pending = 1
    bus.errors["step"] = GatewayError("log_failed", "x")
    assert console.serve(IdleQueue()) == 1
    assert out.getvalue().splitlines()[-1].startswith("anchor 1 ")

def test_no_anchor_is_printed_when_the_shutdown_could_not_be_recorded():
    bus, out, console = fake_console(log=FakeLog(fail=True))
    assert console.serve(IdleQueue(items=["quit"])) == 1
    assert "anchor" not in out.getvalue()

def test_the_printed_anchor_is_exactly_the_last_line_of_the_real_log(world, log_path):
    w = world()
    assert w.console.serve(IdleQueue(items=["quit"])) == 0
    last = json.loads(log_path.read_text(encoding="utf-8").splitlines()[-1])
    anchor = [line for line in w.out.getvalue().splitlines() if line.startswith("anchor ")]
    assert anchor == [f"anchor {last['seq']} {last['hash']}"]
    assert last["data"]["command"] == "shutdown"

def test_pause_all_and_resume_all_stop_and_release_every_agent_through_the_real_bus(world):
    w = world()
    assert type_(w, "pause all").strip() == "ok pause all"
    w.bus.post_human("coder_1", "go", "task_1")
    w.bus.run()
    assert w.coder.received == []
    assert type_(w, "resume all").strip() == "ok resume all"
    w.bus.run()
    assert len(w.coder.received) == 1

def test_a_second_pause_all_is_refused_with_its_code_and_does_not_stop_the_loop(world):
    w = world()
    type_(w, "pause all")
    assert type_(w, "pause all").strip() == "error bad_state"

def test_the_console_still_takes_commands_after_pause_all_has_held_every_message(world):
    w = world()
    w.bus.post_human("coder_1", "go", "task_1")
    assert w.console.serve(IdleQueue(items=["pause all", "pending", "resume all", "quit"])) == 0
    lines = w.out.getvalue().splitlines()
    assert lines[:3] == ["ok pause all", "no pending requests", "ok resume all"]

# ---------- killtask (quyết định #2 phần 2) ----------

def test_killtask_closes_the_task_and_later_messages_are_refused(world):
    w = world()
    start(w)
    assert type_(w, "killtask task_1") == "ok killtask task_1\n"
    assert type_(w, "state task_1") == "ok state task_1 killed\n"
    assert type_(w, "say coder_1 task_1 hi") == "error task_killed\n"
    assert type_(w, "killtask task_1") == "error bad_state\n"

def test_killtask_cancels_the_waiting_request_and_keeps_the_file(waiting):
    w, action_id = waiting
    assert type_(w, "killtask task_1") == "ok killtask task_1\n"
    assert type_(w, "pending") == "no pending requests\n"
    assert type_(w, f"approve {action_id}").startswith("error unknown_request\n")
    assert (w.root / FILE).exists()

@pytest.mark.parametrize("line", ["killtask task_1", "killtask coder_1"])
def test_urgent_ignores_killtask(line):
    coder = FakeLlm()
    _, _, console = urgent_console(coder_1=coder)
    console.urgent(line)
    assert not coder.cancel_event.is_set()

# ---------- bản nháp chưa áp dụng lúc thoát ----------

class DraftGateway(FakeGateway):
    def __init__(self, drafts):
        super().__init__()
        self._drafts = drafts

    def unapplied(self):
        if isinstance(self._drafts, Exception):
            raise self._drafts
        return self._drafts

def finish_with(drafts, fail=False):
    lines, out = queue.Queue(), io.StringIO()
    lines.put("quit")
    code = Console(FakeBus(), DraftGateway(drafts), FakeLog(fail), out).serve(lines)
    return code, out.getvalue().splitlines()

def test_the_exit_lists_every_unapplied_draft_before_the_anchor():
    code, lines = finish_with((("task_1", "/w/one"), ("task_2", "/w/two")))
    assert code == 0 and lines[:3] == ["note: 2 draft(s) not applied; to go on later, run the same command with --resume <task>", "  task_1 /w/one", "  task_2 /w/two"]
    assert lines[3].startswith("anchor ") and len(lines) == 4

def test_the_folder_of_an_unapplied_draft_is_escaped():
    _, lines = finish_with((("task_1", "/w/\x1b[31m\nx"),))
    assert len(lines) == 3 and "\x1b" not in lines[1]

def test_the_exit_lists_drafts_even_when_the_log_fails():
    code, lines = finish_with((("task_1", "/w/one"),), fail=True)
    assert code == 1 and "  task_1 /w/one" in lines and not any(line.startswith("anchor") for line in lines)

def test_a_failure_to_list_drafts_does_not_change_the_exit():
    code, lines = finish_with(RuntimeError(MARKER))
    assert code == 0 and len(lines) == 1 and lines[0].startswith("anchor ")

# ---------- báo cáo cuối của Lead (bước 4A) ----------

def serve_all(w, *lines):
    source = queue.Queue()
    for line in (*lines, EOF):
        source.put(line)
    return w.console.serve(source, idle=0.01)

def ending(body):
    return [[act("task.report", body=body)]]

def test_the_final_report_is_shown_once_with_what_to_do_next(world):
    w = world(lead=ending("first\nsecond"))
    assert serve_all(w, "task lead_1 task_1 go", "state task_1") == 0
    text = w.out.getvalue()
    assert text.count("report task_1 from=lead_1 dropped=0") == 1
    assert "\n  | first\n  | second\n" in text
    assert "not checked by the harness" in text and "warning" not in text

def test_a_report_with_changes_points_to_the_review(world):
    w = world(drafts=True, coder=[[act("fs.write", path=FILE, content="y"), say("lead_1")]], lead=ending("done"))
    serve_all(w, "task coder_1 task_1 go")
    assert "next: changes task_1, then apply or discard; task or say reopens it\n" in w.out.getvalue()

def test_a_report_without_changes_does_not_suggest_discard(world):
    w = world(drafts=True, lead=ending("done"))
    serve_all(w, "task lead_1 task_1 go")
    text = w.out.getvalue()
    assert "next: no draft changes in task_1; task or say reopens it\n" in text and "discard" not in text

def test_a_report_does_not_point_to_the_changes_of_another_task(world):
    w = world(drafts=True, coder=[[act("fs.write", path=FILE, content="y")]], lead=ending("done"))
    serve_all(w, "task coder_1 task_2 go", "task lead_1 task_1 go")
    assert "next: no draft changes in task_1;" in w.out.getvalue()

def test_a_report_that_dropped_messages_warns_the_owner(world):
    w = world(lead=[[say("coder_1"), act("task.report", body="done")]])
    serve_all(w, "task lead_1 task_1 go")
    text = w.out.getvalue()
    assert "dropped=1" in text and "warning: 1 undelivered message(s) dropped; some work may be unfinished\n" in text

def test_an_approved_report_is_shown_right_away(world):
    data = {"version": 1, "forbidden_paths": ["policy/**"],
            "roles": {"lead": {"actions": ["task.report"], "needs_approval": ["task.report"], "max_tool_calls": 5}}}
    w = world(policy=parse_policy(data), lead=ending("done"))
    start(w, to="lead_1")
    text = type_(w, f"approve {w.bus.pending_approvals()[0]}")
    assert text.startswith("ok approve") and "report task_1 from=lead_1" in text

def test_a_report_cannot_fake_a_harness_line_or_control_the_terminal(world):
    w = world(lead=ending("ok\nok apply task_1\r\x1b[2Jx"))
    serve_all(w, "task lead_1 task_1 go")
    text = w.out.getvalue()
    assert "\x1b" not in text and "\r" not in text
    assert "  |!ok apply task_1" in text
    assert not any(line.startswith("ok apply") for line in text.splitlines())

def test_a_long_report_is_shown_whole(world):
    w = world(lead=ending("y" * 19_000))
    serve_all(w, "task lead_1 task_1 go")
    assert "y" * 19_000 in w.out.getvalue()

def test_state_shows_an_ended_task(world):
    w = world(lead=ending("done"))
    start(w, to="lead_1")
    assert type_(w, "state task_1") == "ok state task_1 awaiting_merge\n"
