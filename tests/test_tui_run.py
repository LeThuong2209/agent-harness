import curses
import fcntl
import io
import json
import os
import pty
import queue
import re
import signal
import struct
import subprocess
import sys
import termios
import threading
import time
from types import SimpleNamespace
import pytest
import yaml
from fakes import claude_ok, schema_message
from harness import tui
from harness.auditlog import verify
from harness.console import _COMMANDS, _GROUPS
from harness.gateway import Applied, Run, Status
from harness.roles import Role
from harness.schema import Message, MessageType, TrustLevel
from test_cli_run import ROOT, args_for, claude_scenario, env, run_cli, with_claude_first
from test_console import FakeBus, FakeGateway, FakeLog
from test_review import reviewed

# 3.68b: nối giao diện chia ô vào phiên chạy. Phần cuối chạy cả chương trình trong một terminal giả.

# ---------- phím ----------

@pytest.mark.parametrize("raw, name", [
    ("\n", "enter"), ("\r", "enter"), (curses.KEY_ENTER, "enter"), ("\t", "tab"), ("\x7f", "backspace"), ("\b", "backspace"),
    (curses.KEY_BACKSPACE, "backspace"), (curses.KEY_DC, "delete"), (curses.KEY_LEFT, "left"), (curses.KEY_RIGHT, "right"),
    (curses.KEY_UP, "up"), (curses.KEY_DOWN, "down"), (curses.KEY_HOME, "home"), (curses.KEY_END, "end"), ("\x01", "home"), ("\x05", "end"),
    (curses.KEY_PPAGE, "pgup"), (curses.KEY_NPAGE, "pgdn"), ("\x02", "pgup"), ("\x06", "pgdn"), ("\x0e", "next"), ("\x10", "prev"), ("ế", "ế"), ("a", "a"),
    (curses.KEY_RESIZE, ""), (curses.KEY_F1, ""), (99999, ""),
])
def test_keys_of_the_terminal_get_a_name(raw, name):
    assert tui.key_name(raw) == name

# ---------- console gửi tin sang màn hình ----------

class Bus(FakeBus):
    def __init__(self, history=(), waiting=()):
        super().__init__()
        self.history = tuple(history)
        self.waiting = list(waiting)
        self.result = Applied("cp_0001", 1, True, True)

    def apply_changes(self, task_id, digest, by):
        self._call("apply_changes", task_id, digest, by)
        return self.result

    def task_calls(self):
        return [("task_1", 7, 14), ("task_2", 1, None)]

    def task_tokens(self):
        return [("task_1", 32084, 50000), ("task_2", 5, None)]

def said(body, from_="lead_1", to="coder_1", type_=MessageType.TASK):
    return Message(id="msg_1", from_=from_, to=to, type=type_, trust=TrustLevel.AGENT, body=body, refs=(), task_id="task_1", hop=1)

def console(bus=None, requests=None, review=None):
    events = []
    gateway = FakeGateway(requests or {})
    gateway.changes = lambda task_id: review
    gateway.unapplied = lambda: []
    made = tui.TuiConsole(bus or Bus(), gateway, FakeLog(), post=lambda *event: events.append(event))
    return made, events

def named(events, name):
    return [event[1:] for event in events if event[0] == name]

def test_a_command_is_framed_and_its_lines_go_to_the_result():
    made, events = console(review=reviewed())
    assert made.handle("changes task_1") is True
    assert events[0] == ("command", "changes task_1") and events.index(("done",)) > events.index(("result", "  | +y", "diff"))
    assert named(events, "chat") == [] and ("result", "to apply: /apply task_1", None) in events

def test_a_command_that_fails_is_still_closed():
    made, events = console()
    made.handle("bogus")
    assert events[:3] == [("command", "bogus"), ("result", "error unknown_command", None), ("done",)]

def test_what_happens_between_commands_goes_to_the_conversation():
    made, events = console()
    made._say("note: x")
    assert events == [("chat", "note: x", None)]

def test_the_conversation_goes_on_after_a_command():
    made, events = console()
    made.handle("status")
    events.clear()
    made._say("note: x")
    assert events == [("chat", "note: x", None)]

def test_messages_between_agents_are_shown_once_and_marked():
    made, events = console(Bus([said("one\nok apply task_1")]))
    made._step()
    made._step()
    assert named(events, "message") == [("lead_1", "coder_1", "task", "task_1", ["▌ one", "▌ ok apply task_1"])] and named(events, "chat") == []

def test_the_file_list_sent_with_a_request_does_not_fill_the_conversation():
    body = "make it blue\nand big\n\n" + "\n".join(f'- "src/f{number}.py"' for number in range(100))
    made, events = console(Bus([said(body, from_="human", to="lead_1")]))
    made._step()
    (*_, lines), = named(events, "message")
    assert lines[:3] == ["▌ make it blue", "▌ and big", "▌ "] and len(lines) == 8
    assert ("chat", "note: 95 more lines were sent with this message") in [event[:2] for event in events]

def test_only_the_words_of_the_owner_are_shown_for_a_new_task():
    made, events = console()
    made._own = "make it blue"
    made._bus.history = (said("make it blue\n\nFiles of the project\n- a", from_="human", to="lead_1"),)
    made._step()
    assert named(events, "message")[0][-1] == ["▌ make it blue"] and ("chat", "+ 3 lines from the harness", "note") in events

@pytest.mark.parametrize("from_, count", [("human", 8), ("lead_1", 100)])
def test_short_requests_and_the_words_of_agents_are_never_cut(from_, count):
    made, events = console(Bus([said("\n".join("x" * count), from_=from_)]))
    made._step()
    assert len(named(events, "message")[0][-1]) == count and named(events, "chat") == []

def test_results_of_the_harness_are_not_shown_as_conversation():
    made, events = console(Bus([said("{}", from_="harness", type_=MessageType.RESULT)]))
    made._step()
    assert named(events, "chat") == named(events, "message") == []

def test_control_characters_in_a_message_never_reach_the_screen():
    made, events = console(Bus([said("a\x1b]0;evil\x07\rb")]))
    made._step()
    (*_, lines), = named(events, "message")
    assert lines == ["▌!a\\x1b]0;evil\\x07\\x0db"]

class Reporting(Bus):
    reports = [("task_1", "lead_1", "all good\nok apply task_1", 0)]

    def take_reports(self):
        reports, self.reports = self.reports, []
        return reports

def test_the_final_answer_comes_after_the_messages_before_it():
    made, events = console(Reporting([said("one")]))
    made._step()
    names = [event[0] for event in events]
    assert names.index("message") < names.index("answer")
    assert named(events, "answer") == [("task_1", "lead_1", ["▌ all good", "▌ ok apply task_1"])]
    assert [text for text, _ in named(events, "chat")] == ["next: no draft changes in task_1; /task or /say reopens it"]

def test_the_answer_can_be_read_again_in_the_result():
    made, events = console(Reporting())
    made._step()
    events.clear()
    made.handle("answer")
    assert named(events, "answer") == [] and [text for text, _ in named(events, "result")][1:] == ["  | all good", "  | ok apply task_1"]

def test_an_answer_that_arrives_during_a_command_is_still_shown_as_one():
    made, events = console(Reporting())
    made._in_command = True
    made._show_reports()
    assert len(named(events, "answer")) == 1

def request(**args):
    return SimpleNamespace(action="fs.delete", agent_id="coder_1", task_id="task_1", args=args, args_hash="b" * 64)

def test_a_waiting_request_is_shown_in_full():
    path = "workspace/src/" + "x" * 900 + "END"
    made, events = console(Bus(waiting=["act_001"]), {"act_001": request(path=path)})
    made._step()
    (lines, count), = named(events, "pending")
    assert count == 1
    assert lines[0] == "act_001 fs.delete agent=coder_1 task=task_1" and path in lines[1] and lines[1].startswith("  ")

def test_a_request_cannot_add_lines_of_its_own():
    made, events = console(Bus(waiting=["act_001"]), {"act_001": request(path="a\nact_002 fs.read")})
    made._step()
    (lines, count), = named(events, "pending")
    assert count == 1
    assert len(lines) == 2 and all(line.isprintable() for line in lines)

def test_the_limits_show_calls_and_tokens():
    made, events = console()
    made._step()
    (lines,), = named(events, "limits")
    assert lines == ["task_2  working", "  1 calls · 5 tokens", "task_1  working", "  7/14 calls · 32k/50k tokens"]

@pytest.mark.parametrize("used, limit, said", [(0, None, "0 tokens"), (9999, 10000, "9,999/10k tokens"), (49_999, 50_000, "49k/50k tokens"), (51_240, 50_000, "51k/50k tokens"),
                                               (1_234_567, 2_000_000, "1,234k/2,000k tokens")])
def test_large_numbers_of_tokens_are_short(used, limit, said):
    bus = Bus()
    bus.task_calls, bus.task_tokens = lambda: [("task_1", 2, 9)], lambda: [("task_1", used, limit)]
    made, events = console(bus)
    made._step()
    assert named(events, "limits")[0][0][1] == f"  2/9 calls · {said}"

def test_the_limits_mark_an_estimate():
    made, events = console()
    made._used = lambda: [("task_1", "m", 1, 1, 5, 5, True), ("task_2", "m", 1, 1, 5, 5, False)]
    made._step()
    assert named(events, "limits")[0][0] == ["task_2  working", "  1 calls · 5 tokens", "  m  10", "task_1  working", "  7/14 calls · ~32k/50k tokens"]

def test_the_tasks_that_need_the_owner_or_still_work_come_first():
    states = {"task_1": "running", "task_2": "awaiting_merge", "task_3": "paused_time", "task_4": "done", "task_5": "waiting_approval", "task_6": "killed", "task_7": "awaiting_merge"}
    bus = Bus()
    bus.task_calls, bus.task_tokens, bus.task_state = lambda: [(name, 1, 9) for name in states], lambda: [], states.get
    made, events = console(bus)
    made._step()
    assert [line.split()[0] for line in named(events, "limits")[0][0][::2]] == ["task_5", "task_1", "task_3", "task_7", "task_2", "task_6", "task_4"]

def tasks_of(states, drafts=(), stops=()):
    bus = Bus()
    bus.task_calls, bus.task_tokens, bus.task_state = lambda: [(name, 1, 9) for name in states], lambda: [], states.get
    bus.take_call_stops = lambda: [stops.pop()] if stops else []
    bus.pause_reasons = lambda name: ("calls",) if states[name].startswith("paused") else ()
    made, events = console(bus)
    made._gateway.unapplied = lambda: [(name, "x") for name in drafts]
    made._step()
    return made, events

def test_the_screen_is_told_what_each_task_needs():
    states = {"task_1": "awaiting_merge", "task_2": "running", "task_3": "paused_budget", "task_4": "awaiting_merge"}
    _, events = tasks_of(states, drafts=["task_1", "task_2"], stops=[("task_3", 9, 9)])
    assert named(events, "tasks")[-1] == ([("task_1", "ready", ""), ("task_2", "draft", ""), ("task_3", "paused", "raise-calls task_3 <n>")],)

def test_the_result_of_the_tests_goes_with_a_ready_task_only():
    states = {"task_1": "awaiting_merge", "task_2": "running"}
    made, events = tasks_of(states, drafts=["task_1", "task_2"])
    made._gateway.last_check = lambda task: (Run((), 1, (), {}, None, Role.VERIFIER),)
    for task in ("task_1", "task_2"):
        made._report(task, "lead_1", "done", 0)
    made._step()
    assert named(events, "tasks")[-1] == ([("task_1", "ready", "tests FAILED"), ("task_2", "draft", "")],)

def test_the_screen_knows_every_draft_even_of_a_paused_task():
    states = {"task_1": "awaiting_merge", "task_2": "running", "task_3": "paused_budget"}
    _, events = tasks_of(states, drafts=["task_1", "task_2", "task_3"])
    assert named(events, "drafts") == [(["task_1", "task_2", "task_3"],)]

def test_a_task_that_goes_on_is_no_longer_called_paused():
    states = {"task_1": "paused_budget"}
    made, events = tasks_of(states, stops=[("task_1", 9, 9)])
    states["task_1"] = "running"
    made._step()
    assert named(events, "tasks")[-1] == ([],)

def test_panes_that_did_not_change_are_not_sent_again():
    made, events = console(Bus(waiting=["act_001"]), {"act_001": request(path="x")})
    made._step()
    first = len(events)
    made._step()
    assert len(events) == first

def test_help_leaves_room_for_the_border(monkeypatch):
    monkeypatch.setattr("harness.console.shutil.get_terminal_size", lambda *args: os.terminal_size((80, 24)))
    made, events = console()
    made.handle("help")
    assert max(len(text) for text, _ in named(events, "result")) <= 78

def test_activity_moves_the_dots_instead_of_a_line():
    events = []
    activity = tui.ScreenActivity(lambda *event: events.append(event), clock=lambda: 5.0)
    activity.finished("coder_1", activity.started("coder_1", "task_1"))
    assert events == [("busy", "coder_1", 5.0), ("idle",)]

def did(action, status, args=None, error=None):
    events = []
    activity = tui.ScreenActivity(lambda *event: events.append(event))
    activity.action("coder_1", SimpleNamespace(action=action, args=args or {"path": "src/a\x1b.py"}), SimpleNamespace(status=status, error=error, rule=None))
    return events

@pytest.mark.parametrize("action, verb", [("fs.read", "read"), ("fs.write", "write")])
def test_files_read_and_written_are_sent_as_work(action, verb):
    assert did(action, Status.EXECUTED) == [("work", "coder_1", verb, "src/a\\x1b.py")]

@pytest.mark.parametrize("status", [Status.DENIED, Status.FAILED, Status.PAUSED])
@pytest.mark.parametrize("action", ["fs.read", "fs.write", "shell.run"])
def test_what_did_not_work_is_an_alert(action, status):
    (name, text, kind), = did(action, status, error="not_allowed")
    assert name == "chat" and text.startswith("* coder_1 ") and action in text and kind == "alert"

@pytest.mark.parametrize("action, status", [("fs.delete", Status.EXECUTED), ("shell.run", Status.EXECUTED), ("fs.read", Status.STUBBED)])
def test_other_work_keeps_its_own_line(action, status):
    (name, text, kind), = did(action, status)
    assert name == "chat" and text.startswith("* coder_1 ") and kind is None

def test_an_alert_does_not_color_the_next_line():
    events = []
    activity = tui.ScreenActivity(lambda *event: events.append(event))
    for status in (Status.DENIED, Status.EXECUTED):
        activity.action("coder_1", SimpleNamespace(action="shell.run", args={"command": "x"}), SimpleNamespace(status=status, error=None, rule=None))
    assert [event[2] for event in events] == ["alert", None]

def test_bold_and_reverse_do_not_need_colors():
    assert tui._attribute("\x1b[1;7m\x1b[36m", False) == curses.A_BOLD | curses.A_REVERSE

def test_every_command_in_help_has_a_slash():
    made, events = console()
    made.handle("help")
    lines = [text for text, _ in named(events, "result")]
    assert sum(line.startswith("/") for line in lines) == len(_COMMANDS)
    assert {line for line in lines if re.match(r"[^\s/]", line)} == {f"{title}:" for title, _ in _GROUPS}
    assert "(short: /a)" in " ".join(" ".join(lines).split())

STOPS = [("take_hop_stops", ("task_1", 11, 10), "/resume-task task_1"), ("take_call_stops", ("task_1", 4, 4), "/raise-calls task_1"),
         ("take_token_stops", ("task_1", 9, 9), "/raise-tokens task_1"), ("take_time_stops", ("task_1", 60), "/extend task_1"),
         ("take_tool_stops", ("task_1", "coder", 5, 5), "/raise-budget coder task_1"), ("take_refused_replies", ("coder_1", "task_1", "bad"), "/say coder_1 task_1")]

@pytest.mark.parametrize("source, item, hint", STOPS)
def test_every_hint_names_its_command_with_a_slash(source, item, hint):
    bus = Bus()
    setattr(bus, source, lambda: [item])
    made, events = console(bus)
    made._step()
    assert any(hint in text for text, _ in named(events, "chat"))

def test_the_hints_about_changes_have_a_slash():
    made, events = console()
    made.handle("apply task_1")
    assert any("next: /changes task_1" in text and "/apply needs" in text for text, _ in named(events, "result"))
    made._gateway.unapplied = lambda: [("task_1", "x")]
    made._report("task_1", "lead_1", "done", 0)
    assert events[-1][1] == "next: /changes task_1, then /apply or /discard; /task or /say reopens it"

def test_strange_arguments_do_not_break_the_turn_of_the_agent():
    assert did("fs.read", Status.EXECUTED, args={"path": 5}) == []

def test_stray_prints_become_clean_lines_of_the_conversation():
    events = []
    out = tui.Lines(lambda *event: events.append(event))
    print("milestone 100 abc", file=out, flush=True)
    out.write("half\x1b[2J")
    out.write(" line\nnext")
    assert events == [("chat", "milestone 100 abc"), ("chat", "half\\x1b[2J line")] and not out.isatty()

# ---------- vòng vẽ, với cửa sổ curses giả ----------

class Window:
    def __init__(self, keys=(), size=(24, 80)):
        self.keys = list(keys)
        self.size = size
        self.drawn = []

    def getmaxyx(self):
        return self.size

    def get_wch(self):
        if not self.keys:
            time.sleep(0.005)
            raise curses.error("no input")
        key = self.keys.pop(0)
        if isinstance(key, BaseException):
            raise key
        return key

    def addstr(self, y, x, text, attr=0):
        self.drawn.append(text)

    def __getattr__(self, name):
        return lambda *args: None

class Session:
    """Lõi giả: chạy tới khi nhận `quit` hoặc bị ngắt, như `Console.serve`."""
    def __init__(self):
        self.urgent_lines, self.handled, self.last = [], [], ["anchor 1 x"]

    def urgent(self, line):
        self.urgent_lines.append(line)

    def serve(self, lines):
        while True:
            line = lines.get(timeout=10)
            self.handled.append(line)
            if line is tui.INTERRUPT:
                return 130
            if line == "quit":
                return 0

@pytest.fixture
def play(monkeypatch):
    def run(window, session=None):
        session = session or Session()
        monkeypatch.setattr(tui, "_in_terminal", lambda call, color: call(window, color))
        monkeypatch.setattr(curses, "curs_set", lambda *args: None)
        out = io.StringIO()
        code = tui.run(session, queue.Queue(), out, color=False)
        return code, session, out.getvalue()
    return run

def test_a_typed_line_goes_to_the_urgent_check_and_then_to_the_core(play):
    code, session, out = play(Window([*"/kill x", "\n", *"/quit", "\n"]))
    assert (code, session.urgent_lines, session.handled) == (0, ["kill x", "quit"], ["kill x", "quit"])
    assert out.startswith("anchor 1 x\n") and "GOOD BYE" in out or "█" in out

def test_ctrl_c_stops_the_core_and_exits_130(play):
    code, session, out = play(Window([KeyboardInterrupt()]))
    assert code == 130 and session.urgent_lines == ["quit"] and session.handled == [tui.INTERRUPT]
    assert "anchor" in out and "█" not in out

def test_a_broken_screen_still_closes_the_session(play, monkeypatch):
    monkeypatch.setattr(tui.Screen, "render", lambda *args: 1 / 0)
    code, session, out = play(Window())
    assert code == 1 and session.handled == [tui.INTERRUPT] and "error: the interface failed (ZeroDivisionError)" in out and "anchor" in out

def test_a_broken_core_is_reported_without_its_message(play):
    class Broken(Session):
        def serve(self, lines):
            raise RuntimeError("SECRET-MARKER-123")
    code, _, out = play(Window(), Broken())
    assert code == 1 and "error: the session failed (RuntimeError)" in out and "SECRET" not in out

def test_prints_of_the_session_never_reach_the_terminal_while_it_is_drawn(play, capsys):
    class Loud(Session):
        def serve(self, lines):
            print("milestone 100 abc")
            print("oops", file=sys.stderr)
            return super().serve(lines)
    before = sys.stdout, sys.stderr
    window = Window([*"/quit", "\n"])
    _, _, out = play(window, Loud())
    assert capsys.readouterr() == ("", "") and (sys.stdout, sys.stderr) == before
    # Mốc là thứ chủ dự án cần lưu lại, nên in lại sau khi đóng màn hình.
    assert out.startswith("milestone 100 abc\nanchor") and "oops" not in out

def test_the_console_reads_an_interrupt_as_ctrl_c():
    made, events = console()
    lines = queue.Queue()
    lines.put(tui.INTERRUPT)
    assert made.serve(lines) == 130
    assert made.last[0] == "interrupted" and made.last[-1].startswith("anchor ")

# ---------- cờ --tui ----------

def test_without_a_terminal_the_flag_is_refused_before_anything_is_made(env):
    result = run_cli(*args_for(env), "--tui")
    assert result.returncode == 2 and "error: --tui needs a terminal" in result.stderr
    assert not env["log"].exists() and "Traceback" not in result.stderr

# ---------- cả chương trình trong terminal giả ----------

TALK = """version: 1
agents:
  - id: lead_1
    role: lead
    kind: mock
    script:
      - - {kind: message, to: coder_1, type: task, body: "please-write-it"}
      - - {kind: action, action: task.report, args: {body: all-done-here}}
  - id: coder_1
    role: coder
    kind: mock
    script:
      - - {kind: action, action: fs.write, args: {path: workspace/src/new.py, content: "x = 1\\n"}}
      - - {kind: message, to: lead_1, type: report, body: "written"}
tasks:
  - {to: lead_1, task_id: task_1, body: start-now}
"""

class Display:
    """Giả lập terminal vừa đủ để biết trên màn hình đang có chữ gì (các lệnh mà ncurses dùng với xterm)."""
    _TOKEN = re.compile(r"\x1b\[([?>]?)([\d;]*)([A-Za-z@])|\x1b[()][A-Z0-9]|\x1b[=>78M]|\x1b\][^\x07]*\x07|[\s\S]")

    def __init__(self, text, rows, cols):
        self.rows, self.cols = rows, cols
        self.grid = [[" "] * cols for _ in range(rows)]
        self.y = self.x = 0
        self.top, self.bottom = 0, rows - 1
        for match in self._TOKEN.finditer(text):
            if match[3]:
                if not match[1]:
                    self._command(match[3], [int(part or 0) for part in match[2].split(";")])
            elif match[0] == "\x1bM":
                if self.y == self.top:
                    self._shift(self.top, -1)
                else:
                    self.y = max(self.y - 1, 0)
            elif not match[0].startswith("\x1b"):
                self._put(match[0])

    def _put(self, char):
        if char == "\r":
            self.x = 0
        elif char == "\n":
            if self.y == self.bottom:
                self._shift(self.top, 1)
            else:
                self.y = min(self.y + 1, self.rows - 1)
        elif char == "\b":
            self.x = max(self.x - 1, 0)
        elif tui.cells(char) == 0:
            self.grid[self.y][max(self.x - 1, 0)] += char
        elif self.y < self.rows and self.x < self.cols:
            self.grid[self.y][self.x] = self.last = char
            for extra in range(1, tui.cells(char)):
                self.grid[self.y][self.x + extra] = ""
            self.x += tui.cells(char)

    def _command(self, name, args):
        first, count = args[0], max(args[0], 1)
        if name == "H":
            self.y, self.x = min(max(first, 1), self.rows) - 1, (max(args[1], 1) if len(args) > 1 else 1) - 1
        elif name == "d":
            self.y = min(count, self.rows) - 1
        elif name == "G":
            self.x = count - 1
        elif name in "ABCD":
            self.y += {"A": -count, "B": count}.get(name, 0)
            self.x += {"C": count, "D": -count}.get(name, 0)
        elif name == "J":
            self._blank(self.y, self.x if first == 0 else 0)
            for y in range(self.y + 1 if first == 0 else 0, self.rows):
                self._blank(y, 0)
        elif name == "K":
            self._blank(self.y, self.x if first == 0 else 0, self.x + 1 if first == 1 else self.cols)
        elif name == "X":
            self._blank(self.y, self.x, self.x + count)
        elif name == "b":
            for _ in range(count):
                self._put(self.last)
        elif name == "r":
            self.top, self.bottom = count - 1, (args[1] if len(args) > 1 else self.rows) - 1
            self.y = self.x = 0
        elif name in "LMST":
            self._shift(self.y if name in "LM" else self.top, count if name in "MS" else -count)
        elif name in "P@":
            line = self.grid[self.y]
            if name == "P":
                self.grid[self.y] = (line[:self.x] + line[self.x + count:] + [" "] * count)[:self.cols]
            else:
                self.grid[self.y] = (line[:self.x] + [" "] * count + line[self.x:])[:self.cols]
        elif name not in "mhlt":
            raise AssertionError(f"unknown terminal command {name} {args}")

    def _shift(self, top, count):
        """Cuộn các hàng từ `top` tới đáy vùng cuộn lên `count` hàng (âm: xuống)."""
        for _ in range(abs(count)):
            self.grid.insert(self.bottom + 1 if count > 0 else top, [" "] * self.cols)
            del self.grid[top if count > 0 else self.bottom + 1]

    def _blank(self, y, start, end=None):
        for x in range(start, min(self.cols if end is None else end, self.cols)):
            self.grid[y][x] = " "

    def lines(self):
        return ["".join(line) for line in self.grid]

class Terminal:
    def __init__(self, env, *flags, size=(30, 110), argv=None, **variables):
        self.master, slave = pty.openpty()
        self.resize(*size)
        settings = {**os.environ, "TERM": "xterm-256color", "LC_ALL": "en_US.UTF-8", **variables}
        argv = [*args_for(env), "--tui", *flags] if argv is None else argv
        self.process = subprocess.Popen([sys.executable, "-m", "harness", *map(str, argv)], cwd=ROOT, stdin=slave,
                                        stdout=slave, stderr=slave, env=settings, start_new_session=True,
                                        preexec_fn=self._own_terminal)
        os.close(slave)
        self.data = b""
        threading.Thread(target=self._pump, daemon=True).start()

    def _own_terminal(self):
        # Shell cho tiến trình nền bỏ qua SIGINT và con thừa hưởng: khi đó Ctrl-C không bao giờ tới chương trình.
        signal.signal(signal.SIGINT, signal.default_int_handler)
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    def _pump(self):
        try:
            while chunk := os.read(self.master, 65536):
                self.data += chunk
        except OSError:
            pass

    def resize(self, rows, cols):
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.size = rows, cols
        self.since = len(getattr(self, "data", b""))

    def text(self):
        return self.data.decode(errors="replace")

    def screen(self):
        """Màn hình lúc này (từ lần đổi cỡ gần nhất, vì khi đó curses vẽ lại từ đầu)."""
        return Display(self.data[self.since:].decode(errors="ignore"), *self.size).lines()

    def wait(self, *words):
        """Chờ tới khi mọi chữ cùng có mặt trên màn hình; trả về màn hình đó."""
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            lines = self.screen()
            if all(any(word in line for line in lines) for word in words):
                return lines
            time.sleep(0.05)
        raise AssertionError("missing " + repr(words) + "\n" + "\n".join(lines))

    def type(self, text):
        os.write(self.master, text.encode())

    def close(self):
        try:
            return self.process.wait(timeout=15)
        finally:
            self.process.kill()
            time.sleep(0.1)

@pytest.fixture
def terminal():
    opened = []
    def start(*args, **kwargs):
        opened.append(Terminal(*args, **kwargs))
        return opened[-1]
    yield start
    for item in opened:
        item.process.kill()
        item.process.wait()
        os.close(item.master)

def after_screen(text):
    """Chữ in ra sau khi đã rời màn hình riêng của curses."""
    return text.rsplit("\x1b[?1049l", 1)[1]

def test_a_whole_task_from_the_first_message_to_goodbye(env, terminal):
    env["scenario"].write_text(TALK, encoding="utf-8")
    window = terminal(env, size=(60, 110))
    lines = window.wait("You → lead_1 · task_1", "lead_1 → coder_1 ", "▌ please-write-it", "· coder_1 wrote workspace/src/new.py", "━━ ANSWER FOR YOU · lead_1 · task_1 ━", "▌ all-done-here", "Chat",
                        "Requests", "Limits", "4 calls", "> ")
    assert {tui.cells(line) for line in lines} == {110} and lines[0][0] + lines[0][-1] + lines[-1][0] + lines[-1][-1] == "┌┐└┘"
    where = [next(i for i, line in enumerate(lines) if word in line) for word in ("start-now", "please-write-it", "coder_1 wrote", "written", "ANSWER")]
    assert where == sorted(where)
    window.type("/answer\r")
    window.wait("  | all-done-here")
    window.type("/changes\r")
    window.wait("created mode=0644 path=workspace/src/new.py", "  | +x = 1", "to apply: /apply task_1")
    window.type("/apply\r")
    window.wait("ok apply task_1 checkpoint=cp_0001 files=1")
    window.type("/quit\r")
    assert window.close() == 0
    assert (env["workspace"] / "workspace/src/new.py").read_text() == "x = 1\n" and verify(env["log"]) > 0
    ending = after_screen(window.text())
    assert ending.index("anchor ") < ending.index("█")

def test_a_conversation_without_any_command(env, terminal):
    def message(to, body):
        return {"kind": "message", "to": to, "type": "report", "body": body}
    remove = {"kind": "action", "action": "fs.delete", "args": {"path": "workspace/src/old.py"}}
    (env["workspace"] / "workspace/src/old.py").write_text("x", encoding="utf-8")
    agents = [{"id": "lead_1", "role": "lead", "kind": "mock", "script": [[message("human", "which-color")], [message("human", "blue-it-is")]]},
              {"id": "coder_1", "role": "coder", "kind": "mock", "script": [[remove], [message("human", "old-is-gone")]]}]
    path = env["workspace"] / "harness.yaml"
    path.write_text(yaml.safe_dump({"version": 1, "policy": str(ROOT / "policy/default.yaml"), "agents": agents,
                                    "new_task": {"to": "lead_1", "rules": "be brief", "max_calls": 14, "max_tokens": 50000, "max_hop": 20, "time_limit": 900}}), encoding="utf-8")
    path.chmod(0o600)
    window = terminal(env, argv=["work", env["workspace"]])
    window.wait("to lead_1 · new task", "it goes to lead_1", "@coder_1 why", "/apply.", "no task yet")
    window.type("/chan")
    window.wait("/changes [<task>]", "Tab fills in")
    window.type("\t")
    window.wait("> /changes ")
    window.type("\x7f" * len("/changes") + "đổi màu nút\r")
    window.wait("▌ which-color", "to lead_1 · task_1")
    window.type("xanh\r")
    window.wait("▌ xanh", "▌ blue-it-is")
    window.type("@coder_1 xóa old.py\r")
    window.wait("Permission · act_001", "fs.delete", "workspace/src/old.py")
    time.sleep(0.8)
    window.type("1\r")
    window.wait("ok approve act_001 status=executed", "▌ old-is-gone", "task_1  ready for you to read")
    window.type("/quit\r")
    assert window.close() == 0 and (env["workspace"] / "workspace/src/old.py").exists()

def test_a_session_without_drafts_says_so_when_it_opens(env, terminal):
    path = env["workspace"] / "harness.yaml"
    path.write_text(yaml.safe_dump({"version": 1, "policy": str(ROOT / "policy/default.yaml"), "agents": yaml.safe_load(TALK)["agents"],
                                    "new_task": {"to": "lead_1", "rules": "be brief", "max_calls": 14, "max_tokens": 50000, "max_hop": 20, "time_limit": 900}}), encoding="utf-8")
    path.chmod(0o600)
    window = terminal(env, argv=["work", env["workspace"], "--no-draft"])
    lines = window.wait("warning: drafts are off", "to lead_1 · new task")
    assert not any("Nothing changes" in line for line in lines)
    window.type("/quit\r")
    assert window.close() == 0

def test_an_approval_is_shown_and_given_by_its_id(env, terminal):
    window = terminal(env)
    window.wait("act_001 fs.delete agent=coder_1", "1 request waiting for you · /pending")
    window.type("/a act_001\r")
    window.wait("ok approve act_001 status=executed")
    window.type("/quit\r")
    assert window.close() == 0
    assert "note: 1 draft(s) not applied" in after_screen(window.text())

def test_ctrl_c_gives_the_terminal_back_and_closes_the_log(env, terminal):
    window = terminal(env)
    window.wait("act_001")
    window.type("\x03")
    assert window.close() == 130
    assert verify(env["log"]) > 0
    last = json.loads(env["log"].read_text(encoding="utf-8").splitlines()[-1])
    assert last["data"] == {"command": "shutdown", "reason": "interrupt"}
    assert "Traceback" not in window.text() and "anchor " in after_screen(window.text())

def test_the_dots_move_while_a_model_thinks_and_quit_does_not_wait_for_it(env, fake_claude, terminal):
    claude_scenario(env)
    fake_claude.queue(claude_ok(schema_message("lead_1", "report", "late")), sleep=30)
    window = terminal(env, **with_claude_first(fake_claude))
    seen = set()
    deadline = time.monotonic() + 10
    while len(seen) < 3 and time.monotonic() < deadline:
        seen |= {len(found[1]) for line in window.screen() if (found := re.search(r"coder_1 is thinking(\.+) ", line))}
    assert seen == {1, 2, 3}
    window.wait(" 2s")
    started = time.monotonic()
    window.type("/quit\r")
    assert window.close() == 0 and time.monotonic() - started < 10
    assert verify(env["log"]) > 0

def test_typing_works_while_a_model_thinks(env, fake_claude, terminal):
    claude_scenario(env)
    fake_claude.queue(claude_ok(schema_message("lead_1", "report", "late")), sleep=30)
    window = terminal(env, **with_claude_first(fake_claude))
    window.wait("is thinking")
    window.type("tiếng Việt")
    window.wait("│> tiếng Việt ")
    window.type("\x03")
    assert window.close() == 130

def test_the_window_can_shrink_and_grow(env, terminal):
    window = terminal(env)
    window.wait("act_001")
    window.resize(10, 40)
    window.wait("80x24")
    window.resize(40, 130)
    assert {tui.cells(line) for line in window.wait("act_001 fs.delete", "waiting for your answer")} == {130}
    window.type("/quit\r")
    assert window.close() == 0

def test_no_color_turns_the_colors_off(env, terminal):
    window = terminal(env, NO_COLOR="1")
    window.wait("next: /approve act_001", "1 request waiting for you")
    window.type("/quit\r")
    assert window.close() == 0
    assert not re.search(r"\x1b\[(\d+;)*3[1-7]m", window.text())

@pytest.mark.parametrize("name", ["C", "xx_XX.UTF-8"])
def test_accents_survive_a_locale_without_utf8(env, terminal, name):
    # Linux tối giản, WSL hay SSH từ máy khác: locale được yêu cầu không có trên máy thì hệ thống rơi về ASCII.
    window = terminal(env, LC_ALL=name)
    window.wait("next: /approve act_001", "1 request waiting for you")
    window.type("/quit\r")
    assert window.close() == 0

def test_a_terminal_without_colors_shows_every_line(env, terminal):
    window = terminal(env, TERM="xterm-mono")
    window.wait("next: /approve act_001", "1 request waiting for you")
    window.type("/quit\r")
    assert window.close() == 0

def test_what_the_start_prints_is_shown_in_the_conversation(env, terminal):
    env["scenario"].write_text(TALK, encoding="utf-8")
    first = terminal(env)
    first.wait("all-done-here")
    first.type("/quit\r")
    assert first.close() == 0
    env["log"] = env["tmp"] / "second.log"
    window = terminal(env)
    window.wait("note: drafts of earlier sessions: task_1", "/discard <task>", "use /changes")
    window.type("/quit\r")
    assert window.close() == 0

def test_a_bad_scenario_is_reported_without_a_screen(env, terminal):
    env["scenario"].write_text("version: 9\n", encoding="utf-8")
    window = terminal(env)
    assert window.close() == 2
    assert "\x1b[?1049h" not in window.text() and "Traceback" not in window.text() and window.text().strip()

def test_a_draft_left_behind_goes_on_in_the_panes(env, terminal):
    env["scenario"].write_text(TALK, encoding="utf-8")
    first = terminal(env)
    first.wait("all-done-here")
    first.type("/quit\r")
    assert first.close() == 0
    env["log"] = env["tmp"] / "second.log"
    window = terminal(env, "--resume", "task_1")
    window.wait("note: resumed task_1, 1 file(s) changed", "next: /changes task_1, or /say <agent> task_1 <text>", "task_1  ready for you to read", "0 calls", "task_1 is ready · /changes task_1")
    window.type("/changes task_1\r")
    window.wait("to apply: /apply task_1")
    window.type("/apply task_1\r")
    window.wait("ok apply task_1 checkpoint=cp_0001")
    window.type("/quit\r")
    assert window.close() == 0 and (env["workspace"] / "workspace/src/new.py").read_text() == "x = 1\n"

def test_work_opens_the_panes_and_takes_a_plain_request(env, terminal):
    agents = yaml.safe_load(TALK)["agents"]
    limits = {"max_calls": 14, "max_tokens": 50000, "max_hop": 20, "time_limit": 900}
    path = env["workspace"] / "harness.yaml"
    path.write_text(yaml.safe_dump({"version": 1, "policy": str(ROOT / "policy/default.yaml"), "agents": agents,
                                    "new_task": {"to": "lead_1", "rules": "be brief", **limits}}), encoding="utf-8")
    path.chmod(0o600)
    window = terminal(env, argv=["work", env["workspace"]])
    lines = window.wait("Write what you want in your own words", "to lead_1 · new task")
    # Lời chào thay cho hai dòng này.
    assert not any("draft mode" in line or "to start a task" in line for line in lines)
    window.type("/new Thêm nút Clear " + "vào form " * 40 + "\r")
    window.wait("ok new lead_1 task_1", "all-done-here", "/14 calls")
    window.type("/new " + "dài quá thì xuống dòng " * 9 + "HẾT")
    lines = window.wait("│> /new dài", "HẾT")
    assert next(i for i, line in enumerate(lines) if "HẾT" in line) - next(i for i, line in enumerate(lines) if "│> /new" in line) >= 1
    window.type("\x7f" * 300)
    window.wait("│>  ")
    window.type("/quit\r")
    assert window.close() == 0
