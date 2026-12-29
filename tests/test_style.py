import io
import os
import pty
import queue
import re
import subprocess
import sys
from types import SimpleNamespace
import pytest
from harness.__main__ import _build, _parse_run
from harness.console import _COMMANDS, _GROUPS, EOF, Console, ConsoleError, parse_command
from harness.gateway import Applied, GatewayError, Status, ToolResult
from harness.policy_engine import Rule
from harness.auditlog import verify
from harness.style import GOODBYE_SECONDS, Activity, Style, WatchedGateway, WatchedTurns, style_for, table
from test_cli_run import ROOT, args_for, env
from test_console import FakeBus, FakeGateway, FakeLlm, FakeLog
from test_review import HASH, Bus, change, reviewed

# 3.67: CLI dễ dùng hơn. Chỉ terminal thật mới có màu, dòng hoạt động và bảng; đầu ra qua ống giữ nguyên như trước.

RED, GREEN, YELLOW, RESET = "\x1b[31m", "\x1b[32m", "\x1b[33m", "\x1b[0m"

class Tty(io.StringIO):
    def isatty(self):
        return True

def typed(*lines, bus=None, gateway=None, review=None, style=None, adapters=None):
    """Gõ nhiều lệnh trong cùng một phiên; trả về các dòng in ra của lệnh cuối."""
    out, bus = io.StringIO(), bus or Bus()
    if gateway is None:
        gateway = FakeGateway()
        gateway.changes = lambda task_id: review
    console = Console(bus, gateway, FakeLog(), out, adapters, style=style)
    for line in lines:
        out.seek(0)
        out.truncate()
        console.handle(line)
    return out.getvalue().splitlines()

# ---------- viết tắt ----------

@pytest.mark.parametrize("short, full", [("a act_001", "approve act_001"), ("d act_001", "deny act_001"), ("c task_1", "changes task_1"),
                                         ("u", "usage"), ("p", "pending")])
def test_a_short_name_is_the_same_command(short, full):
    assert parse_command(short) == parse_command(full)

@pytest.mark.parametrize("line", ["a", "d", "c x y", "u x", "p x"])
def test_a_short_name_keeps_the_argument_rules(line):
    with pytest.raises(ConsoleError) as caught:
        parse_command(line)
    assert caught.value.code == "bad_arguments"

@pytest.mark.parametrize("line", ["k coder_1", "q", "A act_001", "r cp_0001"])
def test_other_short_names_do_not_exist(line):
    with pytest.raises(ConsoleError) as caught:
        parse_command(line)
    assert caught.value.code == "unknown_command"

# ---------- apply không cần hash ----------

def applying():
    bus = Bus()
    bus.result = Applied("cp_0001", 1, True, True)
    return bus

def applied(bus):
    return [call for call in bus.calls if call[0] == "apply_changes"]

def test_apply_without_a_hash_uses_the_version_just_shown():
    bus = applying()
    assert typed("changes task_1", "apply task_1", bus=bus, review=reviewed())[0].startswith("ok apply task_1")
    assert applied(bus) == [("apply_changes", "task_1", HASH, "human")]

def test_apply_without_a_hash_is_refused_before_the_changes_are_shown():
    bus = applying()
    assert typed("apply task_1", bus=bus, review=reviewed())[0] == "error not_reviewed"
    assert applied(bus) == []

def test_apply_without_a_hash_is_refused_for_another_task():
    bus = applying()
    assert typed("changes task_1", "apply task_2", bus=bus, review=reviewed())[0] == "error not_reviewed"
    assert applied(bus) == []

def test_apply_without_a_hash_is_refused_when_a_file_was_not_shown():
    bus = applying()
    hidden = reviewed(files=[(change(None, b"\xff"), None, b"\xff")])
    lines = typed("changes task_1", "apply task_1", bus=bus, review=hidden)
    assert lines[0] == "error not_reviewed" and any("hash" in line for line in lines)
    assert applied(bus) == []

def test_a_hidden_file_can_still_be_applied_with_the_hash():
    bus = applying()
    typed("changes task_1", f"apply task_1 {HASH}", bus=bus, review=reviewed(files=[(change(None, b"\xff"), None, b"\xff")]))
    assert len(applied(bus)) == 1

def test_the_version_shown_can_be_used_only_once():
    bus = applying()
    assert typed("changes task_1", "apply task_1", "apply task_1", bus=bus, review=reviewed())[0] == "error not_reviewed"
    assert len(applied(bus)) == 1

def test_a_refused_apply_also_forgets_the_version():
    bus = applying()
    bus.errors["apply_changes"] = GatewayError("draft_changed", "x")
    assert typed("changes task_1", "apply task_1", bus=bus, review=reviewed()) == ["error draft_changed"]
    assert typed("changes task_1", "apply task_1", "apply task_1", bus=bus, review=reviewed())[0] == "error not_reviewed"

@pytest.mark.parametrize("second", ["empty", "error"])
def test_looking_again_forgets_the_older_version(second):
    replies = [reviewed(), reviewed(files=())]
    def changes(task_id):
        if len(replies) == 1 and second == "error":
            raise GatewayError("no_draft", "x")
        return replies.pop(0)
    gateway, bus = FakeGateway(), applying()
    gateway.changes = changes
    assert typed("changes task_1", "changes task_1", "apply task_1", bus=bus, gateway=gateway)[0] == "error not_reviewed"
    assert applied(bus) == []

def test_approve_still_needs_the_id():
    bus = FakeBus()
    bus.waiting = ["act_001"]
    assert typed("approve", bus=bus) == ["error bad_arguments"] and typed("a", bus=bus) == ["error bad_arguments"]
    assert bus.calls == []

# ---------- màu ----------

def test_a_painted_line_only_gains_a_color_around_it():
    assert Style(True).paint("error x") == f"{RED}error x{RESET}"
    assert Style(False).paint("error x") == "error x"

@pytest.mark.parametrize("line, color", [("error bad", RED), ("fatal internal", RED), ("warning: x", YELLOW), ("ok apply x", GREEN),
                                         ("approval needed: act_001 agent=a", "\x1b[1;33m"), ("task t stopped: 1/1 calls used", YELLOW)])
def test_lines_of_the_harness_are_colored_by_their_start(line, color):
    assert Style(True).paint(line) == color + line + RESET

@pytest.mark.parametrize("line", ["act_001 agent=coder_1 args={}", "", "coder_1 ok", " error x", "errors", "okay"])
def test_other_lines_have_no_color(line):
    assert Style(True).paint(line) == line

def test_added_and_removed_lines_of_a_diff_are_green_and_red():
    lines = typed("changes task_1", review=reviewed(), style=Style(True))
    assert f"{RED}  | -x{RESET}" in lines and f"{GREEN}  | +y{RESET}" in lines

def test_file_and_folder_titles_are_bold():
    review = SimpleNamespace(**{**vars(reviewed()), "folders": ("src/css",)})
    lines = typed("changes task_1", review=review, style=Style(True))
    assert f"\x1b[1mmodified path=src/a.py{RESET}" in lines and f"\x1b[1mnew folder path=src/css{RESET}" in lines

def test_an_escaped_diff_line_keeps_its_mark_and_color():
    files = [(change(None, b"a\x1b[2Jb"), None, b"a\x1b[2Jb")]
    text = "\n".join(typed("changes task_1", review=reviewed(files=files), style=Style(True)))
    assert f"{GREEN}  |!+a\\x1b[2Jb{RESET}" in text and "\x1b[2J" not in text

@pytest.mark.parametrize("body", ["+added", "-removed", "error x", "ok apply task_1", "warning: x", "\x1b[32mok\x1b[0m"])
def test_the_words_of_an_agent_never_get_a_color_of_the_harness(body):
    out = io.StringIO()
    gateway = FakeGateway()
    gateway.unapplied = lambda: []
    Console(FakeBus(), gateway, FakeLog(), out, style=Style(True))._report("task_1", "lead_1", body, 0)
    (line,) = [line for line in out.getvalue().splitlines() if line.startswith("  |")]
    assert "\x1b" not in line

@pytest.mark.parametrize("variables, color", [({}, True), ({"NO_COLOR": "1"}, False), ({"NO_COLOR": ""}, True), ({"TERM": "dumb"}, False)])
def test_a_terminal_has_color_unless_the_owner_turns_it_off(variables, color):
    assert (style_for(Tty(), variables).paint("error x") != "error x") is color

def test_a_pipe_has_no_style_at_all():
    assert style_for(io.StringIO(), {}) is None

@pytest.mark.parametrize("line", ["changes task_1", "usage", "help", "bogus"])
def test_without_a_style_nothing_is_painted(line):
    assert "\x1b" not in "\n".join(typed(line, review=reviewed()))

# ---------- chữ gợi ý apply ----------

def test_the_short_apply_is_offered_only_to_a_terminal():
    assert typed("changes task_1", review=reviewed(), style=Style(False))[-1] == "to apply: apply task_1"
    assert typed("changes task_1", review=reviewed())[-1] == f"to apply: apply task_1 {HASH}"

def test_the_hash_is_offered_when_a_file_was_not_shown():
    lines = typed("changes task_1", review=reviewed(files=[(change(None, b"\xff"), None, b"\xff")]), style=Style(False))
    assert lines[-1] == f"to apply: apply task_1 {HASH}"

# ---------- bảng usage và help ----------

def test_a_table_lines_up_its_columns():
    assert table([("A", "BB"), ("long", "x")]) == ["A     BB", "long  x"]

class UsageBus(FakeBus):
    def task_calls(self):
        return [("task_1", 3, None), ("task_2", 7, 14)]

    def task_tokens(self):
        return [("task_1", 0, None), ("task_2", 32084, 50000)]

def test_usage_is_a_table_in_a_terminal():
    lines = typed("usage", bus=UsageBus(), style=Style(False), adapters={"coder_1": FakeLlm()})
    assert [line.split() for line in lines] == [
        ["AGENT", "MODEL", "EFFORT", "CALLS", "TURNS", "CIRCUIT"], ["coder_1", "m1", "medium", "0/20", "-", "closed"],
        ["TASK", "CALLS", "TOKENS"], ["task_1", "3", "0"], ["task_2", "7/14", "32,084/50,000", "(64%)"]]

def test_usage_in_a_terminal_without_model_agents_or_tasks():
    assert typed("usage", style=Style(False)) == ["no model adapters"]

def test_usage_through_a_pipe_keeps_its_old_lines():
    lines = typed("usage", bus=UsageBus(), adapters={"coder_1": FakeLlm()})
    assert lines == ["coder_1 kind=fake model=m1 effort=medium calls=0/20 circuit=closed", "task task_1 calls=3/-", "task task_2 calls=7/14",
                     "task task_1 tokens=0/-", "task task_2 tokens=32084/50000"]

def test_every_command_is_in_exactly_one_help_group():
    assert sorted(name for _, names in _GROUPS for name in names) == sorted(_COMMANDS)

def test_help_shows_the_groups_and_the_short_names():
    lines = typed("help")
    assert all(f"{title}:" in lines for title, _ in _GROUPS)
    assert next(line for line in lines if line.startswith("approve ")).endswith("(short: a)")

def test_help_is_in_plain_english():
    assert all(line.isascii() for line in typed("help"))

def test_help_has_one_column_for_commands_and_one_for_meanings():
    lines = [line for line in typed("help") if not line.endswith(":")]
    column = lines[0].index("list the requests")
    for line in lines:
        assert line[column - 2:column] == "  " and line[column] != " " and "  " not in line[:column].rstrip()
    assert len(lines) == len(_COMMANDS)

@pytest.mark.parametrize("width", [80, 60, 20, 1])
def test_help_wraps_the_meaning_inside_its_own_column(monkeypatch, width):
    monkeypatch.setattr("harness.console.shutil.get_terminal_size", lambda *args: os.terminal_size((width, 24)))
    wide, narrow = typed("help"), typed("help", style=Style(False))
    column = wide[1].index("list the requests")
    assert all(line[:column].strip() == "" or line[column - 2:column] == "  " or line.endswith(":") for line in narrow)
    assert " ".join(" ".join(narrow).split()) == " ".join(" ".join(wide).split())
    assert width < 80 or max(map(len, narrow)) <= width

def test_help_paints_only_the_command_column(monkeypatch):
    monkeypatch.setattr("harness.console.shutil.get_terminal_size", lambda *args: os.terminal_size((200, 24)))
    line = next(line for line in typed("help", style=Style(True)) if "deny <action_id>" in line)
    assert re.fullmatch(r"\x1b\[36mdeny <action_id> *\x1b\[0m  refuse the request \(short: d\)", line)

# ---------- dòng hoạt động ----------

def action(name="fs.write", **args):
    return SimpleNamespace(action=name, args=args)

def seen(name, args, result):
    lines = []
    Activity(lines.append).action("coder_1", action(name, **args), result)
    return lines

DONE = ToolResult(Status.EXECUTED, Rule.ALLOWED, "gw_1")

@pytest.mark.parametrize("name, args, text", [
    ("fs.write", {"path": "workspace/src/a.py"}, "* coder_1 wrote workspace/src/a.py"),
    ("fs.read", {"path": "workspace/src/a.py"}, "* coder_1 read workspace/src/a.py"),
    ("fs.delete", {"path": "workspace/src/a.py"}, "* coder_1 deleted workspace/src/a.py"),
    ("net.fetch", {"url": "https://a.b/c"}, "* coder_1 fetched https://a.b/c"),
    ("shell.run", {"command": ["pytest", "-q"]}, "* coder_1 ran pytest -q"),
    ("shell.run", {"command": "pytest -q"}, "* coder_1 ran pytest -q"),
])
def test_an_action_that_ran_is_one_line(name, args, text):
    assert seen(name, args, DONE) == [text]

@pytest.mark.parametrize("result, text", [
    (ToolResult(Status.DENIED, Rule.FORBIDDEN_ZONE, "gw_1"), "* coder_1 was refused: fs.write policy/x (forbidden_zone)"),
    (ToolResult(Status.FAILED, Rule.ALLOWED, "gw_1", error="not_found"), "* coder_1 failed: fs.write policy/x (not_found)"),
    (ToolResult(Status.PAUSED, None, "gw_1"), "* coder_1 is on hold: fs.write policy/x"),
    (ToolResult(Status.STUBBED, Rule.ALLOWED, "gw_1"), "* coder_1 asked for fs.write policy/x (stub, nothing ran)"),
])
def test_an_action_that_did_not_run_says_so(result, text):
    assert seen("fs.write", {"path": "policy/x"}, result) == [text]

@pytest.mark.parametrize("status", [Status.PENDING, Status.RECORDED])
def test_approvals_and_reports_have_their_own_lines(status):
    assert seen("fs.delete", {"path": "x"}, ToolResult(status, None, "act_001")) == []

@pytest.mark.parametrize("path", ["a\nok apply task_1", "\x1b[2J", "a\r"])
def test_a_path_cannot_break_the_line(path):
    (line,) = seen("fs.write", {"path": path}, DONE)
    assert line.isprintable() and line.startswith("* coder_1 wrote ")

@pytest.mark.parametrize("args", [None, [], [1], "path", {}, {"path": 5}, {"path": None}])
def test_odd_arguments_do_not_break_the_line(args):
    lines = []
    Activity(lines.append).action("coder_1", SimpleNamespace(action="fs.write", args=args), ToolResult(Status.DENIED, None, "gw_1", error="bad_args"))
    assert lines == ["* coder_1 was refused: fs.write (bad_args)"]

def test_an_action_name_made_up_by_an_agent_cannot_break_the_line():
    (line,) = seen("x\x1b[2J\nok", {}, ToolResult(Status.DENIED, Rule.UNKNOWN_ACTION, "gw_1"))
    assert line == "* coder_1 was refused: x\\x1b[2J\\x0aok (unknown_action)"

def test_a_long_path_is_cut_and_says_so():
    (line,) = seen("fs.write", {"path": "a" * 5000}, DONE)
    assert len(line) < 300 and "[+" in line

def test_a_turn_shows_its_start_and_its_length():
    lines, now = [], [100.0]
    turns = WatchedTurns(Activity(lines.append, clock=lambda: now[0]))
    event = turns.begin("coder_1", "task_1")
    now[0] = 117.4
    turns.end(event)
    assert lines == ["* coder_1 is working on task_1...", "* coder_1 finished after 17s"]
    assert turns.cancel_agent("coder_1") == 0 and turns._started == {}

def test_a_watched_turn_can_still_be_cancelled():
    turns = WatchedTurns(Activity(lambda line: None))
    event = turns.begin("coder_1", "task_1")
    assert turns.cancel_all() == 1 and event.is_set()

def boom(line):
    raise OSError("closed")

def test_a_broken_output_never_stops_a_turn_or_an_action():
    activity = Activity(boom)
    turns = WatchedTurns(activity)
    turns.end(turns.begin("coder_1", "task_1"))
    activity.action("coder_1", action(path="x"), DONE)

def test_the_watched_gateway_returns_the_same_result(monkeypatch):
    lines = []
    monkeypatch.setattr("harness.gateway.ToolGateway.execute", lambda self, context, item, **kwargs: (DONE, kwargs))
    gateway = WatchedGateway.__new__(WatchedGateway)
    gateway.watch = Activity(lines.append)
    assert gateway.execute(SimpleNamespace(agent_id="coder_1"), action(path="x"), cancel=None) == (DONE, {"cancel": None})
    monkeypatch.setattr("harness.gateway.ToolGateway.execute", lambda self, context, item, **kwargs: DONE)
    assert gateway.execute(SimpleNamespace(agent_id="coder_1"), action(path="x")) is DONE
    assert lines == ["* coder_1 wrote x"]

# ---------- nối vào lệnh run ----------

WRITE = """version: 1
agents:
  - id: coder_1
    role: coder
    kind: mock
    script:
      - - {kind: action, action: fs.write, args: {path: workspace/src/new.py, content: "x"}}
  - {id: lead_1, role: lead, kind: mock}
tasks:
  - {to: coder_1, task_id: task_1, body: go}
"""

def parsed(env):
    env["scenario"].write_text(WRITE, encoding="utf-8")
    return _parse_run([str(item) for item in args_for(env)[1:]])

def test_run_shows_the_activity_only_when_it_is_watched(env, capsys):
    lines = []
    bus, gateway, *_ = _build(*parsed(env), watch=Activity(lines.append))
    bus.run()
    # Vẫn đúng chế độ bản nháp: các cài đặt khác không bị mất khi có `watch`.
    assert len(gateway.changes("task_1").files) == 1 and not (env["workspace"] / "workspace/src/new.py").exists()
    assert lines[:2] == ["* coder_1 is working on task_1...", "* coder_1 wrote workspace/src/new.py"]
    assert lines[2].startswith("* coder_1 finished after ")

def test_run_without_a_watch_uses_the_plain_classes(env, capsys):
    _, gateway, _, _, turns = _build(*parsed(env))
    assert not isinstance(gateway, WatchedGateway) and not isinstance(turns, WatchedTurns)

def in_terminal(env, stdin, **variables):
    """Chạy `harness run` với đầu ra là một terminal giả (pty); trả về chữ đã in."""
    parsed(env)
    master, slave = pty.openpty()
    settings = {**os.environ, "TERM": "xterm", **variables}
    if "NO_COLOR" not in variables:
        settings.pop("NO_COLOR", None)
    process = subprocess.Popen([sys.executable, "-m", "harness", *map(str, args_for(env))], cwd=ROOT, stdin=subprocess.PIPE,
                               stdout=slave, stderr=subprocess.DEVNULL, env=settings)
    os.close(slave)
    process.stdin.write(stdin.encode())
    process.stdin.close()
    data = b""
    try:
        while chunk := os.read(master, 65536):
            data += chunk
    except OSError:
        pass
    finally:
        os.close(master)
    assert process.wait(timeout=20) == 0
    return data.decode()

@pytest.mark.parametrize("variables, color", [({}, True), ({"NO_COLOR": "1"}, False)])
def test_a_real_terminal_gets_the_activity_and_the_color(env, variables, color):
    text = in_terminal(env, "bogus\n", **variables)
    assert "* coder_1 wrote workspace/src/new.py" in text
    assert (f"{RED}error unknown_command{RESET}" in text) is color
    assert (f"\x1b[2m* coder_1 wrote workspace/src/new.py{RESET}" in text) is color
    assert bool(re.search("\x1b", text)) is color

# ---------- lời chào lúc quit ----------

class Naps(list):
    def __call__(self, seconds):
        self.append(seconds)

def goodbye(style=None, width=100):
    out, naps = io.StringIO(), Naps()
    (style or Style(True)).goodbye(out, width=width, sleep=naps)
    return out.getvalue(), naps

def plain(text):
    return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)

def test_the_goodbye_appears_letter_by_letter_in_half_a_second():
    text, naps = goodbye()
    assert GOODBYE_SECONDS == 0.5 and sum(naps) == pytest.approx(0.5) and len(naps) == 6
    frames = text.split("\x1b[5A")
    sizes = [plain(frame).count("█") for frame in frames]
    assert len(frames) == 7 and sizes == sorted(set(sizes)) and all(frame.count("\n") == 5 for frame in frames)

def test_the_goodbye_is_large_and_colored_and_leaves_the_color_off():
    text, _ = goodbye()
    last = text.split("\x1b[5A")[-1]
    assert len(set(re.findall(r"\x1b\[1;3\dm", last))) >= 3
    assert all(line.endswith(RESET) for line in last.splitlines()) and text.endswith("\n")

def test_without_color_the_goodbye_is_drawn_once_with_no_escapes():
    text, naps = goodbye(Style(False))
    assert "\x1b" not in text and text.count("\n") == 5 and naps == []
    assert text.splitlines() == [line.rstrip() for line in plain(goodbye()[0].split("\x1b[5A")[-1]).splitlines()]

def test_a_narrow_terminal_gets_one_short_line():
    size = max(map(len, goodbye(Style(False))[0].splitlines()))
    assert goodbye(width=size)[0].count("\n") > 1
    text, naps = goodbye(width=size - 1)
    assert plain(text) == "GOOD BYE\n" and naps == []

@pytest.mark.parametrize("error", [OSError, UnicodeEncodeError("ascii", "x", 0, 1, "x"), KeyboardInterrupt])
def test_a_broken_goodbye_is_ignored(error):
    def sleep(seconds):
        raise error
    Style(True).goodbye(io.StringIO(), width=100, sleep=sleep)

class Lines(list):
    """Hàng đợi lệnh giả cho `serve`."""
    def get_nowait(self):
        if not self:
            raise queue.Empty
        return self.pop(0)

def served(line, log=None, style=None, monkeypatch=None):
    calls, out = [], io.StringIO()
    if style is not None:
        monkeypatch.setattr(style, "goodbye", lambda stream, **kwargs: calls.append(stream.getvalue()), raising=False)
    gateway = FakeGateway()
    gateway.unapplied = lambda: []
    code = Console(FakeBus(), gateway, log or FakeLog(), out, style=style).serve(Lines([line]))
    return code, calls

def test_quit_says_goodbye_after_the_anchor(monkeypatch):
    code, calls = served("quit", style=Style(True), monkeypatch=monkeypatch)
    assert code == 0 and len(calls) == 1 and "anchor " in calls[0]

def test_end_of_input_and_a_failed_log_get_no_goodbye(monkeypatch):
    assert served(EOF, style=Style(True), monkeypatch=monkeypatch) == (0, [])
    assert served("quit", log=FakeLog(True), style=Style(True), monkeypatch=monkeypatch) == (1, [])

def test_quit_through_a_pipe_has_no_goodbye():
    assert served("quit") == (0, [])

def test_a_real_terminal_ends_with_the_goodbye_and_an_intact_log(env):
    text = in_terminal(env, "quit\n")
    assert text.index("anchor ") < text.index("█") and verify(env["log"]) > 0
