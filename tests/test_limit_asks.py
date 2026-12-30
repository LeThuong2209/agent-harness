import pytest
from harness.bus import MAX_TASK_SECONDS, Bus
from harness.console import parse_command
from test_task_tokens import chatty, console_for
from test_token_ask import CALLS, STOP, Shown
from test_tui_run import Bus as ScreenBus
from test_tui_run import console, named, said

# 3.101: cửa sổ hỏi cho trần thời gian, hop và số hành động; tình trạng của task bằng lời.

TIME = ("time", "task_1", 900, 900)
HOPS = ("hop", "task_1", 31, 30)
TOOLS = ("tool", "task_1", 200, 200, "coder")

def stopped(*stops, size=(24, 80)):
    shown = Shown(size=size)
    shown.screen.event("limit_stops", list(stops))
    return shown.ready()

# ---------- cửa sổ ----------

@pytest.mark.parametrize("stop, words", [
    (TIME, ("Out of time · task_1", "Used all 15 minutes.", "1. Add 10 minutes", "2. Another number", "3. Later")),
    (("time", "task_1", 90, 90), ("Used all 90 seconds.",)),
    (("time", "task_1", 60, 60), ("Used all 1 minute.",)),
    (HOPS, ("Out of messages · task_1", "Messages in a row: 31, the limit is 30.", "1. Add 10 messages")),
    (TOOLS, ("Out of actions · task_1", "coder used 200/200 actions.", "1. Add 50 actions")),
])
def test_the_window_says_what_ran_out(stop, words):
    lines = "\n".join(stopped(stop).draw())
    assert [word for word in (*words, "The task is paused; nothing is lost.") if word not in lines] == [] and "token" not in lines and "about" not in lines

@pytest.mark.parametrize("stop, keys, sent", [
    (TIME, ("enter",), ["extend task_1 600"]),
    (TIME, ("2", "enter", "5", "enter"), ["extend task_1 300"]),
    (HOPS, ("enter",), ["resume-task task_1 10"]),
    (HOPS, ("2", "enter", "3", "enter"), ["resume-task task_1 3"]),
    (TOOLS, ("enter",), ["raise-budget coder task_1 50"]),
    (TOOLS, ("2", "enter", "7", "enter"), ["raise-budget coder task_1 7"]),
    (TIME, ("esc",), []), (HOPS, ("3", "enter"), []), (TOOLS, ("esc",), []),
])
def test_the_answer_becomes_a_command(stop, keys, sent):
    shown = stopped(stop)
    assert shown.press(*keys) == sent and not shown.has("Out of")
    assert all(parse_command(line).name == line.split()[0] for line in sent)

@pytest.mark.parametrize("stop, command", [(TIME, "/extend task_1 600 "), (HOPS, "/resume-task task_1 10 "), (TOOLS, "/raise-budget coder task_1 50 ")])
def test_later_says_how_to_go_on(stop, command):
    shown = stopped(stop, size=(40, 200))
    shown.press("esc")
    assert shown.has(command + "adds ")

@pytest.mark.parametrize("stop, most, question", [
    (("time", "task_1", MAX_TASK_SECONDS - 250, MAX_TASK_SECONDS - 250), 4, "How many more minutes?"),
    (HOPS, 100, "How many more messages?"), (TOOLS, 1000, "How many more actions?"),
])
def test_the_number_has_a_limit(stop, most, question):
    shown = stopped(stop)
    shown.press("2", "enter", *str(most + 1), "enter")
    assert shown.has(f"from 1 to {most:,}.") and shown.has(question)
    shown.press(*["backspace"] * 5)
    assert len(shown.press(*str(most), "enter")) == 1

def test_the_first_choice_never_goes_over_what_is_left():
    left = ("time", "task_1", MAX_TASK_SECONDS - 250, MAX_TASK_SECONDS - 250)
    shown = stopped(left)
    assert shown.has("1. Add 4 minutes") and shown.press("enter") == ["extend task_1 240"]

def test_every_limit_is_asked_one_after_the_other():
    shown = stopped(TIME, HOPS, TOOLS)
    shown.screen.event("stops", [STOP])
    shown.screen.event("call_stops", [CALLS])
    titles = []
    for _ in range(5):
        shown.draw(1.0)
        titles += [line.split("Out of ")[1].split(" ·")[0] for line in shown.draw() if "Out of " in line]
        shown.press("enter")
    assert sorted(titles) == ["actions", "calls", "messages", "time", "tokens"] and not shown.has("Out of")

def test_a_window_closes_when_the_stop_is_over():
    shown = stopped(HOPS)
    shown.screen.event("limit_stops", [])
    assert not shown.has("Out of")

def test_an_answered_stop_is_not_asked_again_but_a_new_one_is():
    shown = stopped(TIME)
    shown.press("esc")
    shown.screen.event("limit_stops", [TIME])
    shown.draw(1.0)
    assert not shown.has("Out of")
    shown.screen.event("limit_stops", [("time", "task_1", 1500, 1500)])
    assert shown.has("Used all 25 minutes.")

# ---------- lõi báo cho màn hình ----------

class Limited(ScreenBus):
    def __init__(self, take, item, reason):
        super().__init__()
        self.items, self.state, self.reasons = [item], "paused_budget", (reason,)
        setattr(self, take, self._take)

    def _take(self):
        items, self.items = self.items, []
        return items

    def task_state(self, task_id):
        return self.state

    def pause_reasons(self, task_id):
        return self.reasons

SOURCES = [("take_time_stops", ("task_1", 900), "time", TIME), ("take_hop_stops", ("task_1", 31, 30), "hop", HOPS),
           ("take_tool_stops", ("task_1", "coder", 200, 200), "tool", TOOLS)]

@pytest.mark.parametrize("take, item, reason, stop", SOURCES)
@pytest.mark.parametrize("change", [{"state": "killed"}, {"state": "awaiting_merge"}, {"state": "running", "reasons": ()}, {"reasons": ("calls",)}])
def test_a_stop_is_sent_once_and_taken_back(take, item, reason, stop, change):
    source = Limited(take, item, reason)
    made, events = console(source)
    made._step()
    made._step()
    assert named(events, "limit_stops") == [([stop],)] and sum("task task_1 stopped: " in text for text, _ in named(events, "chat")) == 1
    for name, value in change.items():
        setattr(source, name, value)
    made._step()
    assert named(events, "limit_stops")[1:] == [([],)]

def test_a_task_with_no_whole_minute_left_is_not_asked():
    made, events = console(Limited("take_time_stops", ("task_1", MAX_TASK_SECONDS - 59), "time"))
    made._step()
    assert named(events, "limit_stops") == [] and any("/extend task_1" in text for text, _ in named(events, "chat"))

def test_a_task_with_one_minute_left_is_asked():
    left = MAX_TASK_SECONDS - 60
    made, events = console(Limited("take_time_stops", ("task_1", left), "time"))
    made._step()
    assert named(events, "limit_stops") == [([("time", "task_1", left, left)],)]

@pytest.mark.parametrize("take, item, reason, stop", SOURCES)
def test_the_bus_is_asked_with_the_real_name_and_the_screen_gets_a_clean_one(take, item, reason, stop):
    source = Limited(take, ("t\x1b", *item[1:]), reason)
    source.pause_reasons = lambda task_id: (reason,) if task_id == "t\x1b" else ()
    made, events = console(source)
    made._step()
    assert named(events, "limit_stops") == [([(stop[0], "t\\x1b", *stop[2:])],)]

def test_too_little_extra_time_asks_again():
    source = Limited("take_time_stops", ("task_1", 900), "time")
    made, events = console(source)
    made._step()
    source.items = [("task_1", 960)]
    made._step()
    assert named(events, "limit_stops")[-1] == ([("time", "task_1", 960, 960)],)

def test_more_messages_are_accepted_by_the_real_bus(log):
    bus = Bus(log, max_hop=3)
    chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    bus.run()
    assert bus.pause_reasons("task_1") == ("hop",)
    (task, hop, limit), = bus.take_hop_stops()
    line, = stopped(("hop", task, hop, limit)).press("enter")
    _, text = console_for(bus, log, line)
    assert "ok resume-task task_1 10\n" in text and "task task_1 stopped: hop 14 is over the limit 13" in text

# ---------- lý do dừng ----------

def test_the_reasons_of_a_pause_are_sorted_and_a_copy(log):
    bus = Bus(log)
    chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    assert bus.pause_reasons("task_1") == () == bus.pause_reasons("unknown")
    bus._pause_task("task_1", "tokens")
    bus._pause_task("task_1", "calls")
    assert bus.pause_reasons("task_1") == ("calls", "tokens")

# ---------- tình trạng bằng lời ----------

def words_for(state, reasons=(), changed=False):
    bus = ScreenBus()
    bus.task_calls, bus.task_tokens = lambda: [("task_1", 1, 9)], lambda: []
    bus.task_state, bus.pause_reasons = lambda task: state, lambda task: reasons
    made, events = console(bus)
    made._gateway.unapplied = lambda: [("task_1", "x")] if changed else []
    return made, events

WORDS = [("running", (), False, "working"), ("waiting_approval", (), False, "waiting for your answer"), ("awaiting_merge", (), True, "ready for you to read"),
         ("awaiting_merge", (), False, "finished, no changes"), ("done", (), False, "closed"), ("killed", (), True, "stopped by you"),
         ("paused_time", ("time",), False, "paused: out of time"), ("paused_budget", ("tokens",), True, "paused: out of tokens"),
         ("paused_budget", ("calls",), False, "paused: out of calls"), ("paused_budget", ("hop",), False, "paused: out of messages"),
         ("paused_budget", ("tool",), False, "paused: out of actions"), ("paused_time", ("calls", "time"), False, "paused: out of calls, time"),
         ("paused_budget", (), False, "paused")]

@pytest.mark.parametrize("state, reasons, changed, words", WORDS)
def test_limits_and_usage_say_the_state_in_words(state, reasons, changed, words):
    made, events = words_for(state, reasons, changed)
    made._step()
    assert named(events, "limits")[-1][0][0] == f"task_1  {words}"
    made.handle("usage")
    assert ("task_1   " + words, "title") in named(events, "result")

def test_the_state_command_keeps_its_code():
    made, events = words_for("awaiting_merge")
    made.handle("state task_1")
    assert "ok state task_1 awaiting_merge" in [text for text, _ in named(events, "result")]

@pytest.mark.parametrize("body, own, notes", [
    ("blue\n\nFiles\n- a", "blue", ["+ 3 lines from the harness"]),
    ("blue\nFiles", "blue", ["+ 1 line from the harness"]),
    ("blue", "blue", []),
    ("\n".join("abcdefghij") + "\nFiles", "\n".join("abcdefghij"), ["note: 2 more lines were sent with this message", "+ 1 line from the harness"]),
])
def test_lines_of_the_harness_are_named_as_such(body, own, notes):
    made, events = console()
    made._own = own
    made._bus.history = (said(body, from_="human", to="lead_1"),)
    made._step()
    assert [text for text, _ in named(events, "chat") if text.startswith(("note:", "+ "))] == notes

# ---------- dòng trạng thái theo trần còn đang chặn (3.108) ----------

def test_the_hint_is_about_a_limit_that_still_stops_the_task(monkeypatch):
    made, events = console()
    reasons = ["calls", "time"]
    monkeypatch.setattr(made._bus, "task_state", lambda task: "paused:x", raising=False)
    monkeypatch.setattr(made._bus, "task_calls", lambda: [("task_1", 6, 6)], raising=False)
    monkeypatch.setattr(made._bus, "pause_reasons", lambda task: tuple(reasons), raising=False)
    made._stopped("task_1", "calls", "x", "raise-calls task_1 <n>")
    made._stopped("task_1", "time", "x", "extend task_1 <seconds>")
    assert made._needs() == [("task_1", "paused", "extend task_1 <seconds>")]
    reasons.remove("time")
    assert made._needs() == [("task_1", "paused", "raise-calls task_1 <n>")]
    made._stopped("task_1", "time", "x", "extend task_1 <seconds>")
    made._stopped("task_1", "calls", "x", "raise-calls task_1 <n>")
    reasons.append("time")
    assert made._needs() == [("task_1", "paused", "raise-calls task_1 <n>")]
    reasons.clear()
    assert made._needs() == [("task_1", "paused", "")]
