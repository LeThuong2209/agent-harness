import json
import re
import time
import pytest
from harness import tui
from harness.auditlog import verify
from harness.bus import HUMAN_ID, MAX_TASK_CALLS, MAX_TASK_TOKENS, Bus
from harness.console import parse_command
from harness.tui import Screen, cells
from fakes import output_text, schema_message
from test_cli_run import env
from test_cli_time_limit import write_scenario
from test_task_tokens import WAY_ON, chatty, console_for, stopped
from test_tui_run import Bus as ScreenBus
from test_tui_run import console, named, terminal

# 3.84: task hết token thì giao diện chia ô hiện một cửa sổ hỏi chủ dự án có nâng trần không.

STOP = ("task_1", 51240, 50000, 6)
OTHER = ("task_2", 700, 600, 2)

class Shown:
    """Màn hình có đồng hồ riêng: mỗi lần `draw` là một khung hình, như vòng vẽ thật."""
    def __init__(self, *stops, size=(24, 80)):
        self.screen, self.size, self.now = Screen(), size, 100.0
        if stops:
            self.screen.event("stops", list(stops))

    def draw(self, later=0.0):
        self.now += later
        self.grid, self.cursor = self.screen.render(*self.size, self.now)
        return ["".join(text for text, _ in row) for row in self.grid]

    def ready(self):
        """Hiện cửa sổ rồi chờ qua khoảng bỏ qua phím."""
        self.draw()
        self.draw(1.0)
        return self

    def press(self, *keys):
        """Trả về các dòng lệnh được gửi; vẽ lại sau mỗi phím."""
        sent = []
        for key in keys:
            if (line := self.screen.key(key)) is not None:
                sent.append(line)
            self.draw()
        return sent

    def has(self, word):
        return any(word in line for line in self.draw())

    def chosen(self):
        found = [re.search(r"❯ (\d)", line)[1] for line in self.draw() if "❯" in line]
        return found[0] if found else None

ASKING = "Out of tokens"

# ---------- cửa sổ ----------

def test_no_window_while_no_task_is_stopped():
    assert not Shown().has(ASKING)

def test_the_window_says_which_task_and_how_much():
    lines = "\n".join(Shown(STOP).draw())
    for word in (f"{ASKING} · task_1", "51,240/50,000 tokens", "6 calls", "1. Add 10,000 tokens", "2. Another number", "3. Later", "Esc"):
        assert word in lines

@pytest.mark.parametrize("used, calls, said", [(44360, 6, "about 2 calls"), (10000, 1, "about 1 call"), (10001, 1, "about 1 call"), (100, 1, "about 100 calls")])
def test_the_default_is_explained_in_calls(used, calls, said):
    assert Shown(("task_1", used, 50, calls)).has(said)

def test_a_task_without_calls_or_tokens_has_no_estimate():
    assert Shown(("task_1", 60, 50, 0)).has("Add 10,000 tokens ") and not Shown(("task_1", 0, 0, 3)).has("about")

@pytest.mark.parametrize("size", [(24, 80), (31, 97), (50, 200)])
def test_the_window_keeps_every_row_as_wide_as_the_terminal(size):
    shown = Shown(("t" * 64, 99_999_999, 99_999_998, 99999), size=size)
    for number in range(80):
        shown.screen.event("chat", "漢" * number)
        shown.screen.event("chat", "é" * number)
    lines = shown.draw()
    assert any(ASKING in line for line in lines) and len(lines) == size[0] and {cells(line) for line in lines} == {size[1]}

def test_the_text_around_the_window_stays():
    plain, shown = Shown(size=(40, 120)), Shown(STOP, size=(40, 120))
    for made in (plain, shown):
        made.screen.event("chat", "first line")
    before, after = plain.draw(), shown.draw()
    changed = [index for index, (one, two) in enumerate(zip(before, after)) if one != two]
    assert changed == list(range(changed[0], changed[-1] + 1)) and 8 <= len(changed) <= 14
    left = after[changed[0]].index("┌─ Out of tokens")
    assert all(one[:left] == two[:left] for one, two in zip(before, after)) and "first line" in after[1]

def test_colors_around_the_window_stay():
    shown = Shown(size=(40, 120))
    for _ in range(60):
        shown.screen.event("chat", "x" * 60, "alert")
    shown.screen.event("stops", [STOP])
    shown.draw()
    row = next(row for row in shown.grid if any("51,240" in text for text, _ in row))
    assert any(code == "\x1b[33m" and set(text) == {"x"} for text, code in row)

@pytest.mark.parametrize("start, stop, kept", [(0, 3, "漢 "), (1, 4, " 字"), (1, 3, "  "), (0, 4, "漢字")])
def test_a_wide_letter_cut_in_half_becomes_a_space(start, stop, kept):
    assert "".join(text for text, _ in tui._span([("漢字", None)], start, stop)) == kept

def test_an_accent_stays_with_its_letter_at_the_edge():
    row = [("ae\u0301b", None)]
    assert tui._span(row, 0, 2) == [("ae\u0301", None)] and tui._span(row, 2, 3) == [("b", None)]

def test_the_accent_of_a_letter_cut_in_half_goes_with_it():
    assert tui._span([("漢\u0301b", None)], 1, 3) == [(" b", None)] and tui._span([("漢", None), ("\u0301b", None)], 1, 3) == [(" ", None), ("b", None)]

# ---------- chọn ----------

def test_enter_raises_by_ten_thousand():
    shown = Shown(STOP).ready()
    assert shown.press("enter") == ["raise-tokens task_1 10000"] and not shown.has(ASKING)

@pytest.mark.parametrize("keys, number", [
    ((), "1"), (("down",), "2"), (("down", "down"), "3"), (("down", "down", "down"), "1"), (("up",), "3"), (("down", "up"), "1"),
    (("2",), "2"), (("3",), "3"), (("3", "1"), "1"),
])
def test_arrows_and_digits_only_move_the_choice(keys, number):
    shown = Shown(STOP).ready()
    assert shown.press(*keys) == [] and shown.chosen() == number

@pytest.mark.parametrize("key", ["0", "4", "x", "/", " ", "tab", "pgup", "home", "backspace"])
def test_any_other_key_means_the_owner_is_typing_and_takes_the_choice_away(key):
    shown = Shown(STOP).ready()
    assert shown.press(key) == [] and shown.chosen() is None and shown.has("was not sent") and shown.screen._editor.text == ""
    shown.draw(5.0)
    assert shown.press("enter") == [] and shown.has(ASKING)

def test_a_new_size_of_the_window_is_not_a_key():
    shown = Shown(STOP).ready()
    assert shown.press("") == [] and shown.chosen() == "1" and not shown.has("was not sent")
    assert shown.press("enter") == ["raise-tokens task_1 10000"]

@pytest.mark.parametrize("key, number, sent", [("down", "1", ["raise-tokens task_1 10000"]), ("up", "3", []), ("1", "1", ["raise-tokens task_1 10000"]), ("3", "3", [])])
def test_after_stray_keys_a_choice_must_be_made_first(key, number, sent):
    shown = Shown(STOP).ready()
    shown.press(*"/usage")
    shown.draw(1.0)
    assert shown.press(key) == [] and shown.chosen() == number and not shown.has("was not sent")
    assert shown.press("enter") == sent and not shown.has(ASKING)

@pytest.mark.parametrize("keys", [("esc",), ("3", "enter")])
def test_later_sends_nothing_and_says_how_to_go_on(keys):
    shown = Shown(STOP).ready()
    assert shown.press(*keys) == [] and not shown.has(ASKING) and shown.has("/raise-tokens task_1")

def test_the_command_line_works_again_after_the_answer():
    shown = Shown(STOP).ready()
    assert shown.has(ASKING)
    shown.press("esc")
    assert shown.press(*"/usage", "enter") == ["usage"]

def test_the_same_stop_is_not_asked_twice():
    shown = Shown(STOP).ready()
    shown.press("esc")
    shown.screen.event("stops", [STOP, OTHER])
    assert shown.has(f"{ASKING} · task_2") and not shown.has(f"{ASKING} · task_1")

def test_a_new_stop_of_the_same_task_is_asked_again():
    shown = Shown(STOP).ready()
    shown.press("enter")
    shown.screen.event("stops", [])
    shown.screen.event("stops", [("task_1", 63000, 61240, 8)])
    assert shown.has("63,000/61,240 tokens")

def test_several_tasks_are_asked_one_after_another():
    shown = Shown(STOP, OTHER).ready()
    assert shown.has("· task_1") and not shown.has("· task_2")
    assert shown.press("enter") == ["raise-tokens task_1 10000"]
    # Cửa sổ thứ hai có khoảng bỏ qua phím riêng: một Enter gõ đúp không trả lời luôn câu sau.
    assert shown.has("· task_2") and shown.press("enter") == []
    shown.draw(1.0)
    assert shown.press("enter") == ["raise-tokens task_2 10000"]

def test_a_question_that_no_longer_matters_goes_away():
    shown = Shown(STOP).ready()
    assert shown.has(ASKING)
    shown.screen.event("stops", [])
    assert not shown.has(ASKING) and shown.press("enter") == []

def test_another_stop_does_not_replace_or_reset_the_open_question():
    shown = Shown(OTHER).ready()
    shown.press("2", "enter", "7")
    shown.screen.event("stops", [STOP, OTHER])
    assert shown.has("· task_2") and shown.press("enter") == ["raise-tokens task_2 7"]

# ---------- số tự nhập ----------

def custom(*keys, stop=STOP):
    shown = Shown(stop).ready()
    shown.press("2", "enter")
    return shown, shown.press(*keys)

@pytest.mark.parametrize("keys, count", [("25000", 25000), ("1", 1), ("007", 7), ("2x5,0.0k", 2500)])
def test_a_number_of_the_owner(keys, count):
    shown, sent = custom(*keys, "enter")
    assert sent == [f"raise-tokens task_1 {count}"] and not shown.has(ASKING)

def test_the_number_is_shown_while_it_is_typed_and_can_be_corrected():
    shown, _ = custom(*"25000")
    assert shown.has("> 25,000 ")
    shown.press("backspace")
    assert shown.has("> 2,500 ") and shown.press("enter") == ["raise-tokens task_1 2500"]

def test_the_cursor_is_in_the_number_and_hidden_in_the_choices():
    shown = Shown(STOP).ready()
    assert shown.cursor is None
    shown.press("2", "enter", *"1234")
    y, x = shown.cursor
    line = "".join(text for text, _ in shown.grid[y])
    assert cells(line[:line.index("> 1,234") + len("> 1,234")]) == x

@pytest.mark.parametrize("keys", ["", "0", "000", "x", "²", "٣"])
def test_a_number_below_one_is_refused_in_the_window(keys):
    shown, sent = custom(*keys, "enter")
    assert sent == [] and shown.has(ASKING) and shown.has("from 1 to")
    assert shown.press("5", "enter") == ["raise-tokens task_1 5"]

def test_the_largest_number_is_what_the_bus_accepts():
    room = MAX_TASK_TOKENS - STOP[1]
    shown, sent = custom(*str(room + 1), "enter")
    assert sent == [] and shown.has(f"{room:,}")
    assert custom(*str(room), "enter")[1] == [f"raise-tokens task_1 {room}"]

def test_the_default_never_offers_more_than_the_bus_accepts():
    shown = Shown(("task_1", MAX_TASK_TOKENS - 5000, 99_000_000, 10000)).ready()
    assert shown.has("1. Add 5,000 tokens (about 1 call)") and shown.press("enter") == ["raise-tokens task_1 5000"]

def test_a_very_long_number_stays_inside_the_window():
    shown, _ = custom(*"9" * 500)
    assert {cells(line) for line in shown.draw()} == {80} and shown.press("enter") == [] and shown.has("from 1 to")

def test_the_refusal_goes_away_with_the_next_key():
    shown, _ = custom("enter")
    assert shown.has("from 1 to")
    shown.press("5")
    assert not shown.has("from 1 to")

def test_pasting_thousands_of_digits_does_not_break_the_screen():
    shown, _ = custom()
    for _ in range(5000):
        shown.screen.key("9")
    assert shown.has("> 999,999,999,999 ")

def test_esc_goes_from_the_number_back_to_the_choices():
    shown, _ = custom(*"12")
    assert shown.press("esc") == [] and shown.chosen() == "2" and shown.has(ASKING)
    shown.press("enter")
    assert not shown.has("> 12") and shown.press("esc", "esc") == [] and not shown.has(ASKING)

# ---------- không trả lời nhầm ----------

def test_a_line_being_typed_is_finished_first():
    shown = Shown()
    shown.press(*"/usa")
    shown.screen.event("stops", [STOP])
    assert not shown.has(ASKING) and shown.press(*"ge", "enter") == ["usage"]
    assert shown.has(ASKING)

def test_clearing_the_line_lets_the_question_in():
    shown = Shown()
    shown.press("/")
    shown.screen.event("stops", [STOP])
    assert not shown.has(ASKING)
    shown.press("backspace")
    assert shown.has(ASKING)

@pytest.mark.parametrize("key", ["enter", "esc", "down", "up", ""])
def test_keys_right_after_the_window_opens_are_ignored(key):
    shown = Shown(STOP)
    shown.draw()
    shown.draw(0.4)
    assert shown.press(key) == [] and shown.has(ASKING) and shown.chosen() == "1"

def test_a_command_typed_blindly_does_not_answer():
    shown = Shown(STOP)
    shown.draw()
    sent = []
    for key in [*"/changes task_1", "enter"]:
        shown.draw(0.2)
        sent += shown.press(key)
    shown.draw(1.0)
    assert sent == [] and shown.press("enter") == [] and shown.has(ASKING) and shown.chosen() is None

@pytest.mark.parametrize("wait", [0.0, 1.0])
def test_a_command_finished_after_a_pause_does_not_answer(wait):
    shown = Shown(STOP)
    shown.draw()
    shown.draw(wait)
    shown.press(*"/usage")
    shown.draw(3.0)
    assert shown.press("enter") == [] and shown.has(ASKING)

# ---------- phần thay đổi bị cửa sổ che ----------

def looking(*stops, count=8):
    """`/changes task_2` vừa in xong đúng lúc cửa sổ hỏi hiện ra."""
    shown = Shown()
    shown.press(*"/changes task_2", "enter")
    shown.screen.event("command", "changes task_2")
    for number in range(count):
        shown.screen.event("result", f"  | +line {number};", "diff")
    shown.screen.event("done")
    shown.screen.event("stops", list(stops))
    return shown

def test_changes_behind_the_window_do_not_count_as_read():
    shown = looking(STOP).ready()
    assert not shown.has("line 0;") and shown.has("line 7;")
    line, = shown.press("enter")
    shown.screen.event("command", line)
    shown.screen.event("result", "ok")
    shown.screen.event("done")
    assert shown.press(*"/apply task_2", "enter") == [] and shown.has("task_2 was not applied")

def test_changes_count_as_read_once_the_window_is_gone():
    shown = looking(STOP).ready()
    shown.press("esc")
    assert shown.has("line 0;") and shown.press(*"/apply task_2", "enter") == ["apply task_2"]

def test_scrolling_away_in_the_same_moment_the_window_closes_is_not_reading():
    shown = looking(STOP, count=40).ready()
    shown.screen._panes["result"].scroll(99)
    shown.draw()
    shown.screen.key("esc")
    shown.screen.key("home")
    shown.draw()
    assert shown.press(*"/apply task_2", "enter") == []

def test_changes_read_before_the_window_opened_stay_read():
    shown = looking()
    shown.draw()
    shown.screen.event("stops", [STOP])
    shown.ready().press("esc")
    assert shown.press(*"/apply task_2", "enter") == ["apply task_2"]

def test_a_command_typed_blindly_after_a_while_does_not_answer():
    shown = Shown(STOP).ready()
    sent = []
    for key in [*"/changes task_1", "enter"]:
        sent += shown.press(key)
        shown.draw(0.2)
    assert sent == [] and shown.has(ASKING)

def test_a_small_window_has_no_question_and_the_line_works():
    shown = Shown(STOP, size=(10, 40))
    assert not shown.has(ASKING) and shown.press(*"/usage", "enter") == ["usage"]
    shown.size = (24, 80)
    assert shown.has(ASKING) and shown.press("enter") == []

def test_a_window_made_small_gives_the_keys_back_to_the_line():
    shown = Shown(STOP).ready()
    assert shown.has(ASKING)
    shown.size = (10, 40)
    shown.draw()
    assert shown.press("enter") == [] and shown.press(*"/usage", "enter") == ["usage"]

def test_a_question_that_comes_back_ignores_the_first_keys_again():
    shown = Shown(STOP).ready()
    shown.size = (10, 40)
    shown.draw(5.0)
    shown.size = (24, 80)
    assert shown.has(ASKING) and shown.press("enter") == [] and shown.has(ASKING)

def test_the_escape_key_has_a_name():
    assert tui.key_name("\x1b") == "esc"

def test_escape_does_nothing_in_the_command_line():
    shown = Shown()
    assert shown.press(*"/us", "esc", *"age", "enter") == ["usage"]

# ---------- lõi báo cho màn hình ----------

class Stopping(ScreenBus):
    """`task_1` vừa hết token; `state` và `spent` đổi được để giả các việc xảy ra sau đó."""
    def __init__(self):
        super().__init__()
        self.stops, self.state, self.spent = [("task_1", 230, 200)], "paused_budget", (230, 200)

    def take_token_stops(self):
        stops, self.stops = self.stops, []
        return stops

    def task_state(self, task_id):
        return self.state

    def task_tokens(self):
        return [("task_1", *self.spent)]

def test_a_stop_is_sent_to_the_screen_and_stays_in_the_conversation():
    made, events = console(Stopping())
    made._step()
    made._step()
    assert named(events, "stops") == [([("task_1", 230, 200, 7)],)]
    assert sum("task task_1 stopped: 230/200 tokens used" in text for text, _ in named(events, "chat")) == 1

@pytest.mark.parametrize("change", [{"state": "killed"}, {"state": "done"}, {"state": "running", "spent": (230, 10230)}, {"spent": (230, 10230)}])
def test_a_stop_that_is_over_is_taken_back(change):
    source = Stopping()
    made, events = console(source)
    made._step()
    for name, value in change.items():
        setattr(source, name, value)
    made._step()
    assert named(events, "stops")[-1] == ([],) and len(named(events, "stops")) == 2

def test_a_stop_for_time_as_well_is_still_asked():
    source = Stopping()
    source.state = "paused_time"
    made, events = console(source)
    made._step()
    assert named(events, "stops") == [([("task_1", 230, 200, 7)],)]

@pytest.mark.parametrize("over", [0, 500])
def test_a_task_at_the_hard_limit_is_not_asked_about(over):
    source = Stopping()
    source.spent = (MAX_TASK_TOKENS + over, MAX_TASK_TOKENS)
    source.stops = [("task_1", *source.spent)]
    made, events = console(source)
    made._step()
    said = " ".join(text for text, _ in named(events, "chat"))
    assert named(events, "stops") == [] and "cannot be raised" in said and "raise-tokens" not in said

def test_a_task_one_token_below_the_hard_limit_is_asked_about():
    source = Stopping()
    source.spent = (MAX_TASK_TOKENS - 1, 5)
    source.stops = [("task_1", *source.spent)]
    made, events = console(source)
    made._step()
    assert len(named(events, "stops")) == 1 and any("raise-tokens task_1" in text for text, _ in named(events, "chat"))

def test_a_session_without_stops_sends_nothing():
    made, events = console()
    made._step()
    assert named(events, "stops") == []

# ---------- lệnh, với Bus thật ----------

def test_the_command_without_a_number_adds_ten_thousand(stopped, log):
    _, text = console_for(stopped, log, "raise-tokens task_1")
    assert "ok raise-tokens task_1 total=10230\n" in text

def test_the_window_and_the_command_add_the_same_amount():
    line, = Shown(STOP).ready().press("enter")
    assert parse_command(line).args == ("task_1", tui.DEFAULT_TOKENS)

def test_the_plain_console_still_only_prints_a_line(log):
    made = Bus(log, max_hop=1000)
    chatty(made)
    made.post_human("lead_1", "go", "task_1")
    made.set_task_token_limit("task_1", 200)
    _, text = console_for(made, log)
    assert text.count(f"task task_1 stopped: 230/200 tokens used; {WAY_ON}\n") == 1 and ASKING not in text

# ---------- cả chương trình trong terminal giả ----------

def limited(env, fake_ollama, replies=2):
    for number in range(replies):
        fake_ollama.queue(output_text(schema_message("lead_1", "report", f"reply-{number}")))
    write_scenario(env, fake_ollama.port, None)
    with env["scenario"].open("a", encoding="utf-8") as f:
        f.write("    max_tokens: 10\n")

def raised(env):
    rows = [json.loads(line) for line in env["log"].read_text(encoding="utf-8").splitlines()]
    return [row["data"] for row in rows if row["data"].get("command") == "raise_tokens"]

def test_the_window_opens_and_the_answer_reaches_the_task(env, fake_ollama, terminal):
    limited(env, fake_ollama)
    window = terminal(env)
    window.wait("Out of tokens · task_1", "❯ 1. Add 10,000 tokens")
    time.sleep(0.8)
    window.type("2")
    window.wait("❯ 2.")
    window.type("\r")
    window.wait("> ")
    window.type("4321\r")
    window.wait("ok raise-tokens task_1 total=")
    window.type("/quit\r")
    assert window.close() == 0 and verify(env["log"]) > 0
    (entry,) = raised(env)
    assert entry["extra"] == 4321 and entry["by"] == HUMAN_ID

def test_esc_in_the_terminal_leaves_the_task_stopped(env, fake_ollama, terminal):
    limited(env, fake_ollama)
    window = terminal(env)
    window.wait("Out of tokens · task_1")
    time.sleep(0.8)
    window.type("\x1b")
    window.wait("/raise-tokens task_1 ")
    window.type("/state task_1\r")
    window.wait("paused_budget")
    window.type("/quit\r")
    assert window.close() == 0 and raised(env) == []

def test_ctrl_c_still_stops_while_the_window_is_open(env, fake_ollama, terminal):
    limited(env, fake_ollama)
    window = terminal(env)
    window.wait("Out of tokens · task_1")
    window.type("\x03")
    assert window.close() == 130 and verify(env["log"]) > 0

# ---------- hết số lần gọi (3.98) ----------

CALLS = ("task_1", 20, 20)
OUT = "Out of calls"

def out_of_calls(*stops):
    shown = Shown()
    shown.screen.event("call_stops", list(stops))
    return shown.ready()

def test_the_window_for_calls_says_how_many_were_used():
    lines = "\n".join(out_of_calls(CALLS).draw())
    for word in (f"{OUT} · task_1", "Used 20/20 calls.", "1. Add 10 calls", "2. Another number", "3. Later"):
        assert word in lines
    assert "token" not in lines

@pytest.mark.parametrize("keys, sent", [(("enter",), ["raise-calls task_1 10"]), (("2", "enter", "2", "5", "enter"), ["raise-calls task_1 25"]), (("esc",), []), (("3", "enter"), [])])
def test_the_answer_about_calls_becomes_a_command(keys, sent):
    shown = out_of_calls(CALLS)
    assert shown.press(*keys) == sent and not shown.has(OUT)
    assert not sent or parse_command(sent[0]).name == "raise-calls"

def test_later_says_how_to_add_calls():
    shown = out_of_calls(CALLS)
    shown.press("esc")
    assert shown.has("/raise-calls task_1 10") and not shown.has("/raise-tokens")

def test_the_number_of_calls_stops_at_what_the_bus_accepts():
    shown = out_of_calls(("task_1", MAX_TASK_CALLS - 4, MAX_TASK_CALLS - 4))
    assert shown.has("1. Add 4 calls") and shown.press("2", "enter", "5", "enter") == [] and shown.has("from 1 to 4.") and shown.has("How many more calls?")
    assert shown.press("backspace", "4", "enter") == ["raise-calls task_1 4"]

def test_a_window_about_calls_closes_when_the_stop_is_over():
    shown = out_of_calls(CALLS)
    assert shown.has(OUT)
    shown.screen.event("call_stops", [])
    assert not shown.has(OUT)

def test_calls_and_tokens_are_asked_one_after_the_other():
    shown = out_of_calls(CALLS)
    shown.screen.event("stops", [OTHER])
    assert shown.has(OUT) and shown.press("enter") == ["raise-calls task_1 10"]
    shown.draw(1.0)
    assert shown.press("enter") == ["raise-tokens task_2 10000"]

class OutOfCalls(ScreenBus):
    def __init__(self):
        super().__init__()
        self.stops, self.state, self.used = [("task_1", 14, 14)], "paused_budget", (14, 14)

    def take_call_stops(self):
        stops, self.stops = self.stops, []
        return stops

    def task_state(self, task_id):
        return self.state

    def task_calls(self):
        return [("task_1", *self.used)]

@pytest.mark.parametrize("change", [{"state": "killed"}, {"state": "running", "used": (14, 24)}, {"used": (14, 24)}])
def test_a_stop_for_calls_is_sent_once_and_taken_back(change):
    source = OutOfCalls()
    made, events = console(source)
    made._step()
    made._step()
    assert named(events, "call_stops") == [([("task_1", 14, 14)],)] and named(events, "stops") == []
    for name, value in change.items():
        setattr(source, name, value)
    made._step()
    assert named(events, "call_stops")[1:] == [([],)]

def test_ten_more_calls_are_accepted_by_the_real_bus(log):
    bus = Bus(log, max_hop=1000)
    chatty(bus)
    bus.post_human("lead_1", "go", "task_1")
    bus.set_task_call_limit("task_1", 3)
    bus.run()
    (stop,) = bus.take_call_stops()
    line, = out_of_calls(stop).press("enter")
    _, text = console_for(bus, log, line)
    assert "ok raise-calls task_1 total=13\n" in text and bus.task_calls() == [("task_1", 13, 13)]
