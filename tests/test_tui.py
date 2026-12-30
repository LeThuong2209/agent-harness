import ast
import re
import time
import unicodedata
from pathlib import Path
import pytest
from harness.console import MAX_LINE, ConsoleError, parse_command
from harness.tui import MAX_CHAT, MIN_COLS, MIN_ROWS, Busy, Editor, Pane, Screen, cells, fit, layout, wrap

# 3.68a: phần tính toán của giao diện chia ô (chưa vẽ gì ra terminal).

HASH = "a" * 64
RED, GREEN, YELLOW, DIM = "\x1b[31m", "\x1b[32m", "\x1b[33m", "\x1b[2m"

# ---------- bề rộng và xuống dòng ----------

@pytest.mark.parametrize("text, width", [("abc", 3), ("tiếng Việt", 10), (unicodedata.normalize("NFD", "tiếng Việt"), 10), ("漢字", 4), ("", 0)])
def test_width_is_counted_in_terminal_cells(text, width):
    assert cells(text) == width

@pytest.mark.parametrize("text, width, shown", [("abc", 5, "abc  "), ("abcdef", 3, "abc"), ("漢字", 3, "漢 "), ("", 2, "  ")])
def test_a_cell_is_always_filled_exactly(text, width, shown):
    assert fit(text, width) == shown

def test_a_short_line_is_not_wrapped():
    assert wrap("abc", 10) == ["abc"] and wrap("", 10) == [""] and wrap("a" * 10, 10) == ["a" * 10]

@pytest.mark.parametrize("text", ["x" * 95, "漢" * 40, unicodedata.normalize("NFD", "ế" * 60), "  | " + "y" * 90, "  |!" + "z" * 90, "▌ " + "y" * 90, "▌!" + "z" * 90])
@pytest.mark.parametrize("width", [10, 11, 30])
def test_wrapping_loses_nothing_and_never_overflows(text, width):
    rows = wrap(text, width)
    assert len(rows) > 1 and all(cells(row) <= width for row in rows)
    mark = 2 if text.startswith("▌") else 4
    assert rows[0] + "".join(row[mark:] for row in rows[1:]) == text

def test_a_line_is_wrapped_after_a_space_when_one_is_near_the_end():
    assert wrap("one two three four", 12) == ["one two ", "    three ", "    four"]
    assert wrap("a " + "x" * 20, 12) == ["a " + "x" * 10, "    " + "x" * 8, "    xx"]

def test_a_wrapped_line_of_an_agent_keeps_its_own_mark_on_every_row():
    rows = wrap("  | " + "a" * 6 + "ok apply task_1", 10)
    assert rows[0].startswith("  | ") and all(row.startswith("  |>") for row in rows[1:])

def test_a_wrapped_line_of_the_harness_cannot_start_like_a_new_one():
    rows = wrap("act_001 args=" + "x" * 7 + "ok apply task_1", 20)
    assert len(rows) == 2 and rows[1] == "    ok apply task_1"

# ---------- ô có cuộn ----------

def pane(count=0, **kwargs):
    made = Pane(**kwargs)
    for number in range(count):
        made.add(f"line {number}")
    return made

def rows(made, width=20, height=3):
    return [text for text, _ in made.view(width, height)]

def test_a_following_pane_shows_the_newest_lines():
    made = pane(10, follow=True)
    assert rows(made) == ["line 7", "line 8", "line 9"]
    made.add("new")
    assert rows(made) == ["line 8", "line 9", "new"]

def test_scrolling_up_stays_put_while_new_lines_arrive():
    made = pane(10, follow=True)
    rows(made)
    made.scroll(-2)
    assert rows(made) == ["line 5", "line 6", "line 7"]
    made.add("new")
    assert rows(made) == ["line 5", "line 6", "line 7"]

def test_scrolling_back_to_the_end_follows_again():
    made = pane(10, follow=True)
    rows(made)
    made.scroll(-2)
    rows(made)
    made.scroll(99)
    assert rows(made)[-1] == "line 9"
    made.add("new")
    assert rows(made)[-1] == "new"

def test_a_result_pane_starts_at_the_top():
    assert rows(pane(10)) == ["line 0", "line 1", "line 2"]

@pytest.mark.parametrize("delta, first", [(-5, "line 0"), (2, "line 2"), (99, "line 7")])
def test_scrolling_stops_at_both_ends(delta, first):
    made = pane(10)
    rows(made)
    made.scroll(delta)
    assert rows(made)[0] == first

def test_the_position_counts_rows_on_the_screen():
    made = pane(10)
    rows(made)
    assert made.position() == "1-3/10"
    short = pane(2)
    rows(short)
    assert short.position() == ""

def test_a_long_line_takes_several_rows_and_all_of_them_can_be_seen():
    made = Pane()
    made.add("x" * 60)
    first = rows(made, 20, 2)
    made.scroll(99)
    last = rows(made, 20, 2)
    assert made.position() == "3-4/4" and "".join([first[0], *(row[4:] for row in (first[1], *last))]) == "x" * 60

def test_a_new_width_wraps_again():
    made = Pane()
    made.add("x" * 30)
    assert len(rows(made, 10, 9)) > len(rows(made, 40, 9)) == 1

def test_the_end_counts_as_seen_only_when_it_was_on_the_screen():
    made = pane(10)
    assert not made.seen_end
    rows(made)
    assert not made.seen_end
    made.scroll(99)
    assert not made.seen_end
    rows(made)
    assert made.seen_end
    made.scroll(-99)
    rows(made)
    assert made.seen_end

def test_more_lines_after_the_end_was_seen_must_be_seen_too():
    made = pane(2)
    rows(made)
    assert made.seen_end
    for number in range(5):
        made.add("more")
    rows(made)
    assert not made.seen_end

def test_a_pane_without_height_has_seen_nothing():
    made = pane(1)
    assert rows(made, 20, 0) == [] and not made.seen_end
    made.scroll(9)
    assert rows(made, 20, 0) == [] and not made.seen_end

def test_an_empty_pane_has_no_end_to_see():
    made = pane()
    assert rows(made) == [] and not made.seen_end

def test_a_result_pane_read_to_its_end_does_not_jump_when_more_arrives():
    made = pane(10)
    rows(made)
    made.scroll(99)
    made.add("more")
    assert rows(made) == ["line 7", "line 8", "line 9"]

def test_a_new_width_keeps_the_line_being_read_on_top():
    made = Pane()
    for number in range(20):
        made.add(f"{number:02d}" + "x" * 30)
    rows(made, 40, 3)
    made.scroll(7)
    assert rows(made, 40, 3)[0].startswith("07") and rows(made, 20, 3)[0].startswith("07") and rows(made, 40, 3)[0].startswith("07")

def test_clearing_a_pane_starts_over():
    made = pane(10)
    rows(made)
    made.scroll(99)
    rows(made)
    made.clear()
    made.add("fresh")
    assert not made.seen_end and rows(made) == ["fresh"]

def test_the_oldest_lines_are_dropped_and_counted():
    made = pane(8, follow=True, limit=5)
    assert rows(made, 40, 9) == ["(3 older lines are only in the log)", *(f"line {n}" for n in range(3, 8))]

def test_dropping_old_lines_does_not_move_what_is_being_read():
    made = pane(5, follow=True, limit=5)
    rows(made, 20, 2)
    made.scroll(-1)
    before = rows(made, 20, 2)
    for _ in range(2):
        made.add("new")
        assert rows(made, 20, 2) == before

def test_every_row_of_a_wrapped_line_has_the_color_of_the_line():
    made = Pane()
    made.add("  | +" + "x" * 40, "diff")
    made.add("error " + "x" * 40)
    colors = [color for _, color in made.view(20, 20)]
    assert set(colors) == {GREEN, RED} and colors.count(GREEN) > 1 and colors.count(RED) > 1

# ---------- ô gõ lệnh ----------

def typed(*keys):
    editor = Editor()
    lines = [line for key in keys if (line := editor.key(key)) is not None]
    return editor, lines

def test_typing_and_enter_give_one_line():
    editor, lines = typed(*"xin chào", "enter")
    assert lines == ["xin chào"] and (editor.text, editor.cursor) == ("", 0)

@pytest.mark.parametrize("keys, text, cursor", [
    ((*"abc", "left", "x"), "abxc", 3), ((*"abc", "backspace"), "ab", 2), ((*"abc", "left", "delete"), "ab", 2),
    ((*"abc", "home", "x"), "xabc", 1), ((*"abc", "home", "end", "x"), "abcx", 4), ((*"abc", "home", "right", "backspace"), "bc", 0),
    (("backspace", "delete", "left", "right"), "", 0),
])
def test_editing_keys(keys, text, cursor):
    editor, _ = typed(*keys)
    assert (editor.text, editor.cursor) == (text, cursor)

@pytest.mark.parametrize("key", ["\x1b", "\x00", "\u202e", "\t", "f5", ""])
def test_unknown_keys_and_control_characters_are_ignored(key):
    assert typed("a", key)[0].text == "a"

def test_a_line_that_is_too_long_is_refused_and_never_cut_to_a_valid_one():
    sent = enter(screen(), "x" * (MAX_LINE + 500))
    assert len(sent) == MAX_LINE + 1
    with pytest.raises(ConsoleError, match="line_too_long"):
        parse_command(sent)

def test_up_and_down_walk_through_the_old_commands():
    editor, _ = typed(*"one", "enter", *"two", "enter", *"dra")
    seen = []
    for key in ("up", "up", "up", "down", "down", "down"):
        editor.key(key)
        seen.append(editor.text)
    assert seen == ["two", "one", "one", "two", "dra", "dra"] and editor.cursor == 3

def test_empty_and_repeated_lines_are_not_kept():
    editor, lines = typed("enter", *"one", "enter", *"one", "enter", "up", "up")
    assert lines == ["", "one", "one"] and editor.text == "one"
    editor.key("down")
    assert editor.text == ""

def test_a_long_line_goes_on_in_the_next_row():
    editor, _ = typed(*"abcdefghij")
    assert editor.rows(5, 9) == (["abcd", "efgh", "ij"], (2, 2), False, False)
    editor.key("home")
    assert editor.rows(5, 9) == (["abcd", "efgh", "ij"], (0, 0), False, False)

def test_between_two_rows_the_cursor_is_at_the_start_of_the_next():
    editor, _ = typed(*"abcdefghij")
    editor.cursor = 4
    assert editor.rows(5, 9)[1] == (1, 0)

def test_letters_with_separate_accents_fill_the_row():
    editor = Editor()
    editor.text = unicodedata.normalize("NFD", "ế" * 30)
    assert [cells(row) for row in editor.rows(11, 9)[0]] == [10, 10, 10]

def test_a_long_line_is_broken_after_a_word():
    editor, _ = typed(*"make the header sticky")
    assert editor.rows(12, 9)[0] == ["make the ", "header ", "sticky"]

@pytest.mark.parametrize("text", ["x" * 300, "漢" * 150, "one two " * 40, unicodedata.normalize("NFD", "ế" * 200), "a " + "b" * 90, " " * 100])
@pytest.mark.parametrize("width", [2, 3, 10, 76])
def test_no_letter_is_lost_and_the_cursor_always_fits(text, width):
    editor = Editor()
    editor.text = text
    for editor.cursor in range(0, len(text) + 1, 7):
        found, (y, x), above, below = editor.rows(width, 1000)
        assert "".join(found) == text and not above and not below and all(cells(row) < width or len(row) == 1 for row in found)
        assert 0 <= y < len(found) and x <= cells(found[y])

def test_the_cursor_is_where_the_next_letter_goes():
    editor, _ = typed(*"one two three four")
    for editor.cursor in range(len(editor.text) + 1):
        found, (y, x), _, _ = editor.rows(9, 99)
        assert len("".join(found[:y])) + x == editor.cursor

def test_only_some_rows_are_shown_around_the_cursor():
    editor, _ = typed(*"aaaabbbbccccdddd")
    assert editor.rows(5, 2) == (["cccc", "dddd"], (1, 4), True, False)
    editor.key("home")
    assert editor.rows(5, 2) == (["aaaa", "bbbb"], (0, 0), False, True)

def test_wide_characters_move_the_cursor_by_their_cells():
    editor, _ = typed(*"漢字")
    assert editor.rows(10, 1)[:2] == (["漢字"], (0, 4))

def test_a_long_request_does_not_slow_the_typing_down():
    editor = Editor()
    editor.text = "/new " + "word ế " * 280
    editor.cursor = len(editor.text)
    started = time.perf_counter()
    for _ in range(20):
        editor.rows(76, 6)
    # Trước 3.90 một lần tốn hơn 100 ms; giới hạn rộng để máy bận không làm đỏ giả.
    assert time.perf_counter() - started < 1.0

# ---------- is thinking ----------

def test_the_dots_jump_while_an_agent_thinks():
    busy = Busy()
    busy.start("coder_1", 100.0)
    texts = [busy.text(100.0 + step * 0.4) for step in range(6)]
    assert [text.count(".") for text in texts] == [1, 2, 3, 1, 2, 3]
    assert len({text.index("0s") for text in texts[:2]}) == 1 and texts[0].startswith("coder_1 is thinking.")

def test_the_seconds_are_counted():
    busy = Busy()
    busy.start("coder_1", 100.0)
    assert busy.text(112.9).endswith(" 12s")

def test_an_idle_agent_says_nothing():
    busy = Busy()
    assert busy.text(5.0) == ""
    busy.start("coder_1", 5.0)
    assert "is thinking" in busy.text(5.0)
    busy.stop()
    assert busy.text(9.0) == ""

# ---------- chia ô ----------

@pytest.mark.parametrize("size", [(MIN_ROWS - 1, 200), (200, MIN_COLS - 1), (1, 1), (0, 0)])
def test_a_small_window_has_no_layout(size):
    assert layout(*size) is None

@pytest.mark.parametrize("size", [(24, 80), (25, 81), (40, 120), (60, 250), (200, 80)])
def test_the_panes_fill_the_window(size):
    areas = layout(*size)
    assert areas.left + areas.right + 3 == size[1]
    assert areas.top + areas.bottom + 6 == size[0] and areas.pending + areas.limits + 1 == areas.top
    assert min(areas.left, areas.right) >= 30 and areas.bottom >= areas.top

@pytest.mark.parametrize("size", [(24, 80), (40, 120), (200, 80)])
def test_the_requests_take_one_row_until_there_is_one(size):
    empty, waiting = layout(*size), layout(*size, waiting=True)
    assert empty.pending == 1 and waiting.pending >= 4 and waiting.limits >= 3 and (empty.top, empty.bottom) == (waiting.top, waiting.bottom)
    assert waiting.pending + waiting.limits + 1 == waiting.top

@pytest.mark.parametrize("wanted, bottom", [(1, 3), (3, 3), (5, 5), (500, 18)])
def test_the_result_pane_is_as_tall_as_its_lines_up_to_half_of_the_window(wanted, bottom):
    areas = layout(40, 120, wanted)
    assert areas.bottom == bottom and areas.top + areas.bottom + 6 == 40 and areas.pending + areas.limits + 1 == areas.top

@pytest.mark.parametrize("reading", [True, False])
@pytest.mark.parametrize("waiting", [True, False])
@pytest.mark.parametrize("wanted", [1, 500])
@pytest.mark.parametrize("typed_rows", [1, 2, 6])
def test_the_panes_make_room_for_a_long_request(wanted, waiting, reading, typed_rows):
    areas = layout(24, 80, wanted, waiting=waiting, reading=reading, typed=typed_rows)
    assert areas.top + areas.bottom + 5 + typed_rows == 24 and areas.pending + areas.limits + 1 == areas.top
    assert min(areas.pending, areas.limits) >= 1 and areas.bottom >= 3 and areas.top >= 4

@pytest.mark.parametrize("size, bottom", [((24, 80), 14), ((40, 120), 30)])
@pytest.mark.parametrize("waiting", [True, False])
def test_reading_changes_takes_almost_the_whole_window(size, bottom, waiting):
    areas = layout(*size, 500, waiting=waiting, reading=True)
    assert areas.bottom == bottom and areas.top == 4 and (areas.pending, areas.limits) == (1, 2)

def test_short_changes_do_not_take_more_than_they_need():
    assert layout(24, 80, 5, reading=True) == layout(24, 80, 5) and layout(24, 80, 12, reading=True).bottom == 12

# ---------- cả màn hình ----------

def screen(size=(24, 80), now=100.0):
    made = Screen()
    made.render(*size, now)
    return made

def text_of(made, size=(24, 80), now=100.0):
    return ["".join(text for text, _ in row) for row in made.render(*size, now)[0]]

def enter(made, line):
    """Gõ `/` rồi `line`; trả về dòng được gửi tới lõi (không còn dấu `/`)."""
    out = [made.key(key) for key in ("/", *line, "enter")]
    return out[-1]

def changes(made, task="task_1", count=100, size=(24, 80)):
    assert enter(made, f"changes {task}") == f"changes {task}"
    made.event("command", f"changes {task}")
    for number in range(count):
        made.event("result", f"  | +line {number}", "diff")
    made.event("done")
    made.render(*size, 100.0)

@pytest.mark.parametrize("size", [(24, 80), (31, 97), (50, 200)])
def test_every_row_is_exactly_as_wide_as_the_window(size):
    made = screen()
    made.event("chat", "  | " + "漢" * 300)
    made.event("pending", ["act_001 " + "x" * 300], 1)
    made.event("limits", ["task_1 " + "y" * 100])
    made.event("busy", "coder_1", 90.0)
    lines = text_of(made, size)
    assert len(lines) == size[0] and {cells(line) for line in lines} == {size[1]}

def test_each_kind_of_news_has_its_own_pane():
    made = screen()
    made.event("chat", "hello chat")
    made.event("pending", ["act_001 fs.delete"], 1)
    made.event("limits", ["task_1 7/14"])
    made.event("command", "usage")
    made.event("result", "some result")
    lines = text_of(made)
    where = {word: next(i for i, line in enumerate(lines) if word in line) for word in ("hello chat", "act_001", "7/14", "some result")}
    assert where["hello chat"] < where["some result"] and where["act_001"] < where["7/14"] < where["some result"]

def status(made, size=(24, 80), now=100.0):
    """Dòng trạng thái: ngay trên ô gõ, dưới một đường kẻ."""
    lines = text_of(made, size, now)
    assert lines[-4].startswith("├──") and lines[-2].startswith("│> ")
    return lines[-3].strip("│").strip()

def test_the_status_line_is_empty_when_there_is_nothing_to_do():
    assert status(screen()) == ""

def test_the_dots_are_in_the_status_line():
    made = screen()
    for number in range(50):
        made.event("chat", f"chat {number}")
    made.event("busy", "coder_1", 88.0)
    lines = text_of(made)
    row = next(i for i, line in enumerate(lines) if "coder_1 is thinking" in line)
    assert "12s" in lines[row] and row == len(lines) - 3 and "chat 49" in lines[next(i for i, line in enumerate(lines) if "Tab next" in line) - 4]
    made.event("idle")
    assert not any("is thinking" in line for line in text_of(made))

def test_a_waiting_approval_is_announced_even_while_an_agent_is_thinking():
    made = screen()
    made.event("pending", ["act_001 a", "act_002 b"], 2)
    assert status(made) == "2 requests waiting for you · /pending"
    made.event("busy", "coder_1", 88.0)
    assert status(made) == "coder_1 is thinking.   12s · 2 requests waiting for you · /pending"

@pytest.mark.parametrize("tasks, said", [
    ([("task_1", "ready", "")], "task_1 is ready · /changes task_1"),
    ([("task_1", "paused", "raise-calls task_1 <n>")], "task_1 is paused · /raise-calls task_1 <n>"),
    ([("task_1", "paused", "")], "task_1 is paused · /state task_1"),
    ([("task_1", "draft", "")], ""),
    ([("task_1", "ready", ""), ("task_2", "paused", ""), ("task_3", "ready", ""), ("task_4", "draft", "")], "task_2 is paused · /state task_2 · 2 more, see Limits"),
])
def test_the_status_line_names_the_next_step(tasks, said):
    made = screen()
    made.event("tasks", tasks)
    assert status(made) == said

def test_a_request_comes_before_a_task_that_is_ready():
    made = screen()
    made.event("tasks", [("task_1", "ready", "")])
    made.event("pending", ["act_001 a"], 1)
    assert status(made) == "1 request waiting for you · /pending"
    made.event("pending", [], 0)
    assert status(made) == "task_1 is ready · /changes task_1"

def test_changes_that_were_read_can_be_applied_next():
    made = screen()
    made.event("tasks", [("task_1", "ready", "")])
    changes(made, count=3)
    assert status(made) == "task_1 is read · /apply task_1 or /discard task_1"

def test_a_task_that_worked_again_must_be_read_again():
    made = screen()
    made.event("tasks", [("task_1", "ready", "")])
    changes(made, count=3)
    made.event("tasks", [("task_1", "draft", "")])
    made.event("tasks", [("task_1", "ready", "")])
    assert status(made) == "task_1 is ready · /changes task_1" and enter(made, "apply task_1") is None

def test_the_next_step_stays_while_the_conversation_goes_on():
    made = screen()
    made.event("tasks", [("task_1", "ready", "")])
    for number in range(50):
        made.event("chat", f"chat {number}")
    assert status(made) == "task_1 is ready · /changes task_1"

def test_the_status_line_never_types_or_sends_anything():
    made = screen()
    made.event("tasks", [("task_1", "ready", "")])
    text_of(made)
    assert made.key("enter") is None and made._editor.text == ""

def test_no_request_is_said_in_words():
    made = screen()
    assert any("nothing waits for you" in line for line in text_of(made))
    made.event("pending", ["act_001 a"], 1)
    assert not any("nothing waits for you" in line for line in text_of(made))

def test_a_request_of_several_lines_is_one_request():
    made = screen()
    made.event("pending", ["act_001 fs.delete", "  args"], 1)
    assert any("1 request waiting for you" in line for line in text_of(made))
    made.event("pending", [], 0)
    assert not any("waiting for you" in line for line in text_of(made))

def test_a_long_request_can_be_read_to_its_end():
    made = screen()
    made.event("pending", ["act_001 " + "x" * 500 + "THE-END"], 1)
    assert not any("THE-END" in line for line in text_of(made))
    made.key("tab")
    for _ in range(20):
        made.key("pgdn")
        made.render(24, 80, 100.0)
    assert "THE-END" in "".join(line[47:].strip(" │") .strip() for line in text_of(made)).replace(" ", "")

def test_the_same_pending_list_again_keeps_the_place_being_read():
    made = screen()
    made.event("pending", ["act_001 " + "x" * 500], 1)
    text_of(made)
    top = text_of(made)
    made.key("tab")
    made.key("pgdn")
    before = text_of(made)
    assert before[1:5] != top[1:5]
    made.event("pending", ["act_001 " + "x" * 500], 1)
    assert text_of(made) == before

def test_tab_moves_the_focus_and_marks_it():
    made = screen()
    made.event("command", "usage")
    made.event("result", "x")
    marks = []
    for _ in range(5):
        marks.append(next(name for name in ("Result", "Chat", "Requests", "Limits") if any(f"[{name}" in line for line in text_of(made))))
        made.key("tab")
    assert marks == ["Result", "Chat", "Requests", "Limits", "Result"]

def test_page_keys_scroll_only_the_focused_pane():
    made = screen()
    for number in range(50):
        made.event("chat", f"chat {number}")
    changes(made)
    made.key("pgdn")
    lines = text_of(made)
    assert any("chat 49" in line for line in lines) and not any("line 0 " in line for line in lines) and any("line 14 " in line for line in lines)

def test_a_page_keeps_one_line_of_the_page_before():
    made = screen()
    changes(made)
    made.key("pgdn")
    assert any("line 13 " in line for line in text_of(made))

def test_an_empty_line_is_not_sent():
    assert screen().key("enter") is None

def test_a_new_command_replaces_the_old_result():
    made = screen()
    changes(made, count=3)
    made.event("command", "usage")
    made.event("result", "fresh")
    lines = text_of(made)
    assert any("fresh" in line for line in lines) and not any("line 0" in line for line in lines)

def write_request(made, text):
    for key in text:
        made.key(key)

def test_a_long_request_is_wrapped_in_the_input():
    made = screen()
    write_request(made, "/new " + "make the header sticky " * 8 + "END")
    grid, (y, x) = made.render(24, 80, 100.0)
    lines = ["".join(text for text, _ in row) for row in grid]
    assert len(lines) == 24 and {cells(line) for line in lines} == {80}
    first = next(i for i, line in enumerate(lines) if line.startswith("│> /new make"))
    assert first == 24 - 1 - 3 and lines[first + 1].startswith("│  ") and "END" in lines[y] and lines[y][:x].endswith("END") and y == 22
    made.key("home")
    assert made.render(24, 80, 100.0)[1] == (20, 3)

def test_the_input_stops_growing_and_says_that_there_is_more():
    made = screen()
    write_request(made, "/new " + "word " * 300)
    lines = text_of(made)
    typing = [line for line in lines if "word" in line]
    assert len(typing) == 6 and typing[0].startswith("│↑ ") and all(line.startswith("│  ") for line in typing[1:])
    made.key("home")
    typing = [line for line in text_of(made) if "word" in line]
    assert typing[0].startswith("│> /new ") and typing[-1].startswith("│↓ ")

def test_a_sent_request_gives_the_rows_back():
    made = screen()
    before = text_of(made)
    write_request(made, "/new " + "word " * 100)
    assert text_of(made) != before and made.key("enter").startswith("new word") and text_of(made) == before

def test_a_long_request_is_sent_whole_as_one_line():
    made = screen()
    text = "make the header sticky " * 30
    write_request(made, "/new " + text)
    assert made.key("enter") == "new " + text.strip()

def test_news_never_lands_in_the_line_being_typed():
    made = screen()
    for key in "approve act":
        made.key(key)
    made.event("chat", "news")
    grid, (y, x) = made.render(24, 80, 100.0)
    line = "".join(text for text, _ in grid[y])
    assert "> approve act " in line and cells("".join(line[:line.index("act") + 3])) == x

def test_the_cursor_is_none_and_the_input_still_works_in_a_small_window():
    made = Screen()
    grid, cursor = made.render(10, 40, 1.0)
    assert len(grid) == 10 and {cells("".join(t for t, _ in row)) for row in grid} == {40}
    assert "80x24" in "".join(t for row in grid for t, _ in row)
    assert enter(made, "quit") == "quit"

@pytest.mark.parametrize("size", [(1, 1), (1, 80), (3, 5)])
def test_a_tiny_window_does_not_break(size):
    grid, _ = Screen().render(*size, 1.0)
    assert len(grid) == size[0] and {cells("".join(t for t, _ in row)) for row in grid} == {size[1]}

# ---------- apply chỉ sau khi đọc tới cuối ----------

def refused(made):
    return any("scroll to the end" in line for line in text_of(made))

def test_a_short_apply_waits_until_the_end_was_on_the_screen():
    made = screen()
    changes(made)
    assert enter(made, "apply task_1") is None and refused(made)
    for _ in range(20):
        made.key("pgdn")
        made.render(24, 80, 100.0)
    assert enter(made, "apply task_1") == "apply task_1"

def test_changes_that_fit_on_the_screen_can_be_applied_at_once():
    made = screen()
    changes(made, count=3)
    assert enter(made, "apply task_1") == "apply task_1"

def test_another_command_in_between_does_not_undo_the_reading():
    made = screen()
    changes(made, count=3)
    made.event("command", "usage")
    made.event("done")
    assert enter(made, "apply task_1") == "apply task_1"

def test_looking_again_needs_reading_again():
    made = screen()
    changes(made, count=3)
    enter(made, "c task_1")
    assert enter(made, "apply task_1") is None

def test_a_result_that_is_still_arriving_is_not_read():
    made = screen()
    enter(made, "changes task_1")
    made.event("command", "changes task_1")
    made.event("result", "  | +x", "diff")
    text_of(made)
    assert enter(made, "apply task_1") is None

def result_title(made, size=(24, 80)):
    return next(line for line in text_of(made, size) if "Result" in line)

def test_the_title_says_how_much_of_the_changes_was_shown():
    made = screen()
    changes(made)
    assert "[Result 1-14/100 · 14%]" in result_title(made)
    made.key("pgdn")
    assert "[Result 14-27/100 · 27%]" in result_title(made)
    made.key("end")
    text_of(made)
    assert "[Result 87-100/100 · read]" in result_title(made)
    made.key("home")
    assert "[Result 1-14/100 · read]" in result_title(made)

def test_changes_that_fit_have_no_progress():
    made = screen()
    changes(made, count=3)
    assert "[Result]" in result_title(made)

def test_other_results_have_no_progress():
    made = screen()
    made.event("command", "help")
    for number in range(100):
        made.event("result", f"row {number}")
    made.event("done")
    assert "[Result 1-10/100]" in result_title(made)

def test_looking_at_changes_moves_the_focus_to_them_once():
    made = screen()
    made.key("tab")
    changes(made)
    assert "[Result" in result_title(made)
    made.key("tab")
    made.event("chat", "news")
    lines = text_of(made)
    # Tab sang ô khác thì các ô trở lại cỡ thường, và phần đang đọc vẫn còn.
    assert any("[Chat" in line for line in lines) and "Result 1-10/100" in result_title(made)

def test_another_command_leaves_the_focus_alone():
    made = screen()
    changes(made, count=3)
    made.key("tab")
    made.event("command", "usage")
    made.event("result", "x")
    assert any("[Chat" in line for line in text_of(made))

def test_the_next_command_gives_the_window_back():
    made = screen()
    changes(made)
    made.event("command", "pending")
    for number in range(100):
        made.event("result", f"row {number}")
    assert "Result 1-10/100" in result_title(made)

def test_the_status_line_says_how_to_read_on():
    made = screen()
    made.event("tasks", [("task_1", "ready", "")])
    changes(made)
    assert status(made) == "PgDn or Ctrl-F shows more of task_1, End goes to its end"
    made.key("end")
    text_of(made)
    assert status(made) == "task_1 is read · /apply task_1 or /discard task_1"

def test_a_request_is_not_hidden_while_changes_are_read():
    made = screen()
    changes(made)
    made.event("pending", ["act_001 fs.delete", "  args"], 1)
    lines = text_of(made)
    assert any("act_001 fs.delete" in line for line in lines) and status(made) == "1 request waiting for you · /pending"

def test_a_new_size_keeps_the_place_and_does_not_skip_unread_rows():
    made = screen()
    changes(made)
    made.key("pgdn")
    for size in [(40, 120), (24, 80), (10, 40), (24, 80)]:
        text_of(made, size)
    assert enter(made, "apply task_1") is None and any("line 13 " in line for line in text_of(made))

def test_two_looks_in_a_row_need_the_second_one_to_be_read():
    made = screen()
    enter(made, "changes task_1")
    enter(made, "changes task_1")
    for count in (3, 100):
        made.event("command", "changes task_1")
        for number in range(count):
            made.event("result", f"  | +line {number}", "diff")
        made.event("done")
        text_of(made)
        assert enter(made, "apply task_1") is None

def test_the_end_of_an_older_command_does_not_count_for_a_new_one():
    made = screen()
    changes(made, count=3)
    enter(made, "changes task_1")
    made.event("command", "changes task_1")
    made.event("result", "  | +first line", "diff")
    text_of(made)
    made.event("result", "  | +second line", "diff")
    assert enter(made, "apply task_1") is None

def test_reading_one_task_does_not_allow_another():
    made = screen()
    changes(made, count=3)
    assert enter(made, "apply task_2") is None

def test_apply_with_the_hash_is_the_owners_own_choice():
    made = screen()
    changes(made)
    assert enter(made, f"apply task_1 {HASH}") == f"apply task_1 {HASH}"

def test_an_apply_uses_up_the_reading():
    made = screen()
    changes(made, count=3)
    enter(made, "apply task_1")
    assert enter(made, "apply task_1") is None

@pytest.mark.parametrize("line", ["bogus", "approve", "x" * 200, "approve act_001"])
def test_every_other_command_goes_to_the_console_as_typed(line):
    assert enter(screen(), line) == line

def test_a_ready_task_says_how_its_tests_went():
    made = screen()
    made.event("tasks", [("task_1", "ready", "tests FAILED")])
    assert any("task_1 is ready · tests FAILED · /changes task_1" in line for line in text_of(made))

def test_the_only_draft_needs_no_name():
    made = screen()
    made.event("drafts", ["task_7"])
    assert enter(made, "changes") == "changes task_7"
    made.event("command", "changes task_7")
    made.event("result", "  | +x", "diff")
    made.event("done")
    text_of(made)
    assert enter(made, "apply") == "apply task_7" and enter(made, "discard") == "discard task_7"

def test_a_short_apply_still_needs_the_end_to_be_seen():
    made = screen()
    made.event("drafts", ["task_1"])
    assert enter(made, "apply") is None and refused(made)
    changes(made)
    assert enter(made, "apply") is None

@pytest.mark.parametrize("line", ["changes", "c", "apply", "discard"])
@pytest.mark.parametrize("drafts, said", [([], "no draft with changes"), (["task_1", "task_2"], "which one: task_1, task_2")])
def test_a_missing_name_is_never_guessed(line, drafts, said):
    made = screen()
    made.event("drafts", drafts)
    assert enter(made, line) is None and any(said in shown for shown in text_of(made, (40, 160)))

def test_no_single_key_ever_approves():
    made = screen()
    made.event("pending", ["act_001 fs.delete"], 1)
    for key in ("a", "y", "enter", "tab", "pgdn", "up", "f1", " "):
        line = made.key(key)
        assert line is None or not line.startswith(("a ", "approve"))

def test_the_conversation_is_bounded():
    made = screen()
    for number in range(MAX_CHAT + 10):
        made.event("chat", f"chat {number}")
    made.key("home")
    assert any("10 older lines" in line for line in text_of(made))

def test_home_and_end_scroll_only_when_nothing_is_typed():
    made = screen()
    changes(made)
    made.key("end")
    assert any("line 99" in line for line in text_of(made))
    made.key("home")
    assert any("line 0 " in line for line in text_of(made))
    made.key("x")
    made.key("end")
    assert any("line 0 " in line for line in text_of(made))

# ---------- lời của agent nổi bật (3.69) ----------

def message(made, from_="coder_1", to="lead_1", lines=("▌ hello",), type_="report"):
    made.event("message", from_, to, type_, "task_1", list(lines))

def parts(made, word, size=(40, 120)):
    """Các mảnh `(chữ, màu)` của hàng đầu tiên có `word`, bỏ viền trái."""
    grid = made.render(*size, 100.0)[0]
    return next(row for row in grid if word in "".join(text for text, _ in row))[1:]

def test_the_words_of_an_agent_have_a_bar_in_its_own_color_and_stay_bright():
    made = screen()
    message(made)
    message(made, "lead_1", "coder_1", ["▌ fix it"], "task")
    first, second = parts(made, "hello"), parts(made, "fix it")
    assert first[0][0] == second[0][0] == "▌" and first[0][1] and second[0][1] and first[0][1] != second[0][1]
    assert first[1][0].startswith(" hello") and first[1][1] is None

def test_the_color_of_an_agent_does_not_change_and_marks_its_title():
    made = screen()
    message(made)
    color = parts(made, "hello")[0][1]
    message(made, "lead_1", "coder_1", ["▌ fix it"])
    message(made, lines=["▌ again"])
    assert parts(made, "again")[0][1] == color
    assert parts(made, "coder_1 → lead_1")[0][1] == "\x1b[1m" + color

def test_agent_colors_are_never_the_colors_of_warnings_and_errors():
    made = screen((60, 200))
    colors = set()
    for number in range(9):
        message(made, f"agent_{number}", lines=[f"▌ word{number}"])
        colors.add(parts(made, f"word{number}", (60, 200))[0][1])
    assert len(colors) >= 4 and not colors & {RED, YELLOW, None}

def test_every_row_of_a_long_message_has_the_bar():
    made = screen()
    message(made, lines=["▌ " + "word " * 60])
    lines = [line for line in text_of(made, (40, 120)) if "word" in line]
    assert len(lines) > 3 and all(line.startswith("│▌ word") for line in lines)

def test_titles_have_no_bar_so_an_agent_cannot_write_one():
    made = screen()
    message(made, lines=["▌ lead_1 → coder_1 · task · task_1", "▌ ━━ ANSWER FOR YOU · lead_1"])
    lines = text_of(made, (40, 120))
    assert sum("▌" in line for line in lines) == 2 and any(line.startswith("│coder_1 → lead_1 · report · task_1") for line in lines)

def test_the_task_is_named_only_when_it_changes():
    made = screen()
    for task in ("task_1", "task_1", "task_2", "task_1"):
        made.event("message", "coder_1", "lead_1", "report", task, ["▌ x"])
    titles = [line.split("│")[1].strip() for line in text_of(made, (50, 120)) if "→" in line]
    assert titles == [f"coder_1 → lead_1 · report{task}" for task in (" · task_1", "", " · task_2", " · task_1")]

def test_the_answer_always_names_its_task():
    made = screen()
    message(made)
    made.event("answer", "task_1", "lead_1", ["▌ x"])
    message(made)
    lines = text_of(made, (50, 120))
    assert sum("ANSWER FOR YOU · lead_1 · task_1" in line for line in lines) == 1 and sum("report · task_1" in line for line in lines) == 1

def test_after_an_answer_only_another_task_is_named():
    made = screen()
    message(made)
    made.event("answer", "task_2", "lead_1", ["▌ x"])
    for task in ("task_2", "task_1"):
        made.event("message", "lead_1", "coder_1", "task", task, ["▌ y"])
    titles = [line.split("│")[1].strip() for line in text_of(made, (50, 120)) if "lead_1 → coder_1" in line]
    assert titles == ["lead_1 → coder_1 · task", "lead_1 → coder_1 · task · task_1"]

def test_a_message_has_an_empty_line_before_it_but_not_at_the_top():
    made = screen()
    message(made)
    message(made, lines=["▌ again"])
    lines = [line[1:20].strip() for line in text_of(made, (40, 120))[1:7]]
    assert lines[0].startswith("coder_1") and lines[1] == "▌ hello" and lines[2] == "" and lines[3].startswith("coder_1") and lines[4] == "▌ again"

def test_the_answer_for_the_owner_has_a_full_wide_title():
    made = screen()
    message(made)
    made.event("answer", "task_1", "lead_1", ["▌ all good"])
    title = parts(made, "ANSWER FOR YOU")[0]
    assert "7" in re.findall(r"\d+", title[1])
    assert title[0].startswith("━━ ANSWER FOR YOU · lead_1 · task_1 ━") and title[0].endswith("━") and title[1].startswith("\x1b[1")
    assert any("not checked by the harness" in line for line in text_of(made, (40, 120))) and parts(made, "all good")[0][0] == "▌"

def test_the_title_of_the_answer_follows_the_width_of_the_window():
    made = screen()
    made.event("answer", "task_1", "lead_1", ["▌ x"])
    for size in [(40, 120), (24, 80), (50, 200)]:
        assert parts(made, "ANSWER", size)[0][0].endswith("━━")

def work(made, *names, agent="lead_1", verb="read"):
    for name in names:
        made.event("work", agent, verb, name)

def test_reading_several_files_in_a_row_is_one_dim_line():
    made = screen()
    work(made, "workspace/src/a.css", "workspace/src/b.js", "workspace/src/a.css")
    lines = [line for line in text_of(made, (40, 160)) if "lead_1" in line]
    assert len(lines) == 1 and "· lead_1 read 2 files: a.css, b.js" in lines[0] and parts(made, "read 2", (40, 160))[0][1] == DIM

def test_a_single_file_is_shown_with_its_whole_path():
    made = screen()
    work(made, "workspace/src/a.css", verb="write")
    assert any("· lead_1 wrote workspace/src/a.css" in line for line in text_of(made, (40, 160)))

def test_only_the_same_work_of_the_same_agent_in_a_row_is_joined():
    made = screen()
    work(made, "a", "b")
    work(made, "c", verb="write")
    work(made, "d", agent="coder_1", verb="write")
    message(made)
    work(made, "e", agent="coder_1", verb="write")
    lines = [line for line in text_of(made, (50, 160)) if "│· " in line]
    assert ["read 2 files: a, b" in lines[0], "wrote c" in lines[1], "coder_1 wrote d" in lines[2], "coder_1 wrote e" in lines[3], len(lines)] == [True] * 4 + [4]

def test_many_files_are_counted_not_listed():
    made = screen()
    work(made, *(f"f{number}" for number in range(9)))
    assert any("read 9 files: f0, f1, f2, +6" in line for line in text_of(made, (40, 160)))

def test_joining_does_not_move_what_is_being_read():
    made = Pane(follow=True)
    for number in range(20):
        made.add(f"line {number}")
    rows(made)
    made.scroll(-5)
    before = rows(made)
    made.replace("x" * 90)
    assert rows(made) == before
    made.scroll(99)
    assert rows(made)[-1].strip() == "x" * 6
    made.replace("short")
    assert rows(made) == ["line 17", "line 18", "short"]

def test_an_alert_is_yellow_and_never_joined():
    made = screen()
    for _ in range(2):
        made.event("chat", "* coder_1 was refused: fs.write x (not_allowed)", "alert")
    assert sum("was refused" in line for line in text_of(made, (40, 160))) == 2 and parts(made, "was refused", (40, 160))[0][1] == YELLOW

def test_the_result_pane_grows_with_its_lines():
    made = screen()
    def height():
        lines = text_of(made, (40, 120))
        return len(lines) - 5 - next(i for i, line in enumerate(lines) if "Result" in line)
    changes(made, count=1, size=(40, 120))
    assert height() == 3
    changes(made, count=8, size=(40, 120))
    assert height() == 8
    changes(made, count=100, size=(40, 120))
    assert height() == 30

def test_the_height_of_a_pane_is_counted_at_the_asked_width():
    made = Pane()
    made.add("x" * 50)
    assert made.height_at(100) == 1 and made.height_at(20) == 3

def test_the_words_of_the_owner_do_not_take_the_color_of_an_agent():
    made = screen()
    message(made, "human", "lead_1", ["▌ do it"], "task")
    message(made)
    assert parts(made, "do it")[0][1] == "\x1b[1m" and parts(made, "hello")[0][1] not in ("\x1b[1m", None)

# ---------- lệnh bắt đầu bằng / ----------

def entered(made, line):
    return [made.key(key) for key in (*line, "enter")][-1]

@pytest.mark.parametrize("line, sent", [("/quit", "quit"), ("  /quit", "quit"), ("/a act_001", "a act_001"), ("/say lead_1 task_1 see /src", "say lead_1 task_1 see /src"),
                                        ("//quit", "/quit")])
def test_a_command_starts_with_a_slash(line, sent):
    assert entered(screen(), line) == sent

@pytest.mark.parametrize("line", ["quit", "approve act_001", "kill coder_1", "hello", "/", "/  "])
def test_a_line_without_a_slash_is_not_sent_and_the_owner_is_told(line):
    made = screen()
    assert entered(made, line) is None
    assert any("a command starts with /" in shown for shown in text_of(made, (40, 160)))
    made.key("up")
    assert f"> {line.rstrip()}" in text_of(made, (40, 160))[-2]

@pytest.mark.parametrize("line", ["", "   "])
def test_a_blank_line_does_nothing(line):
    made = screen()
    before = text_of(made)
    assert entered(made, line) is None and text_of(made)[:-2] == before[:-2]

def test_a_refused_line_does_not_count_as_looking_at_the_changes():
    made = screen()
    changes(made, count=3)
    entered(made, "changes task_1")
    assert enter(made, "apply task_1") == "apply task_1"

def test_the_screen_names_its_commands_with_a_slash():
    made = screen()
    enter(made, "apply task_1")
    made.event("answer", "task_1", "lead_1", ["▌ x"])
    text = "\n".join(text_of(made, (40, 200)))
    assert all(word in text for word in ("first type /changes task_1", "/answer shows", "/help, /quit"))
    assert "/quit" in "".join(text_of(made, (10, 100)))

def test_the_harness_speaks_english_on_the_screen():
    # Chỉ xét chữ trong mã, không xét docstring: docstring là câu lệnh đứng riêng.
    tree = ast.parse((Path(__file__).parent.parent / "harness/tui.py").read_text(encoding="utf-8"))
    notes = {id(node.value) for node in ast.walk(tree) if isinstance(node, ast.Expr)}
    texts = [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in notes]
    assert len(texts) > 100 and not [text for text in texts if re.search("[\u00c0-\u01b0\u1ea0-\u1ef9]", text)]
