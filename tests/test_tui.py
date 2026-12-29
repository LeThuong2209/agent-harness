import re
import unicodedata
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

def test_a_long_line_scrolls_sideways_so_the_cursor_is_visible():
    editor, _ = typed(*"abcdefghij")
    assert editor.view(5) == ("ghij", 4)
    for _ in range(10):
        editor.key("left")
    assert editor.view(5) == ("abcde", 0)

def test_wide_characters_move_the_cursor_by_their_cells():
    editor, _ = typed(*"漢字")
    assert editor.view(10) == ("漢字", 4)

# ---------- đang suy luận ----------

def test_the_dots_jump_while_an_agent_thinks():
    busy = Busy()
    busy.start("coder_1", 100.0)
    texts = [busy.text(100.0 + step * 0.4) for step in range(6)]
    assert [text.count(".") for text in texts] == [1, 2, 3, 1, 2, 3]
    assert len({text.index("0s") for text in texts[:2]}) == 1 and texts[0].startswith("coder_1 đang suy luận.")

def test_the_seconds_are_counted():
    busy = Busy()
    busy.start("coder_1", 100.0)
    assert busy.text(112.9).endswith(" 12s")

def test_an_idle_screen_says_nothing_or_that_it_waits_for_the_owner():
    busy = Busy()
    assert busy.text(5.0) == "" and busy.text(5.0, waiting=2) == "2 yêu cầu đang chờ bạn duyệt"
    busy.start("coder_1", 5.0)
    assert "đang suy luận" in busy.text(5.0, waiting=2)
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
    assert areas.top + areas.bottom + 5 == size[0] and areas.pending + areas.limits + 1 == areas.top
    assert min(areas.left, areas.right) >= 30 and min(areas.pending, areas.limits) >= 4 and areas.bottom >= areas.top

@pytest.mark.parametrize("wanted, bottom", [(0, 3), (3, 3), (5, 5), (500, 18)])
def test_the_result_pane_is_as_tall_as_its_lines_up_to_half_of_the_window(wanted, bottom):
    areas = layout(40, 120, wanted)
    assert areas.bottom == bottom and areas.top + areas.bottom + 5 == 40 and areas.pending + areas.limits + 1 == areas.top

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

def test_the_dots_are_on_the_last_row_of_the_conversation():
    made = screen()
    for number in range(50):
        made.event("chat", f"chat {number}")
    made.event("busy", "coder_1", 88.0)
    lines = text_of(made)
    row = next(i for i, line in enumerate(lines) if "coder_1 đang suy luận" in line)
    assert "12s" in lines[row] and "chat 49" in lines[row - 1] and "Kết quả" in lines[row + 1]
    made.event("idle")
    assert not any("đang suy luận" in line for line in text_of(made))

def test_a_waiting_approval_is_announced_when_no_agent_is_thinking():
    made = screen()
    made.event("pending", ["act_001 a", "act_002 b"], 2)
    assert any("2 yêu cầu đang chờ bạn duyệt" in line for line in text_of(made))

def test_a_request_of_several_lines_is_one_request():
    made = screen()
    made.event("pending", ["act_001 fs.delete", "  args"], 1)
    assert any("1 yêu cầu đang chờ bạn duyệt" in line for line in text_of(made))
    made.event("pending", [], 0)
    assert not any("yêu cầu" in line for line in text_of(made))

def test_a_long_request_can_be_read_to_its_end():
    made = screen()
    made.event("pending", ["act_001 " + "x" * 500 + "THE-END"], 1)
    assert not any("THE-END" in line for line in text_of(made))
    made.key("tab")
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
    made.key("tab")
    made.key("pgdn")
    before = text_of(made)
    assert before[1:6] != top[1:6]
    made.event("pending", ["act_001 " + "x" * 500], 1)
    assert text_of(made) == before

def test_tab_moves_the_focus_and_marks_it():
    made = screen()
    marks = []
    for _ in range(5):
        marks.append(next(name for name in ("Kết quả", "Hội thoại", "Chờ duyệt", "Hạn mức") if any(f"[{name}" in line for line in text_of(made))))
        made.key("tab")
    assert marks == ["Kết quả", "Hội thoại", "Chờ duyệt", "Hạn mức", "Kết quả"]

def test_page_keys_scroll_only_the_focused_pane():
    made = screen()
    for number in range(50):
        made.event("chat", f"chat {number}")
    changes(made)
    made.key("pgdn")
    lines = text_of(made)
    assert any("chat 49" in line for line in lines) and not any("line 0 " in line for line in lines) and any("line 10 " in line for line in lines)

def test_a_page_keeps_one_line_of_the_page_before():
    made = screen()
    changes(made)
    made.key("pgdn")
    assert any("line 9 " in line for line in text_of(made))

def test_an_empty_line_is_not_sent():
    assert screen().key("enter") is None

def test_a_new_command_replaces_the_old_result():
    made = screen()
    changes(made, count=3)
    made.event("command", "usage")
    made.event("result", "fresh")
    lines = text_of(made)
    assert any("fresh" in line for line in lines) and not any("line 0" in line for line in lines)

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
    return any("cuộn tới cuối" in line for line in text_of(made))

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

@pytest.mark.parametrize("line", ["bogus", "approve", "apply", "x" * 200, "approve act_001"])
def test_every_other_command_goes_to_the_console_as_typed(line):
    assert enter(screen(), line) == line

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
    made.key("tab")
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
    message(made, lines=["▌ lead_1 → coder_1 · task · task_1", "▌ ━━ TRẢ LỜI CHO BẠN · lead_1"])
    lines = text_of(made, (40, 120))
    assert sum("▌" in line for line in lines) == 2 and any(line.startswith("│coder_1 → lead_1 · report · task_1") for line in lines)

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
    title = parts(made, "TRẢ LỜI CHO BẠN")[0]
    assert "7" in re.findall(r"\d+", title[1])
    assert title[0].startswith("━━ TRẢ LỜI CHO BẠN · lead_1 · task_1 ━") and title[0].endswith("━") and title[1].startswith("\x1b[1")
    assert any("harness chưa kiểm chứng" in line for line in text_of(made, (40, 120))) and parts(made, "all good")[0][0] == "▌"

def test_the_title_of_the_answer_follows_the_width_of_the_window():
    made = screen()
    made.event("answer", "task_1", "lead_1", ["▌ x"])
    for size in [(40, 120), (24, 80), (50, 200)]:
        assert parts(made, "TRẢ LỜI", size)[0][0].endswith("━━")

def work(made, *names, agent="lead_1", verb="read"):
    for name in names:
        made.event("work", agent, verb, name)

def test_reading_several_files_in_a_row_is_one_dim_line():
    made = screen()
    work(made, "workspace/src/a.css", "workspace/src/b.js", "workspace/src/a.css")
    lines = [line for line in text_of(made, (40, 160)) if "lead_1" in line]
    assert len(lines) == 1 and "· lead_1 đọc 2 tệp: a.css, b.js" in lines[0] and parts(made, "đọc", (40, 160))[0][1] == DIM

def test_a_single_file_is_shown_with_its_whole_path():
    made = screen()
    work(made, "workspace/src/a.css", verb="write")
    assert any("· lead_1 ghi workspace/src/a.css" in line for line in text_of(made, (40, 160)))

def test_only_the_same_work_of_the_same_agent_in_a_row_is_joined():
    made = screen()
    work(made, "a", "b")
    work(made, "c", verb="write")
    work(made, "d", agent="coder_1", verb="write")
    message(made)
    work(made, "e", agent="coder_1", verb="write")
    lines = [line for line in text_of(made, (50, 160)) if "│· " in line]
    assert ["đọc 2 tệp: a, b" in lines[0], "ghi c" in lines[1], "coder_1 ghi d" in lines[2], "coder_1 ghi e" in lines[3], len(lines)] == [True] * 4 + [4]

def test_many_files_are_counted_not_listed():
    made = screen()
    work(made, *(f"f{number}" for number in range(9)))
    assert any("đọc 9 tệp: f0, f1, f2, f3, +5" in line for line in text_of(made, (40, 160)))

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
        return len(lines) - 4 - next(i for i, line in enumerate(lines) if "Kết quả" in line)
    assert height() == 3
    changes(made, count=8, size=(40, 120))
    assert height() == 8
    changes(made, count=100, size=(40, 120))
    assert height() == 18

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
    assert any("lệnh phải bắt đầu bằng /" in shown for shown in text_of(made, (40, 160)))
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
    assert all(word in text for word in ("gõ /changes task_1", "gõ /answer", "/help, /quit"))
    assert "/quit" in "".join(text_of(made, (10, 100)))
