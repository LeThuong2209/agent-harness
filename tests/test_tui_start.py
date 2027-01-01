import dataclasses
import pytest
from harness import tui
from harness.__main__ import _GOAL, _PROJECT, _RESUME, _TUI, _greeted
from harness.console import _COMMANDS, parse_command
from harness.project import load_project
from harness.tui import cells, layout
from test_console import FakeGateway, FakeLog
from test_project import folder
from test_review import change, reviewed
from test_tui import changes, enter, message, screen, text_of
from test_tui_run import Bus, console, named, said

# G1: lúc mới mở (lời chào, ô Result chỉ hiện khi có gì, phím cuộn đi vào Chat). G2: gợi ý tên lệnh và tên agent.

TEAM = [("lead_1", "lead"), ("coder_1", "coder"), ("verifier_1", "verifier")]

def session(size=(24, 80)):
    """Màn hình của một phiên có dự án."""
    made = screen(size)
    made.event("talk", ["lead_1", ""])
    made.event("agents", TEAM)
    return made

def type_in(made, text):
    return [made.key(key) for key in text]

def has(made, word, size=(24, 80)):
    return any(word in line for line in text_of(made, size))

def offers(made, size=(24, 80)):
    """Các hàng của danh sách gợi ý, từ trên xuống."""
    lines = text_of(made, size)
    start = next((i for i, line in enumerate(lines) if line.startswith(("├─ commands", "├─ agents", "├─ levels"))), None)
    if start is None:
        return []
    end = next(i for i, line in enumerate(lines) if i > start and line.startswith("├"))
    return [line.strip("│ ") for line in lines[start + 1:end]]

def typed(made):
    return made._editor.text

# ---------- ô Result ----------

@pytest.mark.parametrize("size", [(24, 80), (40, 120)])
@pytest.mark.parametrize("typed_rows", [1, 6])
@pytest.mark.parametrize("waiting", [True, False])
@pytest.mark.parametrize("reading", [True, False])
def test_an_empty_result_gives_all_its_rows_to_the_conversation(size, typed_rows, waiting, reading):
    areas = layout(*size, 0, typed=typed_rows, waiting=waiting, reading=reading)
    assert areas.bottom == 0 and areas.top + 4 + typed_rows == size[0] and areas.pending + areas.limits + 1 == areas.top

@pytest.mark.parametrize("size", [(24, 80), (31, 97), (50, 200)])
def test_the_window_is_filled_exactly_without_a_result(size):
    made = session()
    made.event("chat", "漢" * 300)
    lines = text_of(made, size)
    assert len(lines) == size[0] and {cells(line) for line in lines} == {size[1]} and not has(made, "Result", size)

def test_the_result_comes_with_its_first_line_and_leaves_with_the_next_command():
    made = session()
    made.event("command", "usage")
    made.event("result", "some words")
    assert has(made, "[Result]")
    made.event("command", "new")
    assert not has(made, "Result")

def test_the_line_between_the_columns_ends_on_the_line_below():
    made = screen()
    lines = text_of(made)
    assert lines[-4][lines[0].index("┬")] == "┴"

def test_that_line_does_not_end_where_something_else_is_in_between():
    made = screen()
    made.key("/")
    assert "┴" not in text_of(made)[-4]
    made.key("backspace")
    made.event("command", "usage")
    made.event("result", "x")
    assert "┴" not in text_of(made)[-4]

def test_the_words_about_who_is_written_to_are_not_cut_by_that_line():
    made = session()
    assert "@<agent> talks to another" in text_of(made)[-4]

# ---------- phím cuộn ----------

def test_the_page_keys_read_the_conversation_while_there_is_no_result():
    made = session()
    for number in range(100):
        made.event("chat", f"chat {number} ")
    assert has(made, "[Chat") and has(made, "chat 99 ")
    made.key("pgup")
    assert not has(made, "chat 99 ")
    made.key("home")
    assert has(made, "chat 0 ")

def test_a_result_takes_the_page_keys_and_gives_them_back():
    made = session()
    made.event("command", "help")
    for number in range(100):
        made.event("result", f"row {number} ")
    assert has(made, "[Result 1-")
    text_of(made)
    made.key("pgdn")
    assert not has(made, "row 0 ")
    made.event("command", "new")
    assert has(made, "[Chat")

def test_tab_skips_the_result_while_there_is_none():
    made, marks = session(), []
    for _ in range(4):
        marks.append(next(name for name in ("Result", "Chat", "Requests", "Limits") if has(made, f"[{name}")))
        made.key("tab")
    assert marks == ["Chat", "Requests", "Limits", "Chat"]

def test_a_result_is_focused_again_after_a_walk_through_the_other_panes():
    made = session()
    for _ in range(3):
        made.key("tab")
    made.event("command", "usage")
    made.event("result", "x")
    assert has(made, "[Result")

def test_tab_after_the_chosen_result_went_away_goes_on_from_the_conversation():
    made = session()
    made.event("command", "usage")
    made.event("result", "x")
    made.key("tab")
    made.event("command", "new")
    assert has(made, "[Chat")
    made.key("tab")
    assert has(made, "[Requests")

def test_limits_without_a_task_say_so():
    made = session()
    assert has(made, "no task yet")
    made.event("limits", ["task_1  working"])
    assert not has(made, "no task yet")

# ---------- lời chào ----------

@pytest.fixture
def project(folder):
    return load_project(folder)

def test_the_welcome_shows_how_to_start(project):
    text = "\n".join(tui.welcome(project, True))
    assert project.to in text and "@coder_1 " in text and "type /" in text and "/apply" in text

def test_the_example_names_an_agent_of_this_project(project):
    agents = tuple(dataclasses.replace(agent, agent_id="writer") if agent.agent_id != project.to else agent for agent in project.scenario.agents)
    renamed = dataclasses.replace(project, scenario=dataclasses.replace(project.scenario, agents=agents))
    assert "@writer " in "\n".join(tui.welcome(renamed, True))

def test_a_project_with_one_agent_has_no_example_with_a_name(project):
    agents = tuple(agent for agent in project.scenario.agents if agent.agent_id == project.to)
    alone = dataclasses.replace(project, scenario=dataclasses.replace(project.scenario, agents=agents))
    assert "@" not in "\n".join(tui.welcome(alone, True))

def test_the_welcome_never_promises_a_draft_that_is_off(project):
    text = "\n".join(tui.welcome(project, False))
    assert "/apply" not in text and "Nothing changes" not in text and "warning:" in text

def test_no_line_of_the_welcome_looks_like_the_words_of_an_agent(project):
    assert not any(line.startswith("▌") for drafts in (True, False) for line in tui.welcome(project, drafts))

@pytest.mark.parametrize("more, greeted", [({}, True), ({_RESUME: "task_1"}, False), ({_GOAL: "do it"}, False), ({_PROJECT: None}, False)])
def test_only_a_project_without_work_is_greeted(more, greeted):
    assert _greeted({_TUI: True, _PROJECT: object()} | more) is greeted and not _greeted({_PROJECT: object()} | more)

# ---------- gợi ý tên lệnh ----------

def test_a_slash_lists_commands_and_the_most_used_come_first():
    made = session()
    assert offers(made) == []
    made.key("/")
    names = [row.split()[0] for row in offers(made)]
    assert names == ["/changes", "/apply", "/discard", "/new", "/usage", "/pending"]

def test_more_letters_leave_fewer_commands_each_with_its_meaning():
    made = session()
    type_in(made, "/check")
    rows = offers(made)
    assert len(rows) == 1 and rows[0].startswith("/checkpoints ") and "list what was applied" in rows[0]

@pytest.mark.parametrize("name", sorted(_COMMANDS))
def test_every_command_can_be_found_by_its_name(name):
    made = session()
    type_in(made, f"/{name}")
    assert any(row.split()[0] == f"/{name}" for row in offers(made))

@pytest.mark.parametrize("text", ["/zzz", "/apply task_1", "/ ", "hello", "hello /ch", ""])
def test_nothing_is_offered_for_other_text(text):
    made = session()
    type_in(made, text)
    assert offers(made) == []

def test_commands_that_need_a_project_are_not_offered_without_one():
    made = screen()
    type_in(made, "/n")
    assert offers(made) == []

def test_tab_fills_in_the_name_and_sends_nothing():
    made = session()
    assert type_in(made, "/ch") == [None] * 3
    assert made.key("tab") is None and typed(made) == "/changes" and has(made, "[Chat")

def test_tab_again_goes_to_the_next_name_and_around():
    made, seen = session(), []
    type_in(made, "/ch")
    for _ in range(4):
        made.key("tab")
        seen.append(typed(made).strip())
    assert seen == ["/changes", "/checkpoints", "/chat", "/changes"]

def test_the_list_stays_and_marks_the_name_that_was_filled_in():
    made = session()
    type_in(made, "/ch")
    before = offers(made)
    assert not any("❯" in row for row in before)
    made.key("tab")
    made.key("tab")
    rows = offers(made)
    assert len(rows) == len(before) and [row.startswith("❯ /checkpoints") for row in rows] == [False, True, False]

def test_a_name_far_down_the_list_is_shown_when_it_is_chosen():
    made = session()
    made.key("/")
    for _ in range(10):
        made.key("tab")
    assert any(row.startswith(f"❯ {typed(made).strip()}") for row in offers(made)) and len(offers(made)) == 6

def test_every_command_can_be_reached_with_tab():
    made, seen = session(), set()
    made.key("/")
    for _ in range(len(_COMMANDS)):
        made.key("tab")
        seen.add(typed(made).strip()[1:])
    assert seen == set(_COMMANDS)

def test_a_command_that_needs_more_words_gets_a_space():
    made = session()
    type_in(made, "/roll")
    made.key("tab")
    assert typed(made) == "/rollback "
    type_in(made, "cp_0001")
    assert offers(made) == [] and made.key("enter") == "rollback cp_0001"

def test_typing_after_tab_starts_a_new_search():
    made = session()
    type_in(made, "/ch")
    made.key("tab")
    made.key("backspace")
    assert [row.split()[0] for row in offers(made)] == ["/changes"] and typed(made) == "/change"
    made.key("tab")
    assert typed(made) == "/changes"

def test_a_change_of_the_window_size_does_not_end_the_walk():
    made = session()
    type_in(made, "/ch")
    made.key("tab")
    made.key("")
    made.key("tab")
    assert typed(made).strip() == "/checkpoints"

def test_only_enter_sends_what_tab_filled_in():
    made = session()
    type_in(made, "/us")
    made.key("tab")
    assert made.key("enter") == "usage" and typed(made) == "" and offers(made) == []

def test_enter_sends_the_text_as_it_is_and_never_the_offer():
    made = session()
    assert enter(made, "ch") == "ch"
    with pytest.raises(ValueError):
        parse_command("ch")

def test_the_arrows_still_walk_through_the_old_lines():
    made = session()
    enter(made, "usage")
    enter(made, "help")
    made.key("/")
    made.key("up")
    assert typed(made) == "/help"
    made.key("up")
    assert typed(made) == "/usage"

def test_tab_changes_the_pane_when_nothing_is_offered():
    made = session()
    type_in(made, "hello")
    made.key("tab")
    assert typed(made) == "hello" and has(made, "[Requests")

def test_the_last_line_says_what_tab_does_now():
    made = session()
    assert "Tab next pane" in text_of(made)[-1]
    made.key("/")
    assert "Tab next pane" not in text_of(made)[-1] and "Tab" in text_of(made)[-1] and "Enter" in text_of(made)[-1]

@pytest.mark.parametrize("size", [(24, 80), (31, 97), (50, 200)])
def test_the_list_keeps_every_row_as_wide_as_the_window(size):
    made = session()
    made.event("command", "usage")
    made.event("result", "x")
    made.key("/")
    lines = text_of(made, size)
    assert len(lines) == size[0] and {cells(line) for line in lines} == {size[1]} and len(offers(made, size)) == 6

def test_a_meaning_that_does_not_fit_says_that_it_goes_on():
    made = session()
    type_in(made, "/drop")
    assert offers(made)[0].endswith("…") and not offers(made, (24, 200))[0].endswith("…")

def test_the_list_says_how_many_commands_there_are():
    made = session()
    made.key("/")
    assert has(made, f"1-6 of {len(_COMMANDS)}")

def test_changes_under_the_list_do_not_count_as_read():
    made = session()
    made.key("/")
    made.event("command", "changes task_1")
    made.event("result", "  | +x", "diff")
    made.event("done")
    text_of(made)
    made.key("backspace")
    assert enter(made, "apply task_1") is None

def test_changes_that_were_read_before_the_list_opened_stay_read():
    made = session()
    made.event("drafts", ["task_1"])
    changes(made, count=3)
    type_in(made, "/app")
    text_of(made)
    made.key("tab")
    text_of(made)
    assert made.key("enter") == "apply task_1"

def test_changes_under_a_question_do_not_count_as_read():
    made = session()
    made.event("asks", [("act_001", "coder_1", "fs.delete", "task_1", "{}")])
    text_of(made)
    made.event("command", "changes task_1")
    made.event("result", "  | +x", "diff")
    made.event("done")
    assert has(made, "Permission")
    made.event("asks", [])
    assert enter(made, "apply task_1") is None

def test_a_new_search_starts_at_the_top_of_its_own_list():
    made = session()
    made.key("/")
    for _ in range(12):
        made.key("tab")
    for _ in range(40):
        made.key("backspace")
    made.key("/")
    assert offers(made)[0].split()[0] == "/changes"
    made.key("tab")
    assert typed(made) == "/changes"

@pytest.mark.parametrize("text", ["/approve ", "@coder_1 "])
def test_the_list_closes_when_the_words_after_the_name_begin(text):
    made = session()
    type_in(made, text)
    assert offers(made) == []

@pytest.mark.parametrize("mark, title", [("/", "├─ commands ─"), ("@", "├─ agents ─")])
def test_the_list_says_what_it_lists(mark, title):
    made = session()
    made.key(mark)
    assert any(line.startswith(title) for line in text_of(made))

def test_tab_works_in_a_window_that_is_too_small_for_the_list():
    made = session()
    type_in(made, "/us")
    text_of(made, (10, 40))
    made.key("tab")
    assert typed(made) == "/usage"

# ---------- gợi ý tên agent ----------

def test_an_at_sign_lists_the_agents_with_their_roles():
    made = session()
    made.key("@")
    assert [row.split() for row in offers(made)] == [["@lead_1", "lead"], ["@coder_1", "coder"], ["@verifier_1", "verifier"]]

def test_tab_fills_in_an_agent_and_leaves_room_for_the_words():
    made = session()
    type_in(made, "@c")
    made.key("tab")
    assert typed(made) == "@coder_1 "
    type_in(made, "why?")
    assert offers(made) == [] and made.key("enter") == "chat @coder_1 why?"

@pytest.mark.parametrize("text", ["@x", "@coder_1 why", "mail a@c"])
def test_no_agent_is_offered_for_other_text(text):
    made = session()
    type_in(made, text)
    assert offers(made) == []

def test_no_agent_is_offered_without_a_project():
    made = screen()
    made.key("@")
    assert offers(made) == []

def test_the_console_names_the_agents_of_the_project_once(project):
    events, gateway = [], FakeGateway({})
    gateway.unapplied = lambda: []
    made = tui.TuiConsole(Bus(), gateway, FakeLog(), post=lambda *event: events.append(event))
    made.project = project
    made._publish()
    made._publish()
    assert named(events, "agents") == [([(agent.agent_id, agent.role.value) for agent in project.scenario.agents],)]

# ---------- G3: cột phải hẹp lại khi không có yêu cầu chờ ----------

@pytest.mark.parametrize("cols, right", [(80, 30), (92, 35), (95, 36), (104, 36), (140, 36), (250, 36)])
def test_the_right_column_is_narrow_while_nothing_waits(cols, right):
    areas = layout(40, cols, 0)
    assert areas.right == right and areas.left + areas.right + 3 == cols

@pytest.mark.parametrize("cols, right", [(80, 30), (104, 40), (140, 54), (250, 98)])
def test_a_request_gets_the_wide_column(cols, right):
    areas = layout(40, cols, 0, waiting=True)
    assert areas.right == right and areas.left + areas.right + 3 == cols

@pytest.mark.parametrize("line", ["  20/20 calls · ~9,999/90k tokens", "  100/100 calls · ~100k/100k tokens", "task_12  waiting for your answer", "task_12  paused: out of messages", "  claude-sonnet-5-6  ~16.2k ▲"])
def test_the_usual_lines_of_the_limits_fit_in_the_narrow_column(line):
    made = session((40, 120))
    made.event("limits", [line])
    assert has(made, f"│{line}", (40, 120))

def test_the_columns_move_when_a_request_comes_and_when_it_is_answered():
    made, size = session((40, 140)), (40, 140)
    def middle():
        return text_of(made, size)[0].index("┬")
    narrow = middle()
    made.event("pending", ["act_001 fs.delete"], 1)
    wide = middle()
    made.event("pending", [], 0)
    assert (narrow, wide, middle()) == (102, 84, 102)

def test_old_lines_being_read_stay_when_the_columns_move():
    made, size = session((24, 140)), (24, 140)
    for number in range(100):
        made.event("chat", f"chat {number} " + "word " * 18)
    text_of(made, size)
    for _ in range(3):
        made.key("pgup")
    first = text_of(made, size)[1].split()[1]
    made.event("pending", ["act_001 fs.delete"], 1)
    assert text_of(made, size)[1].split()[1] == first
    made.event("pending", [], 0)
    assert text_of(made, size)[1].split()[1] == first

def test_the_newest_line_stays_in_sight_when_the_columns_move():
    made, size = session((24, 140)), (24, 140)
    for number in range(100):
        made.event("chat", f"chat {number} " + "word " * 18)
    text_of(made, size)
    made.event("pending", ["act_001 fs.delete"], 1)
    assert has(made, "chat 99 ", size)

# ---------- G4: tên dễ hiểu trong Chat ----------

def titles(made, size=(50, 120)):
    return [line.split("│")[1].strip() for line in text_of(made, size) if "→" in line]

def send(made, from_, to, task="task_1", type_="report"):
    made.event("message", from_, to, type_, task, ["▌ x"])

def test_agents_are_called_by_their_role_and_the_owner_is_you():
    made = session()
    for from_, to in (("human", "lead_1"), ("lead_1", "coder_1"), ("verifier_1", "lead_1"), ("coder_1", "human")):
        send(made, from_, to)
    assert titles(made) == ["You → Lead · task_1", "Lead → Coder", "Verifier → Lead", "Coder → You"]

@pytest.mark.parametrize("type_", ["task", "question", "report", "review"])
def test_the_type_of_a_message_is_not_shown(type_):
    made = session()
    send(made, "lead_1", "coder_1", type_=type_)
    assert titles(made) == ["Lead → Coder · task_1"]

def test_a_role_of_two_words_is_written_as_two_words():
    made = session()
    made.event("agents", [("lead_1", "lead"), ("reader_1", "doc_reader")])
    send(made, "reader_1", "lead_1")
    assert titles(made) == ["Doc Reader → Lead · task_1"]

def test_two_agents_with_one_role_keep_their_own_names():
    made = session()
    made.event("agents", [("lead_1", "lead"), ("coder_1", "coder"), ("coder_2", "coder")])
    send(made, "coder_1", "lead_1")
    send(made, "coder_2", "lead_1")
    assert titles(made) == ["coder_1 → Lead · task_1", "coder_2 → Lead"]

def test_a_name_that_belongs_to_another_agent_is_never_used():
    made = session()
    made.event("agents", [("coder", "verifier"), ("writer", "coder")])
    send(made, "writer", "coder")
    assert titles(made) == ["writer → Verifier · task_1"]

def test_an_agent_may_be_called_like_its_own_role():
    made = session()
    made.event("agents", [("lead", "lead"), ("coder", "coder")])
    send(made, "lead", "coder")
    assert titles(made) == ["Lead → Coder · task_1"]

def test_without_a_project_the_agents_keep_their_names():
    made = screen()
    send(made, "human", "lead_1")
    assert titles(made) == ["You → lead_1 · task_1"]

def test_the_answer_and_the_work_use_the_same_names():
    made = session()
    made.event("work", "coder_1", "write", "src/a.py")
    made.event("work", "coder_1", "write", "src/b.py")
    made.event("answer", "task_1", "lead_1", ["▌ done"])
    assert has(made, "· Coder wrote 2 files: a.py, b.py", (40, 120)) and has(made, "ANSWER FOR YOU · Lead · task_1", (40, 120))

def test_work_of_two_agents_is_not_joined_because_of_their_names():
    made = session()
    made.event("agents", [("coder_1", "coder"), ("coder_2", "coder")])
    made.event("work", "coder_1", "read", "src/a.py")
    made.event("work", "coder_2", "read", "src/b.py")
    assert has(made, "· coder_1 read src/a.py") and has(made, "· coder_2 read src/b.py")

def test_what_is_typed_and_sent_keeps_the_real_name():
    made = session()
    assert "to lead_1 · new task" in text_of(made)[-4]
    type_in(made, "@co")
    made.key("tab")
    assert typed(made) == "@coder_1 "

def test_the_names_are_known_before_the_first_message(project):
    events, gateway, bus = [], FakeGateway({}), Bus()
    gateway.unapplied = lambda: []
    bus.history = (said("blue", from_="coder_1", to="lead_1"),)
    made = tui.TuiConsole(bus, gateway, FakeLog(), post=lambda *event: events.append(event))
    made.project = project
    made._publish()
    names = [event[0] for event in events]
    assert names.index("agents") < names.index("message")

def test_the_line_about_added_text_is_dim_and_short():
    made = session()
    made.event("chat", "+ 13 lines from the harness", "note")
    row = next(row for row in made.render(24, 80, 100.0)[0] if any("+ 13 lines" in text for text, _ in row))
    assert next(color for text, color in row if "+ 13 lines" in text) == "\x1b[2m"

# ---------- G5: đọc thay đổi của nhiều tệp ----------

def files_of(made, *files, before=0, size=(24, 80)):
    """Hiện thay đổi của các tệp `(đường dẫn, số dòng)`."""
    made.event("command", "changes task_1")
    for number in range(before):
        made.event("result", f"warning: {number}")
    for path, count in files:
        made.event("result", f"modified path={path}", "file")
        for number in range(count):
            made.event("result", f"  | +{path} {number} ", "diff")
    made.event("done")
    return text_of(made, size)

def title(made, size=(24, 80)):
    return next(line for line in text_of(made, size) if "Result" in line).split("[")[-1].split("]")[0]

THREE = (("src/a.py", 30), ("src/b.py", 30), ("src/c.py", 30))

def test_the_title_names_the_file_on_the_screen():
    made = session()
    files_of(made, *THREE)
    assert title(made) == "Result · file 1/3 · 15% · src/a.py"

def test_keys_go_to_the_next_file_and_back():
    made, seen = session(), []
    files_of(made, *THREE)
    for key in ("next", "next", "prev", "prev", "prev"):
        made.key(key)
        seen.append((title(made).split(" · ")[1], text_of(made)[6].strip("│ ")))
    assert seen == [("file 2/3", "modified path=src/b.py"), ("file 3/3", "modified path=src/c.py"), ("file 2/3", "modified path=src/b.py"),
                    ("file 1/3", "modified path=src/a.py"), ("file 1/3", "modified path=src/a.py")]

def test_the_first_file_comes_with_the_warnings_above_it():
    made = session()
    files_of(made, *THREE, before=2)
    assert title(made).startswith("Result · file 1/3")
    made.key("next")
    assert title(made).startswith("Result · file 2/3")
    made.key("prev")
    assert has(made, "warning: 0") and title(made).startswith("Result · file 1/3")

def test_scrolling_changes_the_file_in_the_title():
    made = session()
    files_of(made, *THREE)
    for _ in range(3):
        made.key("pgdn")
        text_of(made)
    assert title(made).startswith("Result · file 2/3")

def test_scrolling_after_a_jump_goes_on_from_there():
    made = session()
    files_of(made, *THREE)
    made.key("next")
    text_of(made)
    made.key("pgdn")
    assert has(made, "src/b.py 12 ") and not has(made, "modified path=src/b.py")
    made.key("next")
    assert title(made).startswith("Result · file 3/3")

def test_short_files_at_the_end_can_all_be_reached():
    made, seen = session(), []
    files_of(made, ("a", 40), ("b", 1), ("c", 1), ("d", 1))
    for key in ("next", "next", "next", "next", "prev", "prev"):
        made.key(key)
        seen.append(title(made).split(" · ")[1])
    assert seen == ["file 2/4", "file 3/4", "file 4/4", "file 4/4", "file 3/4", "file 2/4"]

def test_at_the_end_the_last_file_is_named():
    made = session()
    files_of(made, ("a", 40), ("b", 1), ("c", 1))
    made.key("end")
    assert title(made).startswith("Result · file 3/3")

def test_a_jump_that_does_not_show_the_end_is_not_reading():
    made = session()
    files_of(made, *THREE)
    made.key("next")
    text_of(made)
    assert enter(made, "apply task_1") is None

def test_a_jump_that_shows_the_last_line_counts_like_the_end_key():
    made = session()
    files_of(made, ("a", 40), ("b", 1))
    made.key("next")
    text_of(made)
    assert title(made) == "Result · file 2/2 · read · b" and enter(made, "apply task_1") == "apply task_1"

def test_a_jump_stays_on_its_file_when_the_window_changes():
    made = session()
    files_of(made, ("a", 40), ("b" * 100, 60), ("c", 60))
    made.key("next")
    made.key("next")
    for size in ((24, 80), (40, 140), (30, 90)):
        assert "file 3/3" in "".join(text_of(made, size)) and has(made, "modified path=c", size)

def test_changes_that_fit_need_no_file_in_the_title():
    made = session()
    files_of(made, ("a", 1), ("b", 1))
    made.key("next")
    assert title(made) == "Result"

def test_the_jump_brings_the_focus_to_the_changes():
    made = session()
    files_of(made, *THREE)
    made.key("tab")
    made.key("next")
    assert title(made).startswith("Result · file 2/3") and has(made, "[Result")

@pytest.mark.parametrize("key", ["next", "prev"])
def test_without_files_the_keys_do_nothing(key):
    made = session()
    for number in range(100):
        made.event("chat", f"chat {number} ")
    before = text_of(made)
    assert made.key(key) is None and text_of(made) == before
    made.event("command", "help")
    made.event("result", "modified path=x")
    made.key("tab")
    before = text_of(made)
    assert made.key(key) is None and text_of(made) == before

def test_only_the_harness_can_start_a_file():
    made = session()
    made.event("command", "changes task_1")
    made.event("result", "modified path=real", "file")
    for number in range(50):
        made.event("result", "  | modified path=fake", "diff")
    made.event("done")
    assert "file 1/1" in title(made)

def test_a_path_cannot_hide_or_fake_how_much_was_read():
    made = session()
    files_of(made, ("x/" * 60 + "a.py · read", 50))
    assert title(made).startswith("Result · file 1/1 · 13% · …") and title(made).endswith("a.py · read")
    assert {cells(line) for line in text_of(made)} == {80}

def test_a_path_with_equal_signs_is_shown_whole():
    made = session()
    files_of(made, ("a path=b", 50))
    assert title(made).endswith(" · a path=b")

@pytest.mark.parametrize("line, name", [("created mode=0644 path=a b.py", "a b.py"), ("modified mode=0644->0755 path=c", "c"), ("deleted path!=d\\x07", "d\\x07")])
def test_the_path_is_taken_from_every_kind_of_title(line, name):
    made = session()
    made.event("command", "changes task_1")
    made.event("result", line, "file")
    for number in range(50):
        made.event("result", "  | +x", "diff")
    assert title(made).endswith(f" · {name}")

def test_a_new_command_forgets_the_files():
    made = session()
    files_of(made, *THREE)
    made.key("next")
    made.event("command", "help")
    for number in range(50):
        made.event("result", f"row {number}")
    assert "file" not in title(made)

def test_the_status_line_names_the_keys_when_there_are_several_files():
    made = session()
    files_of(made, *THREE)
    assert has(made, "Ctrl-N next file") and has(made, "Ctrl-P")
    files_of(made, THREE[0])
    assert not has(made, "Ctrl-N")

def test_the_keys_leave_the_line_being_typed_alone():
    made = session()
    files_of(made, *THREE)
    type_in(made, "hello")
    made.key("next")
    assert typed(made) == "hello"

def test_the_console_marks_the_first_line_of_each_file():
    made, events = console(review=reviewed(files=[(change(b"x\n", b"y\n"), b"x\n", b"y\n")] * 2))
    made.handle("changes task_1")
    assert [event[0] for event in named(events, "result") if event[-1] == "file"] == ["modified path=src/a.py"] * 2

def test_a_file_begins_with_its_own_title():
    made = session()
    files_of(made, ("a", 12), ("b", 40))
    made.key("pgdn")
    assert text_of(made)[6].strip("│ ") == "modified path=b" and title(made).startswith("Result · file 2/2")

def test_a_smaller_window_still_starts_at_the_file_that_was_chosen():
    made = session()
    files_of(made, ("a", 40), ("b", 20), size=(40, 140))
    made.key("next")
    text_of(made, (40, 140))
    assert text_of(made)[6].strip("│ ") == "modified path=b"

def test_the_title_of_a_file_is_bold():
    made = session()
    files_of(made, *THREE)
    row = made.render(24, 80, 100.0)[0][6]
    assert next(color for text, color in row if "modified path=src/a.py" in text) == "\x1b[1m"

# ---------- tên không nhầm với chủ dự án hay role khác (3.108) ----------

@pytest.mark.parametrize("agents, names", [
    ([("You", "coder"), ("coder_2", "coder")], ["You (coder)", "coder_2"]),
    ([("you", "verifier"), ("v_2", "verifier")], ["you (verifier)", "v_2"]),
    ([("Lead", "coder"), ("coder_2", "coder"), ("lead_1", "lead")], ["Lead (coder)", "coder_2", "lead_1"]),
    ([("VERIFIER", "doc_reader"), ("r_2", "doc_reader")], ["VERIFIER (doc reader)", "r_2"]),
    ([("coder", "coder"), ("coder_2", "coder")], ["coder", "coder_2"]),
    ([("You", "coder")], ["Coder"]),
])
def test_a_misleading_name_comes_with_its_role(agents, names):
    made = session()
    made.event("agents", agents)
    assert [made._name(agent) for agent, _ in agents] == names

def test_without_a_project_an_agent_called_you_is_marked():
    made = screen()
    send(made, "You", "human")
    assert titles(made) == ["You (agent) → You · task_1"]
