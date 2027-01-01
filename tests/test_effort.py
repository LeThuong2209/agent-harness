"""Lệnh `effort` (3.114): xem và đổi mức suy luận của từng agent mà không phải gõ lại tên model."""

import pytest
from harness.adapter import AgentContext
from harness.bus import HUMAN_ID
from harness.console import ConsoleError, parse_command
from harness.llm import EFFORTS
from harness.mock import MockAgent
from harness.ollama import OllamaAdapter
from harness.project import load_project
from harness.roles import Role
from harness.schema import Message, MessageType, TrustLevel
from test_console import FakeLlm, llm_console
from test_project import folder
from test_tui import enter, message, screen, text_of
from test_tui_start import TEAM, has, offers, session, type_in, typed

def lead(**options):
    return FakeLlm(agent_id="lead_1", role=Role.LEAD, **options)

# ---------- lệnh ----------

@pytest.mark.parametrize("line, args", [("effort", ()), ("effort coder_1", ("coder_1",)), ("effort coder_1 high", ("coder_1", "high"))])
def test_the_agent_and_the_level_can_be_left_out(line, args):
    assert parse_command(line).args == args

@pytest.mark.parametrize("line", ["effort coder_1 high now", "effort coder_1 hi;gh", "effort ../x"])
def test_anything_else_is_refused(line):
    with pytest.raises(ConsoleError) as caught:
        parse_command(line)
    assert caught.value.code == "bad_arguments"

def test_alone_it_lists_every_agent_with_a_model():
    out, console, log, _ = llm_console(lead_1=lead(), coder_1=FakeLlm(effort=None), mock_1=MockAgent([]))
    console.handle("effort")
    lines = out.getvalue().splitlines()
    assert lines[:2] == ["coder_1 effort=- model=m1", "lead_1 effort=medium model=m1"]
    assert len(lines) == 3 and all(level in lines[2] for level in EFFORTS) and "effort <agent> <level>" in lines[2]
    assert log.entries == []

def test_without_model_agents_it_says_so():
    out, console, _, _ = llm_console(mock_1=MockAgent([]))
    console.handle("effort")
    assert out.getvalue() == "no model adapters\n"

def test_with_a_name_it_shows_that_agent_only():
    out, console, log, _ = llm_console(lead_1=lead(), coder_1=FakeLlm())
    console.handle("effort coder_1")
    lines = out.getvalue().splitlines()
    assert lines[0] == "coder_1 effort=medium model=m1" and len(lines) == 2 and "lead_1" not in out.getvalue() and log.entries == []

def test_a_level_changes_that_agent_keeps_its_model_and_is_recorded():
    out, console, log, adapters = llm_console(lead_1=lead(), coder_1=FakeLlm())
    console.handle("effort coder_1 high")
    assert out.getvalue() == "ok effort coder_1 medium -> high, from its next call\n"
    assert (adapters["coder_1"].model, adapters["coder_1"].effort, adapters["lead_1"].effort) == ("m1", "high", "medium")
    assert log.entries == [("control", {"command": "model", "agent": "coder_1", "model": "m1", "effort": "high", "by": HUMAN_ID})]

def test_the_next_call_uses_the_new_level():
    seen = []
    class Watched(FakeLlm):
        def _complete(self, system, messages, model, effort, timeout):
            seen.append((model, effort))
            return super()._complete(system, messages, model, effort, timeout)
    _, console, _, adapters = llm_console(coder_1=Watched())
    def call():
        adapters["coder_1"].receive(
            Message(id="msg_001", from_="human", to="coder_1", type=MessageType.TASK, trust=TrustLevel.HUMAN, body="x", refs=(), task_id="task_1", hop=0),
            AgentContext(agent_id="coder_1", role=Role.CODER, task_id="task_1", tainted=False))
    call()
    console.handle("effort coder_1 low")
    call()
    assert seen == [("m1", "medium"), ("m1", "low")]

@pytest.mark.parametrize("level, code", [("hihg", "bad_effort"), ("HIGH", "bad_effort"), ("ultra", "effort_not_allowed")])
def test_a_wrong_level_changes_nothing_and_names_the_right_ones(level, code):
    out, console, log, adapters = llm_console(coder_1=FakeLlm())
    console.handle(f"effort coder_1 {level}")
    first, hint = out.getvalue().splitlines()
    assert first == f"error {code}" and all(name in hint for name in EFFORTS) and level not in hint
    assert adapters["coder_1"].effort == "medium" and log.entries == []

def test_ultra_works_when_the_adapter_allows_it():
    _, console, _, adapters = llm_console(coder_1=FakeLlm(allow_ultra=True))
    console.handle("effort coder_1 ultra")
    assert adapters["coder_1"].effort == "ultra"

def test_a_local_model_has_no_level_and_says_so():
    local = OllamaAdapter(agent_id="coder_1", role=Role.CODER, model="qwen2.5:7b", actions=("msg.send",), log=llm_console()[2])
    out, console, log, _ = llm_console(coder_1=local)
    console.handle("effort coder_1 high")
    first, hint = out.getvalue().splitlines()
    assert first == "error bad_effort" and "no effort setting" in hint and local.effort is None and log.entries == []

@pytest.mark.parametrize("line, code", [("effort nobody", "unknown_agent"), ("effort nobody low", "unknown_agent"), ("effort lead_1 low", "not_supported")])
def test_an_agent_without_a_model_is_refused(line, code):
    out, console, log, _ = llm_console(coder_1=FakeLlm(), lead_1=MockAgent([]))
    console.handle(line)
    assert out.getvalue() == f"error {code}\n" and log.entries == []

def test_in_a_project_it_says_how_to_keep_the_level_and_writes_no_file(folder):
    before = (folder / "harness.yaml").read_bytes()
    out, console, _, _ = llm_console(coder_1=FakeLlm())
    console.project = load_project(folder)
    console.handle("effort coder_1 high")
    note = out.getvalue().splitlines()[1]
    assert all(word in note for word in ("this session", "harness.yaml", "coder_1", "effort: high")) and (folder / "harness.yaml").read_bytes() == before

def test_the_hint_is_written_the_way_the_owner_types_commands():
    out, console, _, _ = llm_console(coder_1=FakeLlm())
    console.mark = "/"
    console.handle("effort")
    assert "/effort <agent> <level>" in out.getvalue()

# ---------- gợi ý khi gõ ----------

def test_an_agent_whose_name_goes_on_is_not_taken_for_the_shorter_one():
    made = session()
    made.event("agents", [("coder_1", "coder"), ("coder_10", "coder")])
    type_in(made, "/effort coder_10 l")
    assert [row.split() for row in offers(made)] == [["/effort", "coder_10", "low"]]

def test_the_agents_are_offered_after_the_command():
    made = session()
    type_in(made, "/effort ")
    assert [row.split()[:2] for row in offers(made)] == [["/effort", name] for name, _ in TEAM] and has(made, "├─ agents")

def test_an_offered_agent_shows_its_role_and_the_levels():
    made = session((24, 100))
    type_in(made, "/effort c")
    [row] = offers(made, (24, 100))
    assert "coder:" in row and all(level in row for level in EFFORTS)

def test_tab_fills_in_the_agent_and_then_the_level():
    made = session()
    type_in(made, "/effort c")
    made.key("tab")
    assert typed(made) == "/effort coder_1 "
    type_in(made, "h")
    made.key("tab")
    assert typed(made) == "/effort coder_1 high" and made.key("enter") == "effort coder_1 high"

def test_the_levels_are_offered_from_low_to_max():
    made = session()
    type_in(made, "/effort coder_1 ")
    assert [row.split()[2] for row in offers(made)] == list(EFFORTS) and has(made, "├─ levels")

@pytest.mark.parametrize("text", ["/effort x", "/effort nobody ", "/effort coder_1 y", "/effort coder_1 low ", "/effort  ", "/model "])
def test_nothing_is_offered_for_other_words(text):
    made = session()
    type_in(made, text)
    assert offers(made) == []

def test_without_a_project_no_agent_is_offered():
    made = screen()
    type_in(made, "/effort ")
    assert offers(made) == []
