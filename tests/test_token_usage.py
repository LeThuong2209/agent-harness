import io
import pytest
from fakes import output_text, schema_message
from harness.adapter import AgentContext
from harness.console import Console
from harness.llm import Completion
from harness.roles import Role
from harness.schema import Message, MessageType, TrustLevel
from harness.style import Style
from harness.tui import TuiConsole
from test_console import FakeBus, FakeGateway, FakeLog
from test_llm import FakeLlm

# 3.75: `usage` nói từng model đã dùng bao nhiêu token, ở task nào, của agent nào.

REPLY = output_text(schema_message("lead_1", "report", "done"))

def llm(*counts, agent_id="coder_1", model="m1"):
    """Agent giả; mỗi phần tử của `counts` là (vào, ra) CLI báo cho một lần gọi."""
    return FakeLlm([Completion(REPLY, *pair) for pair in counts], agent_id=agent_id, model=model, log=FakeLog())

def call(adapter, task="task_1"):
    message = Message(id="msg_001", from_="human", to="coder_1", type=MessageType.TASK, trust=TrustLevel.HUMAN, body="x", refs=(), task_id=task, hop=0)
    return adapter.receive(message, AgentContext(agent_id="coder_1", role=Role.CODER, task_id=task, tainted=False))

class Bus(FakeBus):
    def task_calls(self):
        return [("task_1", 3, 14), ("task_2", 1, None)]

    def task_tokens(self):
        return [("task_1", 1800, 50000), ("task_2", 7, None)]

def typed(style=None, **adapters):
    out = io.StringIO()
    Console(Bus(), FakeGateway(), FakeLog(), out, adapters, style=style).handle("usage")
    return out.getvalue().splitlines()

def cells(lines):
    return [line.split() for line in lines]

def pair():
    coder, lead = llm((1000, 200), (300, 100), (5, 2)), llm((150, 50), agent_id="lead_1", model="m2")
    for adapter, task in ((coder, "task_1"), (coder, "task_1"), (coder, "task_2"), (lead, "task_1")):
        call(adapter, task)
    return {"coder_1": coder, "lead_1": lead}

def test_an_adapter_adds_up_its_calls_by_task_and_model():
    adapter = llm((10, 1), (20, 2), (30, 3), (40, 4))
    call(adapter)
    call(adapter)
    call(adapter, "task_2")
    adapter.set_model("m2")
    call(adapter)
    assert adapter.usage() == [("task_1", "m1", 2, 30, 3, False), ("task_1", "m2", 1, 40, 4, False), ("task_2", "m1", 1, 30, 3, False)]

def test_nothing_is_reported_before_the_first_call():
    assert llm().usage() == []

def test_a_call_without_counts_is_marked_as_a_guess():
    adapter = llm((10, 1), (None, None))
    call(adapter)
    call(adapter)
    (_, _, calls, input_, output, guessed), = adapter.usage()
    assert calls == 2 and input_ > 10 and output == 1 + len(REPLY) and guessed is True

def test_one_guess_keeps_the_sum_a_guess():
    adapter = llm((None, None), (10, 1))
    call(adapter)
    call(adapter)
    assert adapter.usage()[0][5] is True

@pytest.mark.parametrize("counts", [(None, 5), (5, None)])
def test_one_missing_count_is_a_guess_too(counts):
    adapter = llm(counts)
    call(adapter)
    assert adapter.usage()[0][5] is True

def test_the_sum_is_what_the_limit_of_the_task_counts():
    adapter = llm((10, 1), (None, 7))
    spent = 0
    for _ in range(2):
        call(adapter)
        spent += adapter.take_tokens()
    assert sum(item[3] + item[4] for item in adapter.usage()) == spent

def test_nothing_is_explained_without_a_guess():
    assert "~" not in "\n".join(typed(Style(False), **pair()))

def test_a_pipe_gets_one_line_for_each_model_of_a_task():
    lines = [line for line in typed(**pair()) if line.startswith("tokens ")]
    assert lines == ["tokens task_1 model=m1 agent=coder_1 calls=2 in=1300 out=300 exact=yes", "tokens task_1 model=m2 agent=lead_1 calls=1 in=150 out=50 exact=yes",
                     "tokens task_2 model=m1 agent=coder_1 calls=1 in=5 out=2 exact=yes"]

def test_two_agents_on_one_model_are_added_in_the_sum():
    adapters = pair()
    adapters["lead_1"].set_model("m1")
    adapters["lead_1"].replies.append(Completion(REPLY, 1, 1))
    call(adapters["lead_1"])
    lines = cells(typed(Style(False), **adapters))
    assert ["m1", "4", "1,306", "303", "1,609", "89%"] in lines

def test_the_limits_pane_shows_the_models_of_the_first_task_only():
    gateway = FakeGateway()
    made = TuiConsole(Bus(), gateway, FakeLog(), pair(), post=lambda *event: None)
    assert made._limits() == ["task_2  working", "  1 calls · 7 tokens", "  m1  7", "task_1  working", "  3/14 calls · 1,800/50k tokens"]

def test_the_limits_pane_says_when_one_agent_only_has_an_estimate():
    adapters = {"coder_1": llm((10, 1)), "lead_1": llm((None, 5), agent_id="lead_1")}
    for adapter in adapters.values():
        call(adapter)
    made = TuiConsole(Bus(), FakeGateway(), FakeLog(), adapters, post=lambda *event: None)
    assert "  3/14 calls · ~1,800/50k tokens" in made._limits()

# ---------- bố cục của `usage` trong terminal (3.91) ----------

class Tasks(FakeBus):
    """`tasks`: (task, số lần gọi, trần, token, trần)."""
    history = ()

    def __init__(self, *tasks):
        super().__init__()
        self._all = tasks

    def task_calls(self):
        return [task[:3] for task in self._all]

    def task_tokens(self):
        return [(task[0], *task[3:]) for task in self._all]

def shown(bus, color=False, **adapters):
    out = io.StringIO()
    Console(bus, FakeGateway(), FakeLog(), out, adapters, style=Style(color)).handle("usage")
    return out.getvalue().splitlines()

def test_a_terminal_goes_from_the_whole_to_the_details():
    assert typed(Style(False), **pair()) == """\
THIS SESSION   1,807 tokens   4 calls   2 tasks

BY TASK
task_2   working
  tokens  7   no limit
  calls   1   no limit

  AGENT     CALLS   IN   OUT   TOTAL   SHARE
  coder_1       1    5     2       7    100%

task_1   working
  tokens  ░░░░░░░░░░░░░░░░░░░░    3%   1,800 of 50,000   48,200 left
  calls   ████░░░░░░░░░░░░░░░░   21%   3 of 14           11 left

  AGENT     CALLS      IN   OUT   TOTAL   SHARE
  coder_1       2   1,300   300   1,600     89%
  lead_1        1     150    50     200     11%

BY MODEL
  MODEL   CALLS      IN   OUT   TOTAL   SHARE
  m1          3   1,305   302   1,607     89%
  m2          1     150    50     200     11%

AGENTS
  AGENT     MODEL   EFFORT   CALLS THIS SESSION
  coder_1   m1      -        3 of 20
  lead_1    m2      -        1 of 20""".splitlines()

@pytest.mark.parametrize("tasks, line", [
    ([("task_1", 1, 14, 1, 100)], "THIS SESSION   1 token   1 call   1 task"),
    ([("task_1", 3, 14, 1500, 9000), ("task_2", 2, None, 10, None)], "THIS SESSION   1,510 tokens   5 calls   2 tasks")])
def test_the_first_line_adds_up_what_the_tasks_used(tasks, line):
    assert shown(Tasks(*tasks))[0] == line

def test_one_guess_marks_the_sum_of_its_model():
    adapters = {"coder_1": llm((None, None)), "lead_1": llm((5, 5), agent_id="lead_1")}
    for adapter in adapters.values():
        call(adapter)
    lines = cells(shown(Tasks(("task_1", 2, None, 90, None)), **adapters))
    assert [line[-2][0] for line in lines if line[:2] == ["m1", "2"]] == ["~"]

def test_real_sizes_fit_a_window_of_80_columns():
    adapters = {"coder_1": llm((1_234_567, 98_765), model="claude-sonnet-5-6"), "verifier_1": llm((900_000, 10_000), agent_id="verifier_1", model="gpt-6.2-sol")}
    for adapter in adapters.values():
        call(adapter)
    assert max(map(len, shown(Tasks(("task_1", 20, 20, 2_243_332, 3_000_000)), **adapters))) <= 80

@pytest.mark.parametrize("used, filled, percent, rest", [
    (0, 0, "0%", "100 left"), (4, 0, "4%", "96 left"), (5, 1, "5%", "95 left"), (99, 19, "99%", "1 left"),
    (100, 20, "100%", "0 left"), (107, 20, "107%", "7 over")])
def test_the_bar_is_full_only_when_the_limit_is_reached(used, filled, percent, rest):
    line, = [line for line in shown(Tasks(("task_1", 1, 14, used, 100))) if line.startswith("  tokens  ")]
    assert line.count("█") == filled and line.count("█") + line.count("░") == 20
    assert percent in line.split() and line.endswith(rest)

@pytest.mark.parametrize("used, color", [(79, None), (80, "\x1b[33m"), (99, "\x1b[33m"), (100, "\x1b[31m"), (107, "\x1b[31m")])
def test_the_bar_warns_near_the_limit(used, color):
    line, = [line for line in shown(Tasks(("task_1", 1, 14, used, 100)), color=True) if "  tokens  " in line]
    assert line.startswith(color or "  tokens") and ("\x1b" in line) is (color is not None)

def test_the_calls_have_their_own_warning():
    lines = shown(Tasks(("task_1", 14, 14, 1, 100)), color=True)
    assert [line[:5] for line in lines if "  tokens  " in line or "  calls  " in line] == ["  tok", "\x1b[31m"]

def test_the_newest_task_is_first_even_after_the_ninth():
    lines = shown(Tasks(*((name, 1, None, 1, None) for name in ("task_1", "task_10", "task_9"))))
    assert [line.split()[0] for line in lines if line.startswith("task_")] == ["task_10", "task_9", "task_1"]

def test_the_state_of_a_task_is_next_to_its_name():
    bus = Tasks(("task_1", 1, None, 1, None))
    bus.task_state = lambda task_id: "awaiting_merge"
    assert "task_1   finished, no changes" in shown(bus)

def test_the_agent_that_used_most_is_first():
    adapters = {"coder_1": llm((1, 1)), "lead_1": llm((50, 1), agent_id="lead_1", model="m2")}
    for adapter in adapters.values():
        call(adapter)
    lines = shown(Tasks(("task_1", 2, None, 53, None)), **adapters)
    assert [line.split()[0] for line in lines if line.endswith("%")] == ["lead_1", "coder_1", "m2", "m1"]

def test_a_task_names_the_models_only_when_an_agent_changed_its_model():
    adapter = llm((10, 1), (30, 1), (5, 1))
    call(adapter)
    call(adapter, "task_2")
    adapter.set_model("m2")
    call(adapter)
    lines = cells(shown(Tasks(("task_1", 2, None, 17, None), ("task_2", 1, None, 31, None)), coder_1=adapter))
    assert ["coder_1", "m1", "1", "10", "1", "11", "65%"] in lines and ["coder_1", "m2", "1", "5", "1", "6", "35%"] in lines
    assert ["coder_1", "1", "30", "1", "31", "100%"] in lines

def test_a_guess_is_marked_everywhere_it_counts_and_explained():
    adapter = llm((None, None))
    call(adapter)
    lines = shown(Tasks(("task_1", 1, None, 90, None), ("task_2", 0, None, 0, None)), coder_1=adapter)
    marked = [line.split()[0] for line in lines if "~" in line]
    assert marked == ["THIS", "tokens", "coder_1", "m1", "~"] and lines[-1].startswith("~ ")
    assert "  tokens  0   no limit" in lines

def test_a_task_that_used_nothing_has_no_table():
    lines = shown(Tasks(("task_1", 0, 14, 0, 100)), coder_1=llm())
    assert "BY MODEL" not in lines and not any("SHARE" in line for line in lines) and "AGENTS" in lines

def test_an_agent_that_is_cut_off_is_named():
    adapter = llm()
    healthy = shown(Tasks(), coder_1=adapter)
    adapter._circuit_open = lambda: True
    assert shown(Tasks(), coder_1=adapter) == [*healthy, "", "warning: coder_1 is blocked for now: its last calls failed"]

def test_names_cannot_send_escapes_to_the_terminal():
    name = "task_\x1b[2J"
    adapter = llm((1, 1))
    call(adapter, name)
    lines = shown(Tasks((name, 1, None, 2, None)), **{"coder_\x1b[2J": adapter})
    assert any(line.endswith("100%") for line in lines) and "\x1b" not in "\n".join(lines)

def test_the_split_screen_colors_the_same_lines():
    posted, gateway = [], FakeGateway()
    gateway.unapplied = lambda: []
    made = TuiConsole(Tasks(("task_1", 14, 14, 85, 100)), gateway, FakeLog(), {}, post=lambda *event: posted.append(event))
    made.handle("usage")
    colors = {event[1].split()[0]: Style.code(*event[1:]) for event in posted if event[0] in ("result", "chat") and event[1]}
    assert colors["tokens"] == "\x1b[33m" and colors["calls"] == "\x1b[31m" and colors["BY"] == "\x1b[1m"
