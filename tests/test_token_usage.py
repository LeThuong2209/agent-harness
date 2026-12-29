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

def test_a_terminal_gets_each_model_of_each_task_and_the_sum_of_each_model():
    lines = cells(typed(Style(False), **pair()))
    at = lines.index(["TASK", "MODEL", "AGENT", "CALLS", "IN", "OUT", "TOTAL"])
    assert lines[at + 1:] == [
        ["task_1", "m1", "coder_1", "2", "1,300", "300", "1,600"], ["task_1", "m2", "lead_1", "1", "150", "50", "200"], ["task_2", "m1", "coder_1", "1", "5", "2", "7"],
        ["MODEL", "CALLS", "IN", "OUT", "TOTAL", "SHARE"], ["m1", "3", "1,305", "302", "1,607", "89%"], ["m2", "1", "150", "50", "200", "11%"]]

def test_a_guess_is_marked_and_explained_in_a_terminal():
    adapter = llm((None, None))
    call(adapter)
    lines = typed(Style(False), coder_1=adapter)
    assert any(line.startswith("task_1  m1") and "~" in line for line in lines) and lines[-1].startswith("~ ")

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
    assert ["m1", "4", "1,306", "303", "1,609", "89%"] in lines and ["task_1", "m1", "lead_1", "1", "1", "1", "2"] in lines

def test_the_limits_pane_names_the_models_of_a_task():
    gateway = FakeGateway()
    made = TuiConsole(Bus(), gateway, FakeLog(), pair(), post=lambda *event: None)
    assert made._limits() == ["task_1  running", "  3/14 lần gọi", "  1,800/50,000 token (3%)", "    1,600 m1", "    200 m2",
                              "task_2  running", "  1 lần gọi", "  7 token", "    7 m1"]

def test_the_limits_pane_adds_the_agents_that_share_a_model():
    adapters = {"coder_1": llm((10, 1)), "lead_1": llm((None, 5), agent_id="lead_1")}
    for adapter in adapters.values():
        call(adapter)
    total = sum(item[3] + item[4] for adapter in adapters.values() for item in adapter.usage())
    made = TuiConsole(Bus(), FakeGateway(), FakeLog(), adapters, post=lambda *event: None)
    assert f"    ~{total:,} m1" in made._limits() and total > 16
