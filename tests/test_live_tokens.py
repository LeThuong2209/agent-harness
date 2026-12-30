import json
import pytest
from fakes import claude_ok, output_text, schema_message
from harness import claude_cli
from harness.adapter import AgentContext
from harness.claude_cli import ClaudeCliAdapter
from harness.llm import AdapterError, Completion, run_process
from harness.roles import Role
from harness.schema import Message, MessageType, TrustLevel
from harness.tui import TuiConsole
from test_console import FakeBus, FakeGateway, FakeLog
from test_llm import FakeLlm, py

# 3.95: số token chạy trong lúc model đang trả lời. Chỉ để hiển thị: trần, `usage` và log vẫn dùng số cuối.

REPLY = output_text(schema_message("lead_1", "report", "done"))

class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now

def call(adapter, task="task_1"):
    message = Message(id="msg_001", from_="human", to="coder_1", type=MessageType.TASK, trust=TrustLevel.HUMAN, body="x", refs=(), task_id=task, hop=0)
    return adapter.receive(message, AgentContext(agent_id="coder_1", role=Role.CODER, task_id=task, tainted=False))

class Streaming(FakeLlm):
    """Agent giả báo tiến độ trong lúc trả lời: mỗi bước là (vào, ra, số giây trôi qua trước đó)."""
    def __init__(self, steps, replies=None, **kwargs):
        self.time = Clock()
        super().__init__(replies or [Completion(REPLY, 100, 50)], log=FakeLog(), clock=self.time, **kwargs)
        self.steps = steps

    def _complete(self, *args):
        for taken, given, seconds in self.steps:
            self.time.now += seconds
            self._progress(taken, given)
        return super()._complete(*args)

def watched(adapter):
    seen = []
    adapter.on_live = lambda: seen.append(adapter.live)
    return seen

# ---------- khung chung ----------

def test_nothing_is_live_before_and_after_a_call():
    adapter = Streaming([(10, 5, 1)])
    assert adapter.live is None
    call(adapter)
    assert adapter.live is None

def test_a_call_starts_with_an_estimate_of_half_a_token_per_character():
    adapter = Streaming([])
    seen = watched(adapter)
    call(adapter)
    prompt = adapter._log.entries[-1][1]["prompt_chars"]
    assert seen == [("task_1", "m1", prompt // 2, 0)]

def test_the_numbers_grow_while_the_model_answers():
    adapter = Streaming([(10, 5, 1), (10, 9, 1)])
    seen = watched(adapter)
    call(adapter)
    assert seen[1:] == [("task_1", "m1", 10, 5), ("task_1", "m1", 10, 9)]

def test_the_screen_is_not_told_more_than_four_times_a_second():
    adapter = Streaming([(10, 1, 0.125), (10, 2, 0.125), (10, 3, 0.125), (10, 4, 0.125)])
    seen = watched(adapter)
    call(adapter)
    assert [live[3] for live in seen] == [0, 2, 4]

@pytest.mark.parametrize("error", [AdapterError("unavailable", "x"), RuntimeError("x")])
def test_a_failed_call_leaves_nothing_live(error):
    adapter = Streaming([(10, 5, 1)], [error])
    with pytest.raises(AdapterError):
        call(adapter)
    assert adapter.live is None

def test_the_next_call_is_shown_at_once():
    adapter = Streaming([], [Completion(REPLY, 1, 1), Completion(REPLY, 1, 1)])
    seen = watched(adapter)
    call(adapter)
    call(adapter)
    assert len(seen) == 2

def test_a_refused_call_is_never_live():
    adapter = Streaming([], max_calls=1)
    call(adapter)
    seen = watched(adapter)
    with pytest.raises(AdapterError):
        call(adapter)
    assert seen == [] and adapter.live is None

def test_progress_that_arrives_after_the_call_is_ignored():
    adapter = Streaming([])
    call(adapter)
    adapter._progress(10, 5)
    assert adapter.live is None

def test_an_error_of_the_screen_does_not_break_the_call():
    adapter = Streaming([(10, 5, 1)])
    adapter.on_live = lambda: 1 / 0
    assert call(adapter)[0]["body"] == "done"

def test_the_live_numbers_never_reach_the_totals_or_the_log():
    adapter = Streaming([(9999, 8888, 1)])
    call(adapter)
    assert adapter.usage() == [("task_1", "m1", 1, 100, 50, False)] and adapter.take_tokens() == 150
    assert "9999" not in json.dumps(adapter._log.entries)

# ---------- đọc từng dòng của tiến trình con ----------

def lines_of(code, **kwargs):
    seen = []
    result = run_process(py(code), input_text="", timeout=20, on_line=seen.append, **kwargs)
    return seen, result

def test_each_complete_line_is_passed_on_even_when_it_comes_in_pieces():
    code = "import sys, time\nfor part in ('ab', 'c\\nde', 'f\\n'):\n sys.stdout.write(part); sys.stdout.flush(); time.sleep(0.1)"
    seen, result = lines_of(code)
    assert seen == [b"abc", b"def"] and result.stdout == "abc\ndef\n"

def test_a_last_line_without_an_end_is_not_passed_on_but_stays_in_the_output():
    seen, result = lines_of("print('a'); print('b', end='')")
    assert seen == [b"a"] and result.stdout == "a\nb"

def test_an_error_while_reading_a_line_does_not_lose_the_output():
    result = run_process(py("print('a'); print('b')"), input_text="", timeout=20, on_line=lambda line: 1 / 0)
    assert (result.returncode, result.stdout) == (0, "a\nb\n")

# ---------- dòng dữ liệu của `claude` ----------

USAGE = {"input_tokens": 2, "cache_creation_input_tokens": 700, "cache_read_input_tokens": 600, "output_tokens": 3}

def event(**data):
    return json.dumps({"type": "stream_event", "event": data})

def start(**usage):
    return event(type="message_start", message={"usage": {**USAGE, **usage}})

def delta(text, kind="input_json_delta", key="partial_json"):
    return event(type="content_block_delta", index=0, delta={"type": kind, key: text})

def end(count):
    return event(type="message_delta", usage={"output_tokens": count})

@pytest.fixture
def stream(log, fake_claude):
    def run(*lines, last=None):
        fake_claude.queue("\n".join([*lines, last or claude_ok(schema_message("lead_1", "report", "done"))]) + "\n")
        clock = Clock()
        adapter = ClaudeCliAdapter(agent_id="coder_1", role=Role.CODER, model="m1", effort="low", actions=("fs.read",), log=log, executable=fake_claude.path, clock=clock)
        seen = []
        def told():
            clock.now += 1
            seen.append(adapter.live[2:])
        adapter.on_live = told
        return call(adapter), seen[1:]
    return run

def test_the_input_is_exact_once_claude_starts_and_the_output_grows_with_the_text(stream):
    assert stream(start(), delta("x" * 10), delta("y" * 20))[1] == [(1302, 0), (1302, 5), (1302, 15)]

@pytest.mark.parametrize("kind, key", [("text_delta", "text"), ("thinking_delta", "thinking"), ("input_json_delta", "partial_json")])
def test_every_kind_of_text_counts(stream, kind, key):
    assert stream(start(), delta("x" * 10, kind, key))[1][-1] == (1302, 5)

def test_the_exact_count_replaces_the_estimate_at_the_end_of_a_message(stream):
    assert stream(start(), delta("x" * 10), end(387))[1][-1] == (1302, 387)

def test_a_second_message_adds_to_the_first(stream):
    assert stream(start(), delta("x" * 10), end(40), start(), delta("x" * 10), end(7))[1][-3:] == [(2604, 40), (2604, 45), (2604, 47)]

@pytest.mark.parametrize("line", ['{"type": "system"}', '{"type": "stream_event"}', '{"type": "stream_event", "event": 5}', "[]", "5", "",
                                  '{"type": "stream_event", "event": {"type": "message_start"}}',
                                  '{"type": "stream_event", "event": {"type": "content_block_delta", "delta": 5}}',
                                  '{"type": "stream_event", "event": {"type": "message_delta", "usage": {"output_tokens": "9"}}}'])
def test_a_line_of_another_shape_is_skipped_and_the_count_goes_on(stream, line):
    items, seen = stream(start(), line, delta("x" * 10))
    assert items[0]["body"] == "done" and seen[-1] == (1302, 5)

def test_the_answer_is_the_result_line_whatever_comes_around_it(stream, events):
    items, _ = stream(start(), '{"type": "assistant", "message": {}}', last=claude_ok(schema_message("lead_1", "report", "real")) + '\n{"type": "system"}')
    assert items[0]["body"] == "real"

def test_the_last_result_counts(stream):
    assert stream(claude_ok(schema_message("lead_1", "report", "early")))[0][0]["body"] == "done"

def test_a_separator_of_unicode_inside_the_answer_does_not_cut_the_line(stream):
    raw = json.dumps(json.loads(claude_ok(schema_message("lead_1", "report", "a\u2028b"))), ensure_ascii=False)
    assert "\u2028" in raw and stream(last=raw)[0][0]["body"] == "a\u2028b"

@pytest.mark.parametrize("lines, last", [((), '{"type": "system"}'), (("not json",), None), (("[]",), '{"type": "resu')])
def test_a_stream_without_a_readable_result_is_bad_output(stream, lines, last):
    with pytest.raises(AdapterError) as info:
        stream(*lines, last=last)
    assert info.value.code == "bad_output"

def test_a_long_stream_is_accepted(stream):
    assert stream(start(), *[delta("x" * 100)] * 9000)[0][0]["body"] == "done"

def test_a_stream_still_has_a_limit(stream, monkeypatch):
    monkeypatch.setattr(claude_cli, "_MAX_STREAM", 1000)
    with pytest.raises(AdapterError) as info:
        stream(start(), *[delta("x" * 100)] * 20)
    assert info.value.code == "bad_output"

# ---------- ô Limits ----------

class Bus(FakeBus):
    def __init__(self, tokens=1800):
        super().__init__()
        self.tokens = tokens

    def task_calls(self):
        return [("task_1", 3, 14), ("task_2", 1, None)]

    def task_tokens(self):
        return [("task_1", self.tokens, 50000), ("task_2", 7, None)]

def screen(bus=None, **adapters):
    events = []
    gateway = FakeGateway()
    gateway.unapplied = lambda: []
    return TuiConsole(bus or Bus(), gateway, FakeLog(), adapters, post=lambda *event: events.append(event)), events

def limits(events):
    return [event[1] for event in events if event[0] == "limits"]

def test_the_limits_pane_moves_while_a_model_answers():
    coder = Streaming([(12_000, 340, 1), (12_000, 900, 1)], agent_id="coder_1")
    _, events = screen(coder_1=coder)
    call(coder)
    assert limits(events)[1:] == [
        ["task_2  running", "  1 calls · 7 tokens", "task_1  running", "  3/14 calls · ~14k/50k tokens", "  m1  ~12.3k ▲"],
        ["task_2  running", "  1 calls · 7 tokens", "task_1  running", "  3/14 calls · ~14k/50k tokens", "  m1  ~12.9k ▲"],
    ]

def test_both_models_of_a_task_are_shown_and_the_working_one_is_marked():
    lead = FakeLlm([Completion(REPLY, 9000, 400)], agent_id="lead_1", model="model-two", log=FakeLog())
    call(lead, "task_2")
    coder = Streaming([(500, 0, 1)], agent_id="coder_1")
    _, events = screen(coder_1=coder, lead_1=lead)
    call(coder, "task_2")
    assert limits(events)[-1][:4] == ["task_2  running", "  1 calls · ~507 tokens", "  m1         ~500 ▲", "  model-two  9,400"]

def test_the_tokens_of_earlier_calls_are_kept_under_the_live_ones():
    coder = Streaming([(500, 0, 1)], [Completion(REPLY, 100, 50), Completion(REPLY, 1, 1)], agent_id="coder_1")
    call(coder, "task_2")
    _, events = screen(coder_1=coder)
    call(coder, "task_2")
    assert limits(events)[-1][2] == "  m1  ~650 ▲"

def test_agents_with_the_same_model_share_one_line():
    adapters = {name: FakeLlm([Completion(REPLY, 100, 50)], agent_id=name, log=FakeLog()) for name in ("coder_1", "lead_1")}
    for adapter in adapters.values():
        call(adapter, "task_2")
    made, _ = screen(**adapters)
    assert made._limits()[2:4] == ["  m1  300", "task_1  running"]

def test_one_estimate_marks_the_whole_line_of_its_model():
    made, _ = screen()
    made._used = lambda: [("task_2", "m1", "coder_1", 1, 5, 5, True), ("task_2", "m1", "lead_1", 1, 5, 5, False)]
    assert made._limits()[2] == "  m1  ~20"

def test_the_name_of_a_model_is_made_safe_for_the_screen():
    made, _ = screen()
    made._used = lambda: [("task_2", "m\x1b[2J", "a", 1, 5, 5, False)]
    assert all(line.isprintable() for line in made._limits())
