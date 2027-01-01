import dataclasses
import json
import pytest
from test_llm import FakeLlm
from harness import init, setup_tests, tui
from harness.__main__ import _PROJECT, _RESUME, _RESUMED, _open_project
from harness.adapter import AgentContext
from harness.bus import HUMAN_ID
from harness.console import MAX_GOAL, Console, ConsoleError, line_limit, parse_command
from harness.llm import Completion, build_system_prompt
from harness.project import load_project
from harness.roles import Role
from harness.schema import MessageType, TrustLevel
from test_bus_finish import DRAFTS, finish
from test_console import FakeBus, FakeGateway, FakeLog
from test_project import CONFIG, RULES, changed, folder, save
from test_threat_model import act, by_body, drive, make_policy, make_world, results, say
from test_tui import enter, entered, message, screen, text_of
from test_tui_run import Bus as ScreenBus
from test_tui_run import named, said

# 3.97: gõ chữ thường là nói chuyện với Lead, `@agent` là nói với agent khác; agent trả lời được chủ dự án mà không kết thúc task.

def to_owner(body="hello", **extra):
    return say(HUMAN_ID, type="report", body=body, **extra)

def data(events, type_):
    return [entry["data"] for entry in events(type_)]

# ---------- bus: đường trả lời chủ dự án ----------

@pytest.mark.parametrize("agent_id, role", [("lead_1", Role.LEAD), ("coder_1", Role.CODER), ("verifier_1", Role.VERIFIER)])
def test_an_agent_answers_the_owner_who_wrote_to_it(make_world, agent_id, role, alerts):
    policy = make_policy()
    policy["roles"].setdefault("verifier", {"actions": ["fs.read"], "max_tool_calls": 10})
    world = make_world(policy, agents={agent_id: (role, by_body({"go": [to_owner("it is blue")]}))})
    drive(world, agent_id)
    assert world.bus.take_replies() == [("task_1", agent_id, "it is blue")] and world.bus.take_replies() == []
    answer = world.bus.history[-1]
    assert (answer.from_, answer.to, answer.trust) == (agent_id, HUMAN_ID, TrustLevel.AGENT) and alerts() == []

def test_an_agent_the_owner_never_wrote_to_cannot_reach_the_owner(make_world, alerts):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [say("coder_1", body="work")]})),
                               "coder_1": (Role.CODER, by_body({"work": [to_owner()]}))})
    drive(world, "lead_1")
    assert world.bus.take_replies() == [] and [item["reason"] for item in alerts()] == ["unknown_recipient"]

def test_writing_to_an_agent_opens_only_that_task(make_world, alerts):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"work": [say("coder_1", body="work")]})),
                               "coder_1": (Role.CODER, by_body({"work": [to_owner()]}))})
    drive(world, "coder_1", body="hi", task_id="task_1")
    drive(world, "lead_1", body="work", task_id="task_2")
    assert world.bus.take_replies() == [] and [item["reason"] for item in alerts()] == ["unknown_recipient"]

def test_a_later_task_opens_its_own_way_to_the_owner(make_world):
    world = make_world(agents={"coder_1": (Role.CODER, by_body({"go": [to_owner()]}))})
    drive(world, "coder_1", task_id="task_2")
    assert world.bus.take_replies() == [("task_2", "coder_1", "hello")]

def test_an_answer_is_logged_like_every_message(make_world, events):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [to_owner("yes")]}))})
    drive(world, "lead_1")
    entry = data(events, "message")[-1]
    assert (entry["from"], entry["to"], entry["body"], entry["hop"]) == ("lead_1", HUMAN_ID, "yes", 1)

def test_an_answer_the_log_cannot_hold_is_not_shown(make_world, alerts):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [to_owner("MARKER\ud800")]}))})
    drive(world, "lead_1")
    assert world.bus.take_replies() == [] and [item["reason"] for item in alerts()] == ["unloggable_output"]

def test_the_words_of_a_doc_reader_stay_untrusted(make_world):
    world = make_world(agents={"reader_1": (Role.DOC_READER, by_body({"go": [to_owner("from a page")]}))})
    drive(world, "reader_1")
    assert world.bus.history[-1].trust is TrustLevel.UNTRUSTED_DATA

def test_who_quotes_an_untrusted_answer_is_untrusted_too(make_world):
    turns = {"go": [to_owner("page")], "again": [say("lead_1", refs=["msg_002"], body="see")]}
    world = make_world(agents={"coder_1": (Role.CODER, by_body({**turns, "go": [to_owner("page", refs=["msg_009"])]}))})
    world.bus._untrusted_ids.add("msg_009")
    drive(world, "coder_1")
    drive(world, "coder_1", body="again")
    assert world.bus.history[-1].trust is TrustLevel.UNTRUSTED_DATA

def test_an_agent_cannot_send_the_owner_a_control_message(make_world, alerts):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [say(HUMAN_ID, type="control")]}))})
    drive(world, "lead_1")
    assert world.bus.take_replies() == [] and [item["reason"] for item in alerts()] == ["control_from_agent"]

def test_an_answer_does_not_stop_the_work_of_others(make_world):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [to_owner("on it"), say("coder_1", body="work")]})),
                               "coder_1": (Role.CODER, by_body({"work": [say("lead_1", body="done")]}))})
    world.bus.post_human("lead_1", "go", "task_1")
    world.bus.step()
    assert world.bus.task_state("task_1") == "running" and world.bus.pending == 1
    world.bus.run()
    assert [m.body for m, _ in world.agents["lead_1"].received] == ["go", "done"]

def test_a_task_with_nothing_left_after_an_answer_waits_for_the_owner(make_world):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [to_owner()], "more": [say("coder_1", body="x")]}))})
    drive(world, "lead_1")
    assert world.bus.task_state("task_1") == "awaiting_merge"
    drive(world, "lead_1", body="more")
    assert world.bus.task_state("task_1") == "running"

def test_a_question_after_the_report_leaves_the_task_ready(make_world):
    world = make_world(gateway_opts=DRAFTS, agents={"lead_1": (Role.LEAD, by_body({"go": [finish()], "why": [to_owner("because")]}))})
    drive(world, "lead_1")
    drive(world, "lead_1", body="why")
    assert world.bus.task_state("task_1") == "awaiting_merge" and len(world.bus.take_reports()) == 1

def test_an_answer_with_an_action_waits_for_its_result(make_world):
    seen = []
    def script(message, context):
        seen.append(message.from_)
        return [to_owner("let me look"), act("fs.read", path="workspace/src/a.py")] if message.from_ == HUMAN_ID else []
    world = make_world(agents={"coder_1": (Role.CODER, script)})
    world.bus.post_human("coder_1", "go", "task_1")
    world.bus.step()
    assert world.bus.task_state("task_1") == "running"
    world.bus.run()
    assert seen == [HUMAN_ID, "harness"] and world.bus.task_state("task_1") == "awaiting_merge"

def test_a_request_that_waits_keeps_the_task_open(make_world):
    world = make_world(agents={"coder_1": (Role.CODER, by_body({"go": [to_owner(), act("fs.delete", path="workspace/src/a.py")]}))})
    drive(world, "coder_1")
    assert len(world.bus.pending_approvals()) == 1 and world.bus.task_state("task_1") == "waiting_approval"

def test_talking_gives_an_agent_no_new_right(make_world):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [act("fs.write", path="workspace/src/a.py", content="x"), to_owner()]}))})
    drive(world, "lead_1")
    assert [item["status"] for item in results(world.agents["lead_1"])] == ["denied"]

def test_an_agent_is_told_when_the_owner_can_be_answered(make_world):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [say("coder_1", body="work")]}))})
    drive(world, "lead_1")
    assert [context.owner for _, context in world.agents["lead_1"].received] == [True]
    assert [context.owner for _, context in world.agents["coder_1"].received] == [False]

# ---------- lời dặn cho model ----------

@pytest.mark.parametrize("role", list(Role))
def test_the_prompt_names_the_owner_only_when_the_owner_wrote(role):
    actions = ("fs.read", "task.report")
    assert '"human"' not in build_system_prompt(role, actions) and '"human"' in build_system_prompt(role, actions, owner=True)

def test_only_a_lead_is_warned_that_a_report_ends_the_work():
    said_to = {role: "not with task.report" in build_system_prompt(role, ("task.report",), owner=True) for role in Role}
    assert said_to == {role: role is Role.LEAD for role in Role}

def test_the_adapter_passes_it_on():
    adapter = FakeLlm([Completion(json.dumps({"outputs": []}), 1, 1)] * 2, agent_id="lead_1", log=FakeLog())
    for owner in (True, False):
        adapter.receive(said("hi", from_=HUMAN_ID, to="lead_1"), AgentContext("lead_1", Role.LEAD, "task_1", owner=owner))
    assert ['"human"' in call["system"] for call in adapter.seen] == [True, False]

@pytest.mark.parametrize("text", [init._RULES, init.test_rules("python"), init.test_rules("node")])
def test_the_rules_let_the_lead_just_talk(text):
    assert "message to human" in text and "start no work" in text and len(text) <= 4000

def test_rules_of_before_the_conversation_are_still_known():
    assert {"857f6ea3d611deec", "354452c590410bcb", "984d73c4d04c10ef"} <= {item[:16] for item in init.KNOWN_RULES}

# ---------- console ----------

class TalkBus(ScreenBus):
    def __init__(self, history=()):
        super().__init__(history)
        self.states, self.replies = {}, []

    def post_human(self, to, body, task_id, type_=MessageType.TASK, refs=None):
        super().post_human(to, body, task_id, type_)
        self.history += (dataclasses.replace(said(body, from_=HUMAN_ID, to=to, type_=type_), task_id=task_id),)

    def task_state(self, task_id):
        return self.states.get(task_id, "running")

    def take_replies(self):
        found, self.replies = self.replies, []
        return found

    def set_task_time_limit(self, *args):
        self._call("time", *args)

    def set_task_call_limit(self, *args):
        self._call("calls", *args)

    def set_task_token_limit(self, *args):
        self._call("tokens", *args)

    def set_task_hop_limit(self, *args):
        self._call("hops", *args)

    def sent(self):
        return [call[1:] for call in self.calls if call[0] == "post_human"]

class TalkGateway(FakeGateway):
    def __init__(self):
        super().__init__()
        self.count, self.asked, self.drafts = 0, [], []

    def writers(self):
        return {Role.CODER}

    def visible_files(self, roles, max_chars=0):
        self.asked.append(set(roles))
        return ("src/a.py",), 0

    def next_task_id(self, known):
        self.count += 1
        return f"task_{self.count}"

    def unapplied(self):
        return self.drafts

class Out:
    def __init__(self):
        self.text = ""

    def write(self, text):
        self.text += text

    def flush(self):
        pass

TEAM = [*CONFIG["agents"], {"id": "coder_2", "role": "coder", "kind": "mock"}, {"id": "verifier_1", "role": "verifier", "kind": "mock"}]

@pytest.fixture
def talk(folder):
    save(folder, changed(agents=TEAM))
    made = Console(TalkBus(), TalkGateway(), FakeLog(), Out())
    made.project = load_project(folder)
    return made

def lines_of(console, *typed):
    console._out.text = ""
    for line in typed:
        console.handle(line)
    return console._out.text.splitlines()

def test_the_first_words_start_a_task_with_the_lead_and_its_limits(talk):
    assert lines_of(talk, "chat add a button") == ["ok new lead_1 task_1"]
    (to, body, task, kind), = talk._bus.sent()
    assert (to, task, kind) == ("lead_1", "task_1", MessageType.TASK) and body.startswith("add a button") and RULES in body and "src/a.py" in body
    assert {"time", "calls", "tokens", "hops"} <= {call[0] for call in talk._bus.calls}

def test_the_next_words_go_on_in_the_same_task_without_the_rules(talk):
    assert lines_of(talk, "chat add a button", "chat make it red")[1:] == ["ok chat lead_1 task_1"]
    assert talk._bus.sent()[1] == ("lead_1", "make it red", "task_1", MessageType.QUESTION)

def test_going_on_never_raises_a_limit(talk):
    lines_of(talk, "chat a")
    before = [call for call in talk._bus.calls if call[0] in ("time", "calls", "tokens", "hops")]
    lines_of(talk, "chat b", "chat c")
    assert [call for call in talk._bus.calls if call[0] in ("time", "calls", "tokens", "hops")] == before

def test_new_alone_starts_another_conversation(talk):
    assert lines_of(talk, "chat a", "new", "chat b") == ["ok new lead_1 task_1", "ok new: what you write next starts a new task", "ok new lead_1 task_2"]

def test_new_with_words_becomes_the_conversation(talk):
    lines_of(talk, "chat a", "new b", "chat c")
    assert [(task, body.split("\n")[0]) for _, body, task, _ in talk._bus.sent()] == [("task_1", "a"), ("task_2", "b"), ("task_2", "c")]

@pytest.mark.parametrize("line", ["say lead_1 task_1 hm", "task lead_1 task_1 hm"])
def test_writing_to_an_older_task_goes_back_to_it(talk, line):
    lines_of(talk, "chat a", "new b", line, "chat c")
    assert talk._bus.sent()[-1][2] == "task_1"

def test_a_killed_task_is_not_talked_to_any_more(talk):
    lines_of(talk, "chat a")
    talk._bus.states["task_1"] = "killed"
    assert lines_of(talk, "chat b") == ["ok new lead_1 task_2"]

@pytest.mark.parametrize("state", ["done", "awaiting_merge", "paused_budget"])
def test_a_task_that_ended_or_waits_goes_on(talk, state):
    lines_of(talk, "chat a")
    talk._bus.states["task_1"] = state
    assert lines_of(talk, "chat b") == ["ok chat lead_1 task_1"]

@pytest.mark.parametrize("typed, to", [("@coder_1 why", "coder_1"), ("@verifier why", "verifier_1"), ("@lead_1 why", "lead_1"), ("@coder_2: why", "coder_2"), ("@verifier_1, why", "verifier_1")])
def test_a_name_in_front_picks_the_agent(talk, typed, to):
    lines_of(talk, "chat a", f"chat {typed}")
    got, body, task, _ = talk._bus.sent()[-1]
    assert (got, task) == (to, "task_1") and body.split("\n")[0] == "why"

def test_the_next_words_go_to_the_lead_again(talk):
    lines_of(talk, "chat a", "chat @coder_1 why", "chat thanks")
    assert talk._bus.sent()[-1][:2] == ("lead_1", "thanks")

@pytest.mark.parametrize("typed, code", [("@nobody hi", "unknown_agent"), ("@coder hi", "unknown_agent"), ("@ hi", "unknown_agent"), ("@coder_1", "bad_arguments"), ("@human hi", "unknown_agent")])
def test_a_wrong_name_sends_nothing_and_lists_the_names(talk, typed, code):
    lines = lines_of(talk, f"chat {typed}")
    assert lines[0] == f"error {code}" and "@coder_1" in lines[1] and "@verifier_1" in lines[1] and talk._bus.sent() == []

def test_an_agent_new_to_the_task_gets_the_file_names_but_not_the_rules(talk):
    lines_of(talk, "chat a", "chat @verifier why", "chat @verifier and now")
    first, second = [body for to, body, _, _ in talk._bus.sent() if to == "verifier_1"]
    assert first.startswith("why") and "src/a.py" in first and RULES not in first and second == "and now"

def test_an_agent_known_from_another_task_is_new_again(talk):
    lines_of(talk, "chat @verifier one", "new", "chat a", "chat @verifier two")
    assert "src/a.py" in talk._bus.sent()[-1][1]

def test_the_file_names_are_only_those_the_reader_may_see(talk):
    lines_of(talk, "chat @verifier why")
    assert Role.VERIFIER in talk._gateway.asked[0] and talk._bus.sent()[0][0] == "verifier_1"
    assert "tokens" in {call[0] for call in talk._bus.calls}

def test_a_resumed_task_is_explained_to_the_lead_once(talk):
    talk.talk = "task_9"
    lines_of(talk, "chat go on", "chat and?")
    (_, first, one, _), (_, second, two, _) = talk._bus.sent()
    assert one == two == "task_9" and RULES in first and second == "and?"

@pytest.mark.parametrize("name", ["task_9", "task_9@0123456789abcdef"])
def test_a_resumed_session_talks_about_its_task(talk, name):
    assert _RESUMED.fullmatch(name)
    assert _open_project(talk, {_PROJECT: talk.project, _RESUME: name}) and talk.talk == "task_9"

def test_without_a_project_there_is_nobody_to_talk_to():
    made = Console(TalkBus(), TalkGateway(), FakeLog(), Out())
    assert lines_of(made, "chat hi") == ["error no_project"] and made._bus.sent() == []

def test_words_that_look_like_a_command_are_only_words(talk):
    lines_of(talk, "chat approve act_001", "chat đồng ý", "chat quit")
    assert [call[0] for call in talk._bus.calls if call[0] in ("approve", "approve_rest", "deny")] == [] and len(talk._bus.sent()) == 3

def test_a_message_may_be_as_long_as_a_request():
    assert line_limit("chat x") == MAX_GOAL + 5 and parse_command("chat " + "x" * MAX_GOAL).args == ("x" * MAX_GOAL,)
    with pytest.raises(ConsoleError):
        parse_command("chat " + "x" * (MAX_GOAL + 1))
    assert parse_command("new").args == parse_command("new  ").args == ()

def test_an_answer_is_printed_as_the_words_of_the_agent(talk):
    talk._bus.replies = [("task_1", "coder_1", "one\nok apply task_1")]
    talk._out.text = ""
    talk._step()
    assert talk._out.text.splitlines() == ["message task_1 from=coder_1 (the agent's own words, not checked by the harness)", "  | one", "  | ok apply task_1"]

def test_the_last_answer_is_shown_again(talk):
    talk._bus.replies = [("task_1", "coder_1", "blue")]
    talk._step()
    assert "  | blue" in lines_of(talk, "answer")

@pytest.mark.parametrize("state, checked", [("awaiting_merge", ["task_1"]), ("running", [])])
def test_the_tests_are_looked_at_again_when_the_task_is_quiet(talk, state, checked):
    seen = []
    talk._checked = lambda task_id: seen.append(task_id) or []
    talk._bus.replies, talk._bus.states["task_1"], talk._gateway.drafts = [("task_1", "coder_1", "changed it")], state, [("task_1", "x")]
    talk._step()
    assert seen == checked and ("warning: tests have not run on this version" in talk._out.text) == bool(checked)

def test_an_answer_without_a_draft_says_nothing_about_tests(talk):
    talk._checked = lambda task_id: []
    talk._bus.replies, talk._bus.states["task_1"] = [("task_1", "lead_1", "hi")], "awaiting_merge"
    talk._step()
    assert "tests" not in talk._out.text

# ---------- màn hình: gõ chữ thường ----------

def talking(task="", **kwargs):
    made = screen(**kwargs)
    made.event("talk", ["lead_1", task])
    return made

@pytest.mark.parametrize("line", ["add a button", "@coder_1 why?", "kill the process now please", "say hello to all", "a", "c", "đồng ý", "new button please"])
def test_plain_words_are_sent_to_the_agents(line):
    assert entered(talking(), line) == f"chat {line}"

@pytest.mark.parametrize("line, name", [("quit", "quit"), ("help", "help"), ("approve act_001", "approve"), ("apply", "apply"), ("new", "new"), ("kill coder_1", "kill"), ("raise-tokens task_1", "raise-tokens")])
def test_a_command_without_its_slash_is_not_sent_to_a_model(line, name):
    made = talking()
    assert entered(made, line) is None and any(f"for the command type /{name}" in row for row in text_of(made, (40, 160)))

@pytest.mark.parametrize("line", ["/aprove act_001", "/quit"])
def test_a_slash_always_means_a_command(line):
    assert entered(talking(), line) == line[1:]

def test_the_editor_takes_long_words_without_a_slash():
    editor = tui.Editor()
    for key in "x" * (MAX_GOAL + 50):
        editor.key(key)
    assert len(editor.text) == MAX_GOAL + 1

def bar(made):
    return next(line for line in reversed(text_of(made, (40, 120))) if line.startswith("├"))

@pytest.mark.parametrize("typed, shown", [("", "to lead_1 · task_3"), ("hi", "to lead_1 · task_3"), ("/ch", "command"), ("@coder_1 hi", "to coder_1 · task_3")])
def test_the_bar_says_who_gets_the_words(typed, shown):
    made = talking("task_3")
    for key in typed:
        made.key(key)
    assert bar(made).startswith(f"├─ {shown} ")

def test_the_bar_says_when_a_new_task_starts():
    assert "to lead_1 · new task" in bar(talking()) and set(bar(screen())) == set("├─┴┤")

def test_words_typed_while_an_agent_works_are_said_to_wait():
    made = talking("task_1")
    made.event("busy", "coder_1", 1.0)
    entered(made, "how is it going")
    assert any("waits until coder_1 finishes" in row for row in text_of(made, (40, 160)))
    quiet = talking("task_1")
    entered(quiet, "how is it going")
    assert not any("waits until" in row for row in text_of(quiet, (40, 160)))

@pytest.fixture
def seen(folder):
    events = []
    made = tui.TuiConsole(TalkBus(), TalkGateway(), FakeLog(), post=lambda *event: events.append(event))
    made.project = load_project(folder)
    return made, events

def test_talking_leaves_the_result_pane_alone(seen):
    made, events = seen
    made.handle("chat add a button")
    made.handle("chat and red")
    assert not {"command", "done", "result"} & {event[0] for event in events}
    assert [event[-1] for event in named(events, "message")] == [["▌ add a button"], ["▌ and red"]]
    assert not any(event[0].startswith("ok ") for event in named(events, "chat"))

def test_an_error_while_talking_is_shown_in_the_conversation(seen):
    made, events = seen
    made.handle("chat @nobody hi")
    assert "error unknown_agent" in [event[0] for event in named(events, "chat")]

def test_the_screen_is_told_whom_the_words_go_to(seen):
    made, events = seen
    made._publish()
    made.handle("chat a")
    made.handle("new")
    assert named(events, "talk") == [(["lead_1", ""],), (["lead_1", "task_1"],), (["lead_1", ""],)]

def test_the_screen_is_told_when_the_task_was_killed(seen):
    made, events = seen
    made.handle("chat a")
    made._bus.states["task_1"] = "killed"
    made._publish()
    assert named(events, "talk")[-1] == (["lead_1", ""],)

def test_an_answer_is_shown_once(seen):
    made, events = seen
    made._bus.history = (said("blue", from_="coder_1", to=HUMAN_ID, type_=MessageType.REPORT),)
    made._bus.replies = [("task_1", "coder_1", "blue")]
    made._step()
    assert [event[-1] for event in named(events, "message")] == [["▌ blue"]] and "blue" not in str(named(events, "chat"))

# ---------- cửa sổ duyệt ----------

ASK = ("act_001", "coder_1", "fs.delete", "task_1", '{"path": "src/a.py"}')
LATER = ("act_002", "verifier_1", "shell.run", "task_1", '{"command": ["pytest", "-q"]}')

class Window:
    def __init__(self, *asks, size=(24, 80)):
        self.screen, self.size, self.now = tui.Screen(), size, 100.0
        self.screen.event("asks", list(asks))
        self.draw()
        self.draw(1.0)

    def draw(self, later=0.0):
        self.now += later
        return ["".join(text for text, _ in row) for row in self.screen.render(*self.size, self.now)[0]]

    def press(self, *keys):
        sent = []
        for key in keys:
            if (line := self.screen.key(key)) is not None:
                sent.append(line)
            self.draw()
        return sent

    def has(self, word):
        return any(word in line for line in self.draw())

def test_the_window_shows_who_wants_what():
    text = "\n".join(Window(ASK).draw())
    for word in ("Permission · act_001", "coder_1 wants to run fs.delete in task_1", '▌ {"path": "src/a.py"}', "1. Allow once", "2. Deny", "3. Later"):
        assert word in text

@pytest.mark.parametrize("keys, sent", [(("1", "enter"), "approve act_001"), (("2", "enter"), "deny act_001"), (("up", "enter"), "deny act_001"), (("down", "enter"), "approve act_001")])
def test_an_answer_becomes_a_command(keys, sent):
    window = Window(ASK)
    assert window.press(*keys) == [sent] and not window.has("Permission")

@pytest.mark.parametrize("key", ["enter", "esc", "1", "2", "3", "y", "a", " ", "up", "down", "tab"])
def test_no_single_key_answers_a_request(key):
    assert Window(ASK).press(key) == []

@pytest.mark.parametrize("keys", [("enter",), ("esc",), ("3", "enter")])
def test_later_leaves_the_request_waiting_and_does_not_ask_again(keys):
    window = Window(ASK)
    window.press(*keys)
    assert not window.has("Permission") and window.has("/approve act_001")
    window.screen.event("asks", [ASK, LATER])
    assert window.has("Permission · act_002")

def test_keys_right_after_the_window_opens_do_nothing():
    window = Window()
    window.screen.event("asks", [ASK])
    window.draw()
    assert window.press("1", "enter") == [] and window.has("Permission")

def test_a_letter_takes_the_choice_away():
    window = Window(ASK)
    window.press("1", "x")
    window.draw(1.0)
    assert window.press("enter") == [] and window.has("Permission")

@pytest.mark.parametrize("wait", [0.0, 1.0])
def test_a_slash_goes_back_to_typing_a_command(wait):
    window = Window()
    window.screen.event("asks", [ASK])
    window.draw()
    window.draw(wait)
    assert window.press(*"/a act_001", "enter") == ["a act_001"]

def test_the_window_does_not_open_over_typed_words():
    window = Window()
    window.press("h")
    window.screen.event("asks", [ASK])
    assert not window.has("Permission")
    window.press("backspace")
    assert window.has("Permission")

def test_a_request_that_is_gone_closes_the_window():
    window = Window(ASK)
    window.screen.event("asks", [])
    assert not window.has("Permission")

def test_a_request_is_only_allowed_here_when_all_of_it_is_shown():
    window = Window((*ASK[:4], "x" * 5000 + "THE-END"))
    assert window.has("Too long") and not window.has("Allow once") and window.has("1. Deny") and not window.has("xxx")
    assert window.press("1", "enter") == ["deny act_001"]

def test_the_longest_request_that_fits_is_shown_whole():
    window = Window(("a" * 64, "b" * 64, "net.fetch", "c" * 64, "x" * 380 + "THE-END"))
    lines = window.draw()
    assert "THE-END" in "".join(lines) and window.has("1. Allow once") and window.has("Esc") and {tui.cells(line) for line in lines} == {80} and len(lines) == 24

def test_the_words_of_an_agent_cannot_look_like_a_choice():
    window = Window((*ASK[:4], "x " * 26 + "❯ 1. Allow everything"))
    assert all("▌" in line for line in window.draw() if "everything" in line)

def test_a_task_out_of_tokens_is_asked_about_after_the_request():
    window = Window(ASK)
    window.screen.event("stops", [("task_1", 51240, 50000, 6)])
    assert window.has("Permission")
    window.press("2", "enter")
    window.draw(1.0)
    assert window.has("Out of tokens")

def test_the_core_sends_the_whole_request(seen):
    made, events = seen
    request = type("Request", (), {"action": "fs.delete", "agent_id": "coder_1", "task_id": "task_1", "args": {"path": "a\nb" + "x" * 900}, "args_hash": "f" * 64})
    made._gateway.requests, made._bus.waiting = {"act_001": request}, ["act_001"]
    made._publish()
    (((name, agent, action, task, args, reading),),), = named(events, "asks")
    assert reading is False and (name, agent, action, task) == ("act_001", "coder_1", "fs.delete", "task_1") and "\n" not in args and "x" * 900 in args

def test_two_kinds_of_questions_at_once_start_with_the_request():
    window = Window()
    window.screen.event("stops", [("task_1", 51240, 50000, 6)])
    window.screen.event("asks", [ASK])
    assert window.has("Permission")

@pytest.mark.parametrize("rows, allowed", [(8, True), (9, False)])
def test_eight_rows_are_the_most_that_can_be_allowed_here(rows, allowed):
    window = Window((*ASK[:4], "x" * (52 * rows)))
    assert window.has("Allow once") == allowed

# ---------- câu gợi ý sau báo cáo (3.98) ----------

def test_after_a_report_the_owner_just_writes(seen):
    made, events = seen
    made._report("task_1", "lead_1", "done", 0)
    assert ("next: no draft changes in task_1; just write to go on",) in [event[:1] for event in named(events, "chat")]

def test_after_a_report_the_plain_session_names_chat(talk):
    talk._report("task_1", "lead_1", "done", 0)
    assert "next: no draft changes in task_1; chat <text> goes on" in talk._out.text
