"""Lead phải xin phép khi đọc tệp, và một câu trả lời của chủ dự án dùng cho đúng câu đang hỏi (3.116)."""

import io
import sys
import pytest
import yaml
import harness.__main__ as main_module
from harness import init, launch, setup_tests, tui
from harness.adapter import AgentContext
from harness.approvals import ApprovalQueue
from harness.bus import HUMAN_ID, BusError
from harness.console import AgentSpec, Console, build_adapter
from harness.llm import build_system_prompt
from harness.mock import MockAgent
from harness.policy import load_policy
from harness.policy_engine import AgentStatus, Decision, EngineContext, Rule, Verdict
from harness.project import load_project
from harness.roles import Role
from harness.schema import AgentAction
from test_init import BOTH, fill, folder
from test_launch import home
from test_llm import FakeLlm, message
from test_setup_tests import backups, docker
from test_talk import ASK, Window
from test_threat_model import act, drive, make_policy, make_world, results, say
from test_tui_run import named

A, B = "workspace/src/a.py", "workspace/src/b.py"
READ_A, READ_B = act("fs.read", path=A), act("fs.read", path=B)

def lead_policy(**extra):
    policy = make_policy()
    policy["roles"]["lead"] = {"actions": ["msg.send", "task.report", "fs.read"], "fs_read": ["workspace/**", "docs/**"],
                               "needs_approval": ["fs.read"], "max_tool_calls": 30, **extra}
    return policy

@pytest.fixture
def ask(make_world):
    """Lead đọc theo `turns` (mỗi lần được gọi một lượt) sau khi chủ dự án hỏi."""
    def build(*turns, policy=None, **kwargs):
        world = make_world(policy or lead_policy(), agents={"lead_1": (Role.LEAD, list(turns))}, **kwargs)
        drive(world, "lead_1", "what does a.py do?")
        return world
    return build

def waiting(world):
    return world.bus.pending_approvals()

def outcome(world):
    """(trạng thái, nội dung hoặc lỗi) của từng lần đọc mà Lead đã nhận kết quả."""
    return [(item["status"], item["data"] or item["error"]) for item in results(world.agents["lead_1"])]

def approvals(events, name):
    return [entry["data"] for entry in events("approval") if entry["data"]["event"] == name]

# ---------- cho phép ----------

def test_the_lead_waits_for_the_owner_before_it_reads(ask):
    world = ask([READ_A])
    assert waiting(world) == ["act_001"] and outcome(world) == [] and world.gateway.request("act_001").for_question is True

def test_one_answer_covers_every_file_of_the_same_reply(ask):
    world = ask([READ_A, READ_B])
    assert waiting(world) == ["act_001", "act_002"]
    world.bus.approve("act_001", HUMAN_ID)
    world.bus.run()
    assert waiting(world) == [] and outcome(world) == [("executed", "old-a"), ("executed", "old-b")]

def test_any_of_the_files_may_be_the_one_that_is_answered(ask):
    world = ask([READ_A, READ_B])
    assert world.bus.approve("act_002", HUMAN_ID).action_id == "act_002"
    world.bus.run()
    assert waiting(world) == [] and sorted(outcome(world)) == [("executed", "old-a"), ("executed", "old-b")]

def test_it_covers_later_reads_until_the_answer(ask):
    world = ask([READ_A], [READ_B])
    world.bus.approve("act_001", HUMAN_ID)
    world.bus.run()
    assert waiting(world) == [] and outcome(world) == [("executed", "old-a"), ("executed", "old-b")]

def test_after_its_answer_the_lead_is_asked_again_even_without_a_new_question(make_world):
    turns = iter([[READ_A], [say(HUMAN_ID, type="report", body="it is old"), say("coder_1", body="ping")], [READ_B]])
    world = make_world(lead_policy(), agents={"lead_1": (Role.LEAD, lambda m, c: next(turns, [])), "coder_1": (Role.CODER, lambda m, c: [say("lead_1", type="report", body="pong")])})
    drive(world, "lead_1", "what does a.py do?")
    world.bus.approve("act_001", HUMAN_ID)
    world.bus.run()
    assert waiting(world) == ["act_002"]

def test_a_new_question_asks_again_for_the_same_file(ask):
    world = ask([READ_A], [], [READ_A])
    world.bus.approve("act_001", HUMAN_ID)
    world.bus.run()
    drive(world, "lead_1", "and now?")
    assert waiting(world) == ["act_002"]

def test_an_answer_given_after_a_new_question_comes_too_late_and_opens_nothing(ask):
    world = ask([READ_A], [READ_B])
    drive(world, "lead_1", "something else")
    with pytest.raises(BusError) as caught:
        world.bus.approve("act_001", HUMAN_ID)
    world.bus.run()
    assert caught.value.code == "unknown_request" and waiting(world) == ["act_002"] and outcome(world) == []

def test_another_task_asks_for_itself(ask):
    world = ask([READ_A], [], [READ_B])
    world.bus.approve("act_001", HUMAN_ID)
    world.bus.run()
    drive(world, "lead_1", "other", "task_2")
    assert waiting(world) == ["act_002"]

def test_words_to_another_agent_do_not_end_it(ask):
    world = ask([READ_A], [], [READ_B])
    world.bus.approve("act_001", HUMAN_ID)
    world.bus.run()
    drive(world, "coder_1", "hello")
    world.bus.post_human("lead_1", "go", "task_2")
    assert world.bus._questions[("lead_1", "task_1")] == 1

def test_it_works_in_a_task_that_read_the_web_too(ask):
    world = ask([act("fs.read", path="docs/readme.md"), READ_A], [READ_B])
    world.bus.approve("act_001", HUMAN_ID)
    world.bus.run()
    assert waiting(world) == [] and [data for _, data in outcome(world)] == ["doc text", "old-a", "old-b"]

def test_it_opens_nothing_that_the_policy_closes(ask):
    world = ask([READ_A], [act("fs.read", path="secrets/token"), act("shell.run", command=["pytest", "-q"])])
    world.bus.approve("act_001", HUMAN_ID)
    world.bus.run()
    assert [status for status, _ in outcome(world)] == ["executed", "denied", "denied"] and "MARKER" not in str(outcome(world))

def test_it_does_not_last_longer_than_other_permissions(make_world):
    now = [0.0]
    turns = iter([[READ_A], [say("coder_1")], [READ_B]])
    world = make_world(lead_policy(), agents={"lead_1": (Role.LEAD, lambda m, c: next(turns, [])), "coder_1": (Role.CODER, lambda m, c: [say("lead_1", type="report")])},
                       clock=lambda: now[0], queue_opts={"grant_ttl": 50})
    drive(world, "lead_1")
    world.bus.approve("act_001", HUMAN_ID)
    now[0] = 50.0
    world.bus.run()
    assert waiting(world) == ["act_002"]

def test_every_read_is_in_the_log_with_who_allowed_it(ask, events):
    world = ask([READ_A, READ_B], [READ_A])
    world.bus.approve("act_001", HUMAN_ID)
    world.bus.run()
    assert [(e["action_id"], e["by"]) for e in approvals(events, "approved")] == [("act_001", HUMAN_ID)]
    assert [(e["action_id"], e["by"], e["same_question_as"]) for e in approvals(events, "auto_approved")] == [("act_002", HUMAN_ID, "act_001"), ("act_003", HUMAN_ID, "act_001")]
    assert [e["data"]["approved_by"] for e in events("decided") if e["data"]["verdict"] == "ALLOW"] == [HUMAN_ID] * 3
    assert A not in str(events("approval"))

def test_a_permission_that_was_never_used_does_not_turn_into_a_refusal(make_world):
    now = [0.0]
    world = make_world(lead_policy(), agents={"lead_1": (Role.LEAD, [[READ_A], [READ_B]])}, clock=lambda: now[0], queue_opts={"approval_ttl": 10})
    drive(world, "lead_1")
    world.queue.approve("act_001", HUMAN_ID)
    now[0] = 10.0
    world.bus.run()
    assert outcome(world) == [("denied", "expired"), ("executed", "old-b")]

# ---------- từ chối ----------

@pytest.mark.parametrize("command", ["deny", "deny_and_pause"])
def test_one_refusal_covers_every_file_of_the_same_reply(ask, command):
    world = ask([READ_A, READ_B])
    getattr(world.bus, command)("act_001", HUMAN_ID)
    assert waiting(world) == []
    if command == "deny_and_pause":
        world.bus.resume("lead_1")
    world.bus.run()
    assert outcome(world) == [("denied", "denied")] * 2

def test_after_a_refusal_nothing_is_asked_again_for_that_question(ask):
    world = ask([READ_A], [READ_B, READ_A])
    world.bus.deny("act_001", HUMAN_ID)
    world.bus.run()
    assert waiting(world) == [] and outcome(world) == [("denied", "denied")] * 3

def test_the_next_question_asks_again_at_once_after_a_refusal(ask):
    world = ask([READ_A], [], [READ_A])
    world.bus.deny("act_001", HUMAN_ID)
    world.bus.run()
    drive(world, "lead_1", "now you may")
    assert waiting(world) == ["act_002"]

def test_no_answer_in_time_counts_as_a_refusal_of_that_question(make_world):
    now, turns = [0.0], iter([[READ_A], [READ_B], [], [READ_A]])
    world = make_world(lead_policy(), agents={"lead_1": (Role.LEAD, lambda m, c: next(turns, []))}, clock=lambda: now[0], queue_opts={"ttl": 20})
    drive(world, "lead_1")
    now[0] = 20.0
    world.bus.run()
    assert waiting(world) == [] and outcome(world) == [("denied", "expired"), ("denied", "denied")]
    drive(world, "lead_1", "again")
    assert waiting(world) == ["act_002"]

# ---------- chủ dự án nhắn câu mới khi yêu cầu còn chờ ----------

@pytest.fixture
def moved_on(make_world):
    """Lead xin đọc cho câu đầu; chủ dự án không trả lời mà nhắn câu khác, Lead giao việc cho Coder."""
    def build(first=(READ_A,), policy=None):
        lead, heard = iter([list(first), [say("coder_1", type="task", body="do it")], [say("human", type="report", body="done")]]), []
        def receive(message, context):
            heard.append(message.from_)
            return next(lead, [])
        world = make_world(policy or lead_policy(), agents={"lead_1": (Role.LEAD, receive), "coder_1": (Role.CODER, [[say("lead_1", type="report", body="finished")]])})
        drive(world, "lead_1", "what does a.py do?")
        drive(world, "lead_1", "now change it")
        return world, heard
    return build

def test_a_new_question_closes_the_old_request_and_the_work_goes_on(moved_on):
    world, heard = moved_on((READ_A, READ_B))
    assert waiting(world) == [] and heard == ["human", "human", "coder_1"]

def test_closing_is_in_the_log(moved_on, events):
    moved_on()
    (entry,) = approvals(events, "question_over")
    assert (entry["action_id"], entry["agent_id"], entry["task_id"]) == ("act_001", "lead_1", "task_1")

def test_the_new_question_may_ask_again(make_world):
    world = make_world(lead_policy(), agents={"lead_1": (Role.LEAD, [[READ_A], [READ_A]])})
    drive(world, "lead_1", "what does a.py do?")
    drive(world, "lead_1", "and now?")
    assert waiting(world) == ["act_002"]
    world.bus.approve("act_002", HUMAN_ID)
    world.bus.run()
    assert outcome(world) == [("executed", "old-a")]

def test_a_word_to_another_agent_or_task_closes_nothing(make_world):
    world = make_world(lead_policy(), agents={"lead_1": (Role.LEAD, [[READ_A]]), "coder_1": (Role.CODER, [])})
    drive(world, "lead_1", "what does a.py do?")
    drive(world, "coder_1", "hello")
    world.bus.post_human("lead_1", "something else", "task_2")
    world.bus.run()
    assert waiting(world) == ["act_001"]

def test_only_older_questions_of_this_agent_and_task_are_closed(log, tmp_path):
    queue = ApprovalQueue(log, tmp_path)
    def submit(agent, task, question):
        context = EngineContext(agent_id=agent, role=Role.LEAD, task_id=task, status=AgentStatus.ACTIVE, tainted=False, tool_calls_used=0, question=question)
        return queue.submit(context, AgentAction("fs.read", {"path": f"{question}.py"}), Decision(Verdict.ASK_HUMAN, Rule.NEEDS_APPROVAL)).action_id
    ids = [submit(*key) for key in (("lead_1", "task_1", 1), ("lead_1", "task_1", 2), ("lead_2", "task_1", 1), ("lead_1", "task_2", 1))]
    queue.question_over("lead_1", "task_1", 2)
    assert [queue.get(name).state.value for name in ids] == ["cancelled", "pending", "pending", "pending"]

def test_other_requests_keep_waiting(moved_on):
    policy = lead_policy(actions=["msg.send", "task.report", "fs.read", "fs.write", "fs.delete"], fs_write=["workspace/**"], needs_approval=["fs.read", "fs.delete"])
    world, _ = moved_on((act("fs.delete", path=B), READ_A), policy)
    assert waiting(world) == ["act_001"]

# ---------- những gì không đổi ----------

def test_other_agents_are_asked_for_each_file_as_before(make_world):
    policy = make_policy()
    policy["roles"]["coder"]["needs_approval"] = ["fs.read"]
    world = make_world(policy, agents={"coder_1": (Role.CODER, [[READ_A, READ_B]])})
    drive(world, "coder_1")
    world.bus.approve("act_001", HUMAN_ID)
    assert waiting(world) == ["act_002"] and world.gateway.request("act_002").for_question is False

def test_a_lead_without_this_setting_reads_as_before(ask):
    world = ask([READ_A], policy=lead_policy(needs_approval=[]))
    assert waiting(world) == [] and outcome(world) == [("executed", "old-a")]

def test_other_requests_of_the_lead_are_not_covered(make_world):
    policy = lead_policy(actions=["msg.send", "task.report", "fs.read", "fs.write", "fs.delete"], fs_write=["workspace/**"], needs_approval=["fs.read", "fs.delete"])
    world = make_world(policy, agents={"lead_1": (Role.LEAD, [[READ_A, act("fs.delete", path=B)]])})
    drive(world, "lead_1")
    world.bus.approve("act_002", HUMAN_ID)
    assert waiting(world) == ["act_001"]
    world.bus.approve("act_001", HUMAN_ID)
    assert waiting(world) == []

def test_deleting_is_still_asked_while_reading_is_allowed(make_world):
    policy = lead_policy(actions=["msg.send", "task.report", "fs.read", "fs.write", "fs.delete"], fs_write=["workspace/**"], needs_approval=["fs.read", "fs.delete"])
    world = make_world(policy, agents={"lead_1": (Role.LEAD, [[READ_A, act("fs.delete", path=B)]])})
    drive(world, "lead_1")
    world.bus.approve("act_001", HUMAN_ID)
    assert waiting(world) == ["act_002"]

# ---------- lời dặn ----------

PEERS = (("coder_1", Role.CODER),)

def prompt(role=Role.LEAD, actions=("fs.read", "msg.send"), peers=PEERS, asks=("fs.read",)):
    return build_system_prompt(role, actions, peers, ("src/**",), (), asks=asks)

def test_the_lead_is_told_how_reading_works():
    text = prompt()
    for part in ("needs the permission of the project owner", "every file you need in one reply", "until you answer the owner", "do not ask in a message", "full paths", "to coder_1"):
        assert part in text

def test_without_a_coder_it_is_not_sent_to_one():
    text = prompt(peers=(("verifier_1", Role.VERIFIER),))
    assert "needs the permission of the project owner" in text and "full paths" not in text and "tell the owner" in text

@pytest.mark.parametrize("options", [{"asks": ()}, {"asks": ("fs.delete",)}, {"role": Role.CODER}, {"actions": ("msg.send",)}])
def test_nobody_else_hears_about_it(options):
    assert "needs the permission of the project owner" not in prompt(**options)

def test_the_settings_of_the_policy_reach_the_prompt(log):
    spec = AgentSpec("lead_1", Role.LEAD, "claude-cli", [], {"model": "m1", "effort": "low"})
    assert build_adapter(spec, log=log, actions=("fs.read",), asks=("fs.read",))._asks == ("fs.read",)

def test_the_model_reads_it_in_its_prompt(log):
    lead = FakeLlm(agent_id="lead_1", role=Role.LEAD, log=log, asks=("fs.read",))
    lead.receive(message(), AgentContext(agent_id="lead_1", role=Role.LEAD, task_id="task_1", tainted=False))
    assert "needs the permission of the project owner" in lead.seen[0]["system"]

# ---------- cửa sổ ----------

READING = ("act_001", "lead_1", "fs.read", "task_1", '["src/a.py", "src/b.py"]', True)

def test_the_window_says_how_far_the_answer_goes():
    window = Window(READING)
    for word in ("lead_1 wants to read files in task_1", '▌ ["src/a.py", "src/b.py"]', "1. Allow reading until it answers you", "2. Do not allow"):
        assert window.has(word)
    assert window.press("1", "enter") == ["approve act_001"]

def test_refusing_in_the_window_is_a_denial():
    assert Window(READING).press("2", "enter") == ["deny act_001"]

def test_other_requests_look_as_before():
    assert Window(ASK).has("1. Allow once") and Window((*ASK, False)).has("1. Allow once")

def asked(world):
    sent = []
    made = tui.TuiConsole(world.bus, world.gateway, world.bus._log, post=lambda *event: sent.append(event))
    made._publish()
    return named(sent, "asks")[-1][0]

def test_all_files_of_one_question_make_one_window(ask):
    world = ask([READ_A, READ_B])
    assert asked(world) == [("act_001", "lead_1", "fs.read", "task_1", f'["{A}", "{B}"]', True)]

def test_other_requests_keep_their_own_window(make_world):
    world = make_world(agents={"coder_1": (Role.CODER, [[act("fs.delete", path=A), act("fs.delete", path=B)]])})
    drive(world, "coder_1")
    assert [item[0] for item in asked(world)] == ["act_001", "act_002"] and [item[5] for item in asked(world)] == [False, False]

@pytest.mark.parametrize("asks, told", [(["fs.read"], True), ([], False)])
def test_the_plain_console_says_how_far_the_answer_goes(make_world, asks, told):
    policy = lead_policy(actions=["msg.send", "task.report", "fs.read", "fs.write", "fs.delete"], fs_write=["workspace/**"], needs_approval=[*asks, "fs.delete"])
    world = make_world(policy, agents={"lead_1": (Role.LEAD, [[READ_A if told else act("fs.delete", path=A)]])})
    drive(world, "lead_1")
    out = io.StringIO()
    Console(world.bus, world.gateway, world.bus._log, out).handle("approve")
    assert "next: approve act_001 or deny act_001" in out.getvalue() and ("covers every file it reads until it answers you" in out.getvalue()) is told

# ---------- bật bằng lệnh ----------

NEW = "asks you before it reads files"

@pytest.fixture
def app(folder, docker, monkeypatch):
    fill(folder, "src/a.py", "tests/test_a.py")
    init.create(init.propose(folder, BOTH))
    monkeypatch.chdir(folder)
    return folder

def lead_asks(folder):
    return "fs.read" in load_policy(folder / "harness.policy.yaml").roles[Role.LEAD].needs_approval

def run(command, answer=True):
    return launch.main([command], ask=lambda: answer)

def set_lead(folder, **new):
    path = folder / "harness.policy.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["roles"]["lead"].update(new)
    path.write_text(yaml.safe_dump(data), encoding="utf-8")

@pytest.fixture
def tested(app):
    """Dự án đã bật test từ trước 3.116."""
    assert run("setup-tests") == 0
    set_lead(app, needs_approval=[])
    return app

def test_a_new_project_reads_freely_until_tests_are_on(app, capsys):
    assert not lead_asks(app)
    assert run("setup-tests") == 0
    assert lead_asks(app) and NEW in capsys.readouterr().out

def test_setting_up_tests_changes_nothing_else_of_the_lead(app):
    before = yaml.safe_load((app / "harness.policy.yaml").read_text(encoding="utf-8"))
    run("setup-tests")
    after = yaml.safe_load((app / "harness.policy.yaml").read_text(encoding="utf-8"))
    assert after["roles"]["lead"].pop("needs_approval") == ["fs.read"] and after == before

def test_a_team_without_a_lead_has_nobody_to_ask():
    assert setup_tests.ask_to_read({"roles": {"coder": {"actions": ["fs.read"]}}}) is False

def test_a_session_tells_each_agent_what_its_role_must_ask_for(app, monkeypatch):
    run("setup-tests")
    seen = {}
    monkeypatch.setattr(main_module, "build_adapter", lambda spec, **options: seen.update({spec.agent_id: sorted(options["asks"])}) or MockAgent([]))
    monkeypatch.setattr(sys, "stdin", io.StringIO("quit\n"))
    assert launch.main(["--no-tui"]) == 0
    assert seen["lead_1"] == ["fs.read"] and seen["coder_1"] == ["fs.delete"]

def test_a_refused_setup_leaves_the_lead_as_it_was(app):
    assert run("setup-tests", False) == 1 and not lead_asks(app)

def test_setting_up_tests_again_respects_what_the_owner_chose(tested, capsys):
    capsys.readouterr()
    assert run("setup-tests") == 0 and not lead_asks(tested) and NEW not in capsys.readouterr().out

def test_an_older_project_gets_it_with_update_rules(tested, capsys):
    capsys.readouterr()
    assert run("update-rules") == 0
    assert lead_asks(tested) and NEW in capsys.readouterr().out and "harness.policy.yaml" in backups(tested)
    assert run("update-rules", None) == 0

def test_an_older_project_may_say_no(tested):
    assert run("update-rules", False) == 1 and not lead_asks(tested)

def test_other_settings_of_the_lead_stay(tested):
    set_lead(tested, actions=["msg.send", "task.report", "fs.read", "fs.write", "fs.edit", "fs.delete"], fs_write=["src/**"], needs_approval=["fs.delete"])
    run("update-rules")
    assert load_policy(tested / "harness.policy.yaml").roles[Role.LEAD].needs_approval == {"fs.delete", "fs.read"}

@pytest.mark.parametrize("change", ["no tests", "no reading", "no verifier", "shared"])
def test_update_rules_offers_it_only_where_it_makes_sense(tested, change):
    policy = tested / "harness.policy.yaml"
    if change == "no tests":
        (tested / "sandbox.yaml").unlink()
    elif change == "no reading":
        set_lead(tested, actions=["msg.send", "task.report"], fs_read=[])
    elif change == "no verifier":
        data = yaml.safe_load((tested / "harness.yaml").read_text(encoding="utf-8"))
        data["agents"] = [agent for agent in data["agents"] if agent["role"] != "verifier"]
        data["new_task"]["rules"] = "mine"
        (tested / "harness.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    else:
        elsewhere = tested.parent / "shared.yaml"
        policy.rename(elsewhere)
        policy.symlink_to(elsewhere)
    before = policy.read_bytes()
    assert launch.main(["update-rules"], ask=lambda: pytest.fail("asked")) == 0 and policy.read_bytes() == before
