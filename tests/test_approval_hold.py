from types import SimpleNamespace
import pytest
from harness.approvals import RequestState
from harness.bus import HUMAN_ID, Bus, BusError
from harness.gateway import Status, ToolResult
from harness.mock import MockAgent
from harness.policy_engine import Rule
from harness.roles import Role
from test_bus_approvals import FakeGateway, act, executed_result, pending_result, say
from test_bus_batch import BatchAgent
from test_console import FILE, act as console_act, fake_console, start, type_, world

# Agent có yêu cầu đang chờ duyệt thì chưa được gọi tiếp trong task đó: nếu không, nó báo cáo khi chưa có kết quả (vòng thật
# 2026-12-28: Coder và Verifier đều báo "chưa có kết quả test"). Lời của chủ dự án vẫn tới ngay. Console tự báo yêu cầu mới.

READ, DELETE = act("fs.read", path="a.py"), act("fs.delete", path="a.py")

@pytest.fixture
def team(log):
    """coder_1 nhận việc trong task_1; mặc định nó đọc một tệp rồi xin xóa một tệp (`act_001` chờ duyệt)."""
    def build(coder=None, lead=None, results=None, **kwargs):
        gateway = FakeGateway([executed_result(), pending_result()] if results is None else results)
        bus = Bus(log, gateway=gateway, **kwargs)
        coder = MockAgent([[READ, DELETE]]) if coder is None else coder
        lead = MockAgent([] if lead is None else lead)
        bus.register("coder_1", Role.CODER, coder)
        bus.register("lead_1", Role.LEAD, lead)
        bus.post_human("coder_1", "do it", "task_1")
        bus.run()
        return SimpleNamespace(bus=bus, gateway=gateway, coder=coder, lead=lead)
    return build

def bodies(agent):
    return [message.body for message, _ in agent.received]

def answered(agent):
    """Id của các action mà agent đã nhận kết quả, theo thứ tự nhận."""
    return [name for body in bodies(agent) for name in ("gw_ok", "act_001", "act_002") if f'"{name}"' in body]

# ---------- giữ tin ----------

def test_an_agent_is_not_called_with_other_results_while_it_waits(team):
    t = team()
    assert bodies(t.coder) == ["do it"] and (t.bus.pending, t.bus.held) == (0, 1)
    assert t.bus.task_state("task_1") == "waiting_approval"

def test_a_message_of_another_agent_waits_too(team):
    t = team(lead=[[say("coder_1", body="hurry")]])
    t.bus.post_human("lead_1", "go", "task_1")
    t.bus.run()
    assert bodies(t.coder) == ["do it"] and t.bus.held == 2

def test_the_owner_still_reaches_a_waiting_agent_at_once(team):
    t = team()
    t.bus.post_human("coder_1", "why?", "task_1")
    t.bus.run()
    assert bodies(t.coder) == ["do it", "why?"] and t.bus.held == 1

def test_other_agents_of_the_task_keep_working(team):
    t = team(coder=MockAgent([[say("lead_1"), DELETE]]), results=[pending_result()])
    assert bodies(t.lead) == ["hi"]

def test_the_agent_keeps_working_on_another_task(team):
    t = team(coder=MockAgent([[READ, DELETE], [READ]]))
    t.bus.post_human("coder_1", "other", "task_2")
    t.bus.run()
    assert [message.task_id for message, _ in t.coder.received] == ["task_1", "task_2", "task_2"]

def test_an_agent_without_a_request_is_not_held(team):
    t = team(results=[executed_result(), executed_result()])
    assert answered(t.coder) == ["gw_ok", "gw_ok"] and t.bus.held == 0

# ---------- thả tin ----------

def expire(t):
    t.gateway.states["act_001"] = RequestState.EXPIRED

ANSWERS = [
    pytest.param(lambda t: t.bus.approve("act_001", HUMAN_ID), id="approve"),
    pytest.param(lambda t: t.bus.approve_rest("act_001", HUMAN_ID), id="approve-rest"),
    pytest.param(lambda t: t.bus.deny("act_001", HUMAN_ID), id="deny"),
    pytest.param(expire, id="expire"),
]

@pytest.mark.parametrize("answer", ANSWERS)
def test_an_answer_delivers_everything_in_order(team, answer):
    t = team()
    answer(t)
    t.bus.run()
    assert answered(t.coder) == ["gw_ok", "act_001"] and t.bus.held == 0

@pytest.mark.parametrize("answer", ANSWERS)
def test_the_kept_results_and_the_answer_are_one_call(team, answer):
    t = team(coder=BatchAgent([[READ, DELETE]]))
    answer(t)
    t.bus.run()
    assert [len(batch) for batch in t.coder.batches] == [1, 2]

def test_a_request_that_is_gone_without_an_answer_does_not_keep_the_messages(team):
    t = team()
    t.gateway.states["act_001"] = RequestState.CANCELLED
    t.bus.run()
    assert answered(t.coder) == ["gw_ok"] and t.bus.held == 0

def test_the_agent_waits_for_the_last_of_several_requests(team):
    t = team(coder=MockAgent([[DELETE, DELETE]]), results=[pending_result(), pending_result("act_002")])
    t.bus.approve("act_002", HUMAN_ID)
    t.bus.run()
    assert answered(t.coder) == [] and t.bus.held == 1
    t.bus.approve("act_001", HUMAN_ID)
    t.bus.run()
    assert answered(t.coder) == ["act_002", "act_001"]

def test_deny_and_pause_keeps_the_messages_until_the_agent_resumes(team):
    t = team()
    t.bus.deny_and_pause("act_001", HUMAN_ID)
    t.bus.run()
    assert answered(t.coder) == []
    t.bus.resume("coder_1")
    t.bus.run()
    assert answered(t.coder) == ["gw_ok", "act_001"]

def test_resuming_an_agent_does_not_end_the_wait(team):
    t = team()
    t.bus.pause("coder_1")
    t.bus.resume("coder_1")
    t.bus.run()
    assert bodies(t.coder) == ["do it"] and t.bus.held == 1

def test_an_approval_that_fails_keeps_waiting(team):
    t = team()
    t.bus.pause("coder_1")
    with pytest.raises(BusError):
        t.bus.approve("act_001", HUMAN_ID)
    t.bus.resume("coder_1")
    t.bus.run()
    assert bodies(t.coder) == ["do it"] and t.bus.pending_approvals() == ["act_001"]

@pytest.mark.parametrize("stop", [lambda bus: bus.kill("coder_1"), lambda bus: bus.kill_task("task_1")], ids=["agent", "task"])
def test_a_kill_drops_what_was_kept(team, stop):
    t = team()
    stop(t.bus)
    t.bus.run()
    assert (t.bus.pending, t.bus.held) == (0, 0) and bodies(t.coder) == ["do it"]
    assert t.bus.take_new_approvals() == []

# ---------- báo yêu cầu mới ----------

def test_a_new_request_is_handed_out_once(team):
    t = team()
    assert t.bus.take_new_approvals() == ["act_001"]
    assert t.bus.take_new_approvals() == []

def test_new_requests_come_in_the_order_they_were_made(team):
    t = team(coder=MockAgent([[DELETE, DELETE]]), results=[pending_result("act_002"), pending_result()])
    assert t.bus.take_new_approvals() == ["act_002", "act_001"]

@pytest.mark.parametrize("answer", ANSWERS)
def test_a_request_that_was_answered_before_it_was_shown_is_not_new(team, answer):
    t = team()
    answer(t)
    assert t.bus.take_new_approvals() == []

def test_the_console_announces_a_request_with_its_arguments_and_what_to_type(world):
    w = world(coder=[[console_act("fs.delete", path=FILE)]])
    w.bus.post_human("coder_1", "go", "task_1")
    for _ in range(3):
        w.console._step()
    (name,) = w.bus.pending_approvals()
    shown = w.gateway.request(name).args_hash[:16]
    assert w.out.getvalue() == (
        f'approval needed: {name} agent=coder_1 task=task_1 action=fs.delete hash={shown} args={{"path": "{FILE}"}}\n'
        f"next: approve {name} or deny {name}\n"
    )

def test_the_announced_command_runs_the_action_and_wakes_the_agent_once(world):
    w = world(coder=[[console_act("fs.read", path=FILE), console_act("fs.delete", path=FILE)]])
    start(w)
    (name,) = w.bus.pending_approvals()
    assert len(w.coder.received) == 1
    assert type_(w, f"approve {name}") == f"ok approve {name} status=executed\n"
    w.bus.run()
    assert not (w.root / FILE).exists() and len(w.coder.received) == 3

def test_a_request_the_gateway_no_longer_knows_is_not_announced(monkeypatch):
    bus, out, console = fake_console()
    monkeypatch.setattr(bus, "take_new_approvals", lambda: ["act_001"])
    console._step()
    assert out.getvalue() == ""

def test_the_announcement_escapes_what_the_agent_controls(monkeypatch):
    bus, out, console = fake_console()
    request = SimpleNamespace(agent_id="a\x1b", task_id="t\x1b", action="fs.delete", args_hash="0" * 64, args={"path": "p\x1b\nok"})
    monkeypatch.setattr(bus, "take_new_approvals", lambda: ["act\x1b"])
    monkeypatch.setattr(console._gateway, "request", lambda action_id: request)
    console._step()
    text = out.getvalue()
    assert "\x1b" not in text and text.count("\n") == 2
    assert text.endswith("next: approve act\\x1b or deny act\\x1b\n")
