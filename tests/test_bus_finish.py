import pytest
from harness.bus import Bus, BusError
from harness.mock import MockAgent
from harness.roles import Role
from harness.schema import MAX_BODY_CHARS
from test_threat_model import act, by_body, drive, make_policy, make_world, results, say

# Bước 4A: Lead kết thúc task bằng `task.report`; chỉ chủ dự án mở lại hoặc đóng hẳn.

DRAFTS = {"drafts": True}

def finish(body="all done"):
    return act("task.report", body=body)

def data(events, type_):
    return [entry["data"] for entry in events(type_)]

@pytest.fixture
def reported(make_world):
    """Coder sửa a.py trong nháp, báo Lead, Lead kết thúc."""
    world = make_world(gateway_opts=DRAFTS, agents={
        "coder_1": (Role.CODER, by_body({"go": [act("fs.write", path="workspace/src/a.py", content="new-a"), say("lead_1", body="ready")]})),
        "lead_1": (Role.LEAD, by_body({"ready": [finish()], "again": [say("coder_1", body="more")]})),
    })
    drive(world, "coder_1")
    return world

# ---------- kết thúc ----------

def test_a_lead_report_ends_the_task(reported, events):
    assert reported.bus.task_state("task_1") == "awaiting_merge"
    (entry,) = data(events, "task_reported")
    assert entry.pop("action_id")
    assert entry == {"task_id": "task_1", "agent": "lead_1", "body": "all done", "dropped": 0}

def test_the_lead_is_not_called_again_for_its_own_report(reported):
    assert [m.body for m, _ in reported.agents["lead_1"].received] == ["ready"]
    assert reported.bus.pending == reported.bus.held == 0

def test_reports_are_handed_out_once(reported):
    assert reported.bus.take_reports() == [("task_1", "lead_1", "all done", 0)]
    assert reported.bus.take_reports() == []

@pytest.mark.parametrize("agent_id, role", [("coder_1", Role.CODER), ("reader_1", Role.DOC_READER), ("verifier_1", Role.VERIFIER)])
def test_only_a_lead_ends_a_task(make_world, agent_id, role, events):
    policy = make_policy()
    policy["roles"]["verifier"] = {"actions": ["task.report"], "max_tool_calls": 10}
    world = make_world(policy, agents={agent_id: (role, by_body({"go": [finish()]}))})
    drive(world, agent_id)
    assert world.bus.task_state("task_1") == "running"
    assert data(events, "task_reported") == [] and world.bus.take_reports() == []
    assert [r["status"] for r in results(world.agents[agent_id])] == ["recorded"]

def test_a_lead_without_the_permission_does_not_end_the_task(make_world, events):
    policy = make_policy()
    policy["roles"]["lead"]["actions"] = ["msg.send"]
    world = make_world(policy, agents={"lead_1": (Role.LEAD, by_body({"go": [finish()]}))})
    drive(world, "lead_1")
    assert world.bus.task_state("task_1") == "running" and data(events, "task_reported") == []
    assert [r["status"] for r in results(world.agents["lead_1"])] == ["denied"]

def test_a_report_ends_only_its_own_task(make_world):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [finish()]}))})
    drive(world, "lead_1", task_id="task_1")
    drive(world, "lead_1", body="hello", task_id="task_2")
    assert (world.bus.task_state("task_1"), world.bus.task_state("task_2")) == ("awaiting_merge", "running")

def test_the_longest_report_is_kept_whole(make_world):
    body = "x" * MAX_BODY_CHARS
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [finish(body)]}))})
    drive(world, "lead_1")
    assert world.bus.take_reports() == [("task_1", "lead_1", body, 0)]

def test_a_report_the_log_cannot_hold_does_not_end_the_task(make_world, alerts, log):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [finish("MARKER\ud800")]}))})
    drive(world, "lead_1")
    assert world.bus.task_state("task_1") == "running" and world.bus.take_reports() == []
    assert len(alerts("unloggable_output")) == 1

# ---------- tin và output còn dở ----------

def test_undelivered_messages_of_the_task_are_dropped(make_world, events):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [say("coder_1", body="a"), say("reader_1", body="b"), finish()]}))})
    world.bus.post_human("reader_1", "other", "task_2")
    drive(world, "lead_1")
    assert data(events, "task_reported")[0]["dropped"] == 2
    assert world.agents["coder_1"].received == []
    assert [m.body for m, _ in world.agents["reader_1"].received] == ["other"]

def test_messages_held_by_a_paused_agent_are_dropped_too(make_world, events):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [say("coder_1", body="a"), say("reader_1", body="b")], "end": [finish()]}))})
    world.bus.pause("coder_1")
    drive(world, "lead_1")
    assert world.bus.held == 1
    drive(world, "lead_1", body="end")
    assert data(events, "task_reported")[0]["dropped"] == 1 and world.bus.held == 0

def test_outputs_after_the_report_are_dropped(make_world, alerts):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [finish(), say("coder_1"), finish("second")]}))})
    drive(world, "lead_1")
    assert world.agents["coder_1"].received == []
    assert world.bus.take_reports() == [("task_1", "lead_1", "all done", 0)]
    (alert,) = alerts("output_after_report")
    assert (alert["agent"], alert["task_id"], alert["count"]) == ("lead_1", "task_1", 2)

def test_a_report_as_the_last_output_raises_no_alert(reported, alerts):
    assert alerts("output_after_report") == []

def test_an_owner_message_of_another_task_is_neither_dropped_nor_in_the_way(make_world, events):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [finish()]}))})
    world.bus.pause("reader_1")
    drive(world, "reader_1", body="other", task_id="task_2")
    drive(world, "lead_1")
    assert world.bus.task_state("task_1") == "awaiting_merge" and world.bus.held == 1
    assert data(events, "task_reported")[0]["dropped"] == 0

# ---------- từ chối kết thúc ----------

def test_a_task_with_a_waiting_approval_cannot_be_ended(make_world, alerts, events):
    world = make_world(agents={
        "coder_1": (Role.CODER, by_body({"go": [act("fs.read", path="workspace/src/b.py"), act("fs.delete", path="workspace/src/b.py"), say("lead_1", body="ready")]})),
        "lead_1": (Role.LEAD, by_body({"ready": [finish()]})),
    })
    drive(world, "coder_1")
    assert world.bus.task_state("task_1") == "waiting_approval" and data(events, "task_reported") == []
    assert [(r["status"], r["error"]) for r in results(world.agents["lead_1"])] == [("denied", "approval_waiting")]
    assert [(a["agent"], a["task_id"], a["code"]) for a in alerts("finish_refused")] == [("lead_1", "task_1", "approval_waiting")]

def test_an_approval_waiting_in_another_task_does_not_matter(make_world):
    world = make_world(agents={
        "coder_1": (Role.CODER, by_body({"go": [act("fs.delete", path="workspace/src/b.py")]})),
        "lead_1": (Role.LEAD, by_body({"go": [finish()]})),
    })
    drive(world, "coder_1", task_id="task_2")
    drive(world, "lead_1")
    assert world.bus.task_state("task_1") == "awaiting_merge" and len(world.bus.pending_approvals()) == 1

@pytest.mark.parametrize("paused", [False, True])
def test_an_undelivered_owner_message_blocks_the_end(make_world, alerts, paused):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [finish()]}))})
    if paused:
        world.bus.pause("coder_1")
        drive(world, "coder_1", body="wait")
    world.bus.post_human("lead_1", "go", "task_1")
    if not paused:
        world.bus.post_human("coder_1", "wait", "task_1")
    world.bus.run()
    assert world.bus.task_state("task_1") == "running"
    assert [r["error"] for r in results(world.agents["lead_1"])] == ["owner_message_waiting"]
    assert [a["code"] for a in alerts("finish_refused")] == ["owner_message_waiting"]

def test_a_request_that_expires_during_the_last_turn_cannot_wake_the_ended_task(make_world, events):
    now = [1000.0]
    def lead(message, context):
        now[0] += 10_000
        return [finish()]
    world = make_world(clock=lambda: now[0], agents={
        "coder_1": (Role.CODER, by_body({"go": [act("fs.read", path="workspace/src/b.py"), act("fs.delete", path="workspace/src/b.py"), say("lead_1", body="ready")]})),
        "lead_1": (Role.LEAD, lead),
    })
    drive(world, "coder_1")
    world.bus.run()
    assert world.bus.task_state("task_1") == "awaiting_merge"
    assert [m.body for m, _ in world.agents["coder_1"].received] == ["go"]
    assert data(events, "task_reported")[0]["dropped"] == 2

@pytest.mark.parametrize("reads", range(5))
def test_an_ended_task_stays_asleep_whenever_the_request_expires(make_world, reads):
    """Vé hết hạn sau đúng `reads` lần xem đồng hồ kể từ lượt cuối của Lead: từ chối kết thúc cũng được, đánh thức task đã kết thúc thì không."""
    left = [None]
    def clock():
        if left[0] is None:
            return 1000.0
        left[0] -= 1
        return 1000.0 if left[0] >= 0 else 11_000.0
    def lead(message, context):
        if message.body != "ready":
            return []
        left[0] = reads
        return [finish()]
    world = make_world(clock=clock, agents={
        "coder_1": (Role.CODER, by_body({"go": [act("fs.read", path="workspace/src/b.py"), act("fs.delete", path="workspace/src/b.py"), say("lead_1", body="ready")]})),
        "lead_1": (Role.LEAD, lead),
    })
    drive(world, "coder_1")
    for _ in range(6):  # đủ để đồng hồ qua hạn trong mọi trường hợp
        world.bus.step()
    ended = world.bus.task_state("task_1") == "awaiting_merge"
    assert ended == (len(world.agents["coder_1"].received) == 1)

# ---------- báo cáo phải qua duyệt ----------

@pytest.fixture
def asking(make_world):
    """Policy bắt duyệt chính `task.report`: Lead đã xin kết thúc, vé đang chờ."""
    policy = make_policy()
    policy["roles"]["lead"]["needs_approval"] = ["task.report"]
    policy["roles"]["coder"]["needs_approval"] = ["task.report"]
    world = make_world(policy, agents={
        "lead_1": (Role.LEAD, by_body({"go": [finish()]})), "coder_1": (Role.CODER, by_body({"report": [finish()]})),
    })
    drive(world, "lead_1")
    return world

def test_an_approved_report_ends_the_task(asking):
    assert asking.bus.task_state("task_1") == "waiting_approval"
    asking.bus.approve(asking.bus.pending_approvals()[0], "human")
    assert asking.bus.task_state("task_1") == "awaiting_merge" and asking.bus.pending == 0
    assert asking.bus.take_reports() == [("task_1", "lead_1", "all done", 0)]

def test_a_denied_report_does_not_end_the_task(asking):
    asking.bus.deny(asking.bus.pending_approvals()[0], "human")
    assert asking.bus.task_state("task_1") == "running" and asking.bus.take_reports() == []

def test_an_approved_report_is_still_refused_while_an_owner_message_waits(asking, alerts):
    asking.bus.post_human("coder_1", "wait", "task_1")
    asking.bus.approve(asking.bus.pending_approvals()[0], "human")
    assert asking.bus.task_state("task_1") == "running"
    assert [a["code"] for a in alerts("finish_refused")] == ["owner_message_waiting"]

def test_an_approved_report_of_another_role_ends_nothing(asking):
    drive(asking, "coder_1", body="report", task_id="task_2")
    (ticket,) = [a for a in asking.bus.pending_approvals() if asking.gateway.request(a).task_id == "task_2"]
    asking.bus.approve(ticket, "human")
    assert asking.bus.task_state("task_2") == "running" and asking.bus.take_reports() == []

def test_a_lead_message_send_action_ends_nothing(make_world):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [act("msg.send", to="coder_1", body="x")]}))})
    drive(world, "lead_1")
    assert world.bus.task_state("task_1") == "running"

# ---------- mở lại ----------

def test_an_owner_message_reopens_the_task(reported, events):
    drive(reported, "lead_1", body="again")
    assert reported.bus.task_state("task_1") == "running"
    assert [m.body for m, _ in reported.agents["coder_1"].received if m.from_ == "lead_1"] == ["more"]
    assert [c for c in data(events, "control") if c["command"] == "reopen_task"] == [{"command": "reopen_task", "task_id": "task_1"}]

def test_a_running_task_is_not_logged_as_reopened(make_world, events):
    world = make_world()
    drive(world, "coder_1")
    drive(world, "coder_1", body="next")
    assert [c for c in data(events, "control") if c["command"] == "reopen_task"] == []

def test_a_reopened_task_can_be_ended_again(reported):
    drive(reported, "lead_1", body="ready")
    assert reported.bus.task_state("task_1") == "awaiting_merge"
    assert len(reported.bus.take_reports()) == 2

def test_a_refused_owner_message_does_not_reopen(reported):
    with pytest.raises(BusError):
        reported.bus.post_human("nobody", "again", "task_1")
    assert reported.bus.task_state("task_1") == "awaiting_merge"

# ---------- đóng hẳn ----------

def test_applying_the_changes_closes_the_task(reported):
    digest = reported.gateway.changes("task_1").digest
    reported.bus.apply_changes("task_1", digest, "human")
    assert reported.bus.task_state("task_1") == "done"
    assert (reported.root / "workspace/src/a.py").read_text() == "new-a"

def test_discarding_the_draft_closes_the_task(reported):
    reported.bus.discard_draft("task_1", "human")
    assert reported.bus.task_state("task_1") == "done"

def test_a_failed_apply_leaves_the_task_waiting(reported):
    with pytest.raises(ValueError):
        reported.bus.apply_changes("task_1", "0" * 64, "human")
    assert reported.bus.task_state("task_1") == "awaiting_merge"

def test_applying_without_a_report_does_not_mark_the_task_done(make_world):
    world = make_world(gateway_opts=DRAFTS, agents={"coder_1": (Role.CODER, by_body({"go": [act("fs.write", path="workspace/src/a.py", content="n")]}))})
    drive(world, "coder_1")
    world.bus.apply_changes("task_1", world.gateway.changes("task_1").digest, "human")
    assert world.bus.task_state("task_1") == "running"

def test_an_owner_message_reopens_a_closed_task(reported, events):
    reported.bus.discard_draft("task_1", "human")
    drive(reported, "coder_1", body="hello")
    assert reported.bus.task_state("task_1") == "running"
    assert len([c for c in data(events, "control") if c["command"] == "reopen_task"]) == 1

def test_killing_an_ended_task_wins(reported):
    reported.bus.kill_task("task_1")
    assert reported.bus.task_state("task_1") == "killed"

# ---------- cùng các lý do dừng khác ----------

def test_an_ended_task_shows_as_ended_even_when_it_ran_out_of_hops(make_world, log):
    world = make_world(agents={"lead_1": (Role.LEAD, by_body({"go": [say("coder_1"), finish()]}))})
    bus = Bus(log, gateway=world.gateway, max_hop=0)
    for agent_id, agent in world.agents.items():
        bus.register(agent_id, {"lead_1": Role.LEAD, "coder_1": Role.CODER}.get(agent_id, Role.DOC_READER), agent)
    bus.post_human("lead_1", "go", "task_1")
    bus.run()
    assert bus.task_state("task_1") == "awaiting_merge" and bus.held == 0
    bus.post_human("coder_1", "hello", "task_1")
    assert bus.task_state("task_1") == "paused_budget"

def test_without_a_gateway_a_report_is_only_proposed(bus, events):
    bus.register("lead_1", Role.LEAD, MockAgent([[finish()]]))
    bus.post_human("lead_1", "go", "task_1")
    bus.run()
    assert bus.task_state("task_1") == "running" and len(data(events, "action_proposed")) == 1
