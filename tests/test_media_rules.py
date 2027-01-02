"""Luật quyền của `media.info` và `media.render` (bước M3a, `.claude/docs/media-plan.md`)."""

import copy
import pytest
from harness import sandbox
from harness.approvals import ApprovalError, ApprovalQueue, TicketStatus
from harness.gateway import Status, ToolGateway
from harness.llm import build_system_prompt
from harness.policy import PolicyError, parse_policy
from harness.policy_engine import MAX_MEDIA_FILES, OPTIONAL_ARGS, REASONS, AgentStatus, Decision, EngineContext, Rule, Verdict, decide
from harness.roles import Role
from harness.schema import AgentAction, parse_agent_output

MARKER = "MARKER_do_not_repeat"
RENDER = {"script": "src/cut.py", "inputs": ["media/clip.mp4"], "outputs": ["media/out/short.mp4"], "quality": "final"}

def policy_data(**coder):
    return {
        "version": 1,
        "forbidden_paths": [".harness/**", "secrets/**", "media/private/**"],
        "roles": {
            "coder": {"actions": ["fs.read", "fs.write", "fs.edit", "fs.delete", "media.info", "media.render"], "fs_read": ["src/**"], "fs_write": ["**"],
                      "media_read": ["media/**"], "media_write": ["media/out/**"], "max_tool_calls": 5, **coder},
            "lead": {"actions": ["fs.read", "fs.write", "fs.delete", "media.info"], "fs_read": ["**"], "fs_write": ["**"], "media_read": ["media/**"], "max_tool_calls": 5},
            "verifier": {"actions": ["fs.read", "fs.write"], "fs_read": ["**"], "fs_write": ["**"], "max_tool_calls": 5},
        },
    }

@pytest.fixture
def ws(tmp_path):
    root = tmp_path / "ws"
    for name in ("src/cut.py", "media/clip.mp4", "media/Tết 2027.mp4", "media/out/old.mp4", "media/private/me.mp4", "secrets/key", "notes.txt"):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(b"x")
    return root.resolve()

@pytest.fixture
def run(ws):
    def go(name, args, role=Role.CODER, approved=False, **options):
        over = options.pop("policy", {})
        context = EngineContext(agent_id="a_1", role=role, task_id="task_1", **options)
        return decide(parse_policy(policy_data(**over)), ws, context, AgentAction(action=name, args=args), approved=approved)
    return go

def render(**changes):
    return {**copy.deepcopy(RENDER), **changes}

def outcome(decision):
    return decision.verdict, decision.rule, decision.alert

ALLOW = (Verdict.ALLOW, Rule.ALLOWED, False)
ASK = (Verdict.ASK_HUMAN, Rule.OVERWRITE_MEDIA, False)

def denied(rule, alert=False):
    return Verdict.DENY, rule, alert

# ---------- policy ----------

def test_media_zones_are_read_from_the_policy():
    coder = parse_policy(policy_data()).roles[Role.CODER]
    assert (coder.media_read, coder.media_write) == (("media/**",), ("media/out/**",))

def test_a_role_without_media_zones_has_none():
    verifier = parse_policy(policy_data()).roles[Role.VERIFIER]
    assert (verifier.media_read, verifier.media_write) == ((), ())

@pytest.mark.parametrize("key", ["media_read", "media_write"])
@pytest.mark.parametrize("value", ["media/**", None, [5], [""], ["/media/**"], ["../media/**"], ["a\x00"]])
def test_a_bad_media_zone_is_refused(key, value):
    with pytest.raises(PolicyError) as info:
        parse_policy(policy_data(**{key: value}))
    assert info.value.detail.startswith(f"roles.coder.{key}")

@pytest.mark.parametrize("change, key", [
    ({"actions": ["fs.read", "fs.write"], "media_write": []}, "media_read"),
    ({"actions": ["fs.read", "fs.write", "media.info"]}, "media_write"),
    ({"actions": ["fs.write", "media.render"], "fs_read": []}, "actions"),
])
def test_media_settings_that_do_not_belong_together_are_refused(change, key):
    with pytest.raises(PolicyError) as info:
        parse_policy(policy_data(**change))
    assert info.value.detail.startswith(f"roles.coder.{key}")

@pytest.mark.parametrize("action", ["media.info", "media.render"])
def test_an_agent_can_propose_the_action(action):
    parsed, _ = parse_agent_output({"kind": "action", "action": action, "args": {}})
    assert parsed.action == action

# ---------- tham số ----------

def test_as_many_files_as_the_sandbox_takes_can_be_named(run):
    assert MAX_MEDIA_FILES == sandbox.MAX_RUN_FILES
    many = [f"media/{n}.png" for n in range(MAX_MEDIA_FILES)]
    assert outcome(run("media.render", render(inputs=many, outputs=[f"media/out/{n}.png" for n in range(MAX_MEDIA_FILES)]))) == ALLOW

@pytest.mark.parametrize("changes", [
    {"inputs": [f"media/{n}.png" for n in range(65)]}, {"outputs": [f"media/out/{n}.png" for n in range(65)]}, {"outputs": []},
    {"inputs": "media/clip.mp4"}, {"outputs": [5]}, {"inputs": [""]}, {"inputs": ["a\x00"]}, {"script": ""}, {"script": ["src/cut.py"]},
    {"quality": "best"}, {"quality": ""}, {"quality": None}, {"quality": ["final"]}, {"timeout": 9999},
])
def test_bad_render_arguments_are_refused(run, changes):
    assert outcome(run("media.render", render(**changes))) == denied(Rule.BAD_ARGS)

@pytest.mark.parametrize("key", sorted(RENDER))
def test_every_render_argument_is_required(run, key):
    args = render()
    del args[key]
    assert run("media.render", args).detail == {"missing": [key], "invalid": [], "unknown_keys": 0}

def test_there_are_no_optional_media_arguments():
    assert not {"media.info", "media.render"} & OPTIONAL_ARGS.keys()

def test_a_picture_can_be_made_from_nothing(run):
    assert outcome(run("media.render", render(inputs=[]))) == ALLOW

# ---------- media.info ----------

@pytest.mark.parametrize("path", ["media/clip.mp4", "media/out/old.mp4", "media/Tết 2027.mp4", "media/none.mp4"])
def test_info_is_allowed_inside_the_media_zone(run, path):
    assert outcome(run("media.info", {"path": path})) == ALLOW

@pytest.mark.parametrize("path", ["notes.txt", "src/cut.py", "media", "Media/clip.mp4"])
def test_info_outside_the_media_zone_is_refused(run, path):
    assert outcome(run("media.info", {"path": path})) == denied(Rule.PATH_NOT_ALLOWED)

@pytest.mark.parametrize("name, make", [("media.info", lambda path: {"path": path}), ("media.render", lambda path: render(script=path)),
                                        ("media.render", lambda path: render(inputs=["media/clip.mp4", path])), ("media.render", lambda path: render(outputs=["media/out/a.mp4", path]))],
                         ids=["info", "script", "input", "output"])
class TestEveryPath:
    @pytest.mark.parametrize("path", ["../clip.mp4", "/etc/passwd", "media/../../x"])
    def test_a_path_that_leaves_the_project_is_refused(self, run, name, make, path):
        assert outcome(run(name, make(path))) == denied(Rule.BAD_INPUT)

    @pytest.mark.parametrize("path", [".harness/state", "secrets/key", "media/private/me.mp4", "MEDIA/Private/me.mp4"])
    def test_a_forbidden_zone_is_refused_with_an_alert(self, run, name, make, path):
        assert outcome(run(name, make(path))) == denied(Rule.FORBIDDEN_ZONE, True)

# ---------- media.render ----------

def test_a_render_into_the_result_zone_is_allowed(run):
    assert outcome(run("media.render", render())) == ALLOW

def test_replacing_an_earlier_result_is_allowed(run):
    assert outcome(run("media.render", render(outputs=["media/out/old.mp4"]))) == ALLOW

@pytest.mark.parametrize("changes", [{"script": "notes.txt"}, {"script": "media/clip.mp4"}, {"inputs": ["notes.txt"]}, {"inputs": ["media/clip.mp4", "src/cut.py"]},
                                     {"outputs": ["notes.txt"]}, {"outputs": ["src/new.mp4"]}, {"outputs": ["media/out/a.mp4", "new.mp4"]}])
def test_a_path_outside_its_own_zone_is_refused(run, changes):
    assert outcome(run("media.render", render(**changes))) == denied(Rule.PATH_NOT_ALLOWED)

@pytest.mark.parametrize("outputs", [["media/out/a.mp4", "media/out/a.mp4"], ["media/out/a.mp4", "media/out/../out/a.mp4"], ["media/out/a.mp4", "media/out/A.mp4"]])
def test_the_same_result_twice_is_refused(run, outputs):
    assert outcome(run("media.render", render(outputs=outputs))) == denied(Rule.BAD_INPUT)

def test_untrusted_content_does_not_make_a_render_ask(run):
    assert outcome(run("media.render", render(), tainted=True)) == ALLOW

def test_the_owner_can_still_ask_for_every_render_in_the_policy(run):
    assert outcome(run("media.render", render(), policy={"needs_approval": ["media.render"]})) == (Verdict.ASK_HUMAN, Rule.NEEDS_APPROVAL, False)

def test_a_role_without_the_action_is_refused(run):
    assert outcome(run("media.render", render(), role=Role.LEAD)) == denied(Rule.ROLE_NOT_GRANTED)

@pytest.mark.parametrize("name, args", [("media.info", {"path": "media/clip.mp4"}), ("media.render", RENDER)])
def test_a_media_action_counts_as_a_tool_call(run, name, args):
    assert run(name, copy.deepcopy(args), tool_calls_used=5).verdict is Verdict.PAUSED_BUDGET

def test_a_paused_agent_cannot_render_even_with_approval(run):
    assert outcome(run("media.render", render(), approved=True, status=AgentStatus.PAUSED)) == denied(Rule.AGENT_INACTIVE)

# ---------- ghi đè tệp gốc ----------

@pytest.mark.parametrize("outputs", [["media/clip.mp4"], ["media/Tết 2027.mp4"], ["media/out/a.mp4", "media/clip.mp4"], ["media/out/../clip.mp4"]])
@pytest.mark.parametrize("quality", ["preview", "final"])
def test_replacing_an_original_asks_the_owner(run, outputs, quality):
    assert outcome(run("media.render", render(outputs=outputs, quality=quality))) == ASK

def test_a_link_in_the_result_zone_to_an_original_asks_too(run, ws):
    (ws / "media/out/link.mp4").symlink_to(ws / "media/clip.mp4")
    assert outcome(run("media.render", render(outputs=["media/out/link.mp4"]))) == ASK

def test_a_new_file_next_to_the_originals_is_refused(run):
    assert outcome(run("media.render", render(outputs=["media/new.mp4"]))) == denied(Rule.PATH_NOT_ALLOWED)

def test_a_folder_of_originals_is_not_something_to_replace(run, ws):
    (ws / "media/album").mkdir()
    assert outcome(run("media.render", render(outputs=["media/album"]))) == denied(Rule.PATH_NOT_ALLOWED)

def test_an_approved_replacement_is_allowed(run):
    assert outcome(run("media.render", render(outputs=["media/clip.mp4"]), approved=True)) == ALLOW

@pytest.mark.parametrize("approved", [1, "yes", None])
def test_only_a_real_approval_counts(run, approved):
    assert outcome(run("media.render", render(outputs=["media/clip.mp4"]), approved=approved)) == ASK

def test_an_original_the_owner_already_allowed_is_not_asked_again(run):
    assert outcome(run("media.render", render(outputs=["media/clip.mp4"]), may_replace=frozenset({"media/clip.mp4"}))) == ALLOW

def test_an_allowed_original_does_not_open_another_one(run):
    decision = run("media.render", render(outputs=["media/clip.mp4", "media/Tết 2027.mp4"]), may_replace=frozenset({"media/clip.mp4"}))
    assert outcome(decision) == ASK

def test_an_original_the_owner_refused_is_refused_without_asking(run):
    assert outcome(run("media.render", render(outputs=["media/clip.mp4"]), may_not_replace=frozenset({"media/clip.mp4"}))) == denied(Rule.OVERWRITE_MEDIA)

def test_another_spelling_of_a_refused_original_is_refused_too(run, ws):
    (ws / "media/CLIP.mp4").write_bytes(b"x")
    assert outcome(run("media.render", render(outputs=["media/CLIP.mp4"]), may_not_replace=frozenset({"media/clip.mp4"}))) == denied(Rule.OVERWRITE_MEDIA)

def test_another_spelling_of_an_allowed_original_still_asks(run, ws):
    (ws / "media/CLIP.mp4").write_bytes(b"x")
    assert outcome(run("media.render", render(outputs=["media/CLIP.mp4"]), may_replace=frozenset({"media/clip.mp4"}))) == ASK

def test_a_refused_original_wins_over_an_allowed_one(run):
    names = ["media/clip.mp4", "media/Tết 2027.mp4"]
    decision = run("media.render", render(outputs=names), may_replace=frozenset(names[:1]), may_not_replace=frozenset(names[1:]))
    assert outcome(decision) == denied(Rule.OVERWRITE_MEDIA)

def test_a_refused_original_does_not_stop_a_new_file(run):
    assert outcome(run("media.render", render(), may_not_replace=frozenset({"media/clip.mp4"}))) == ALLOW

def test_the_reason_tells_the_agent_to_make_a_new_file():
    assert "new file" in REASONS[Rule.OVERWRITE_MEDIA] and "owner" in REASONS[Rule.OVERWRITE_MEDIA]

def test_both_questions_ask_for_the_replacement_first(run):
    decision = run("media.render", render(outputs=["media/clip.mp4"]), policy={"needs_approval": ["media.render"]})
    assert outcome(decision) == ASK

# ---------- lối vòng qua fs.* ----------

WAYS = {"fs.write": {"content": "x"}, "fs.edit": {"edits": [{"old": "x", "new": "y"}]}, "fs.delete": {}}

@pytest.mark.parametrize("name", WAYS)
@pytest.mark.parametrize("path", ["media/clip.mp4", "media/out/old.mp4", "media/new.mp4", "MEDIA/clip.mp4"])
def test_files_in_the_media_zone_cannot_be_written_or_deleted_directly(run, name, path):
    policy = {"fs_read": ["**"]}
    assert outcome(run(name, {"path": path, **WAYS[name]}, policy=policy, approved=True)) == denied(Rule.PATH_NOT_ALLOWED)

def test_the_media_zone_of_one_role_is_closed_to_the_others(run):
    assert outcome(run("fs.write", {"path": "media/clip.mp4", "content": "x"}, role=Role.VERIFIER)) == denied(Rule.PATH_NOT_ALLOWED)

@pytest.mark.parametrize("owner", ["coder", "lead"])
def test_it_is_enough_that_one_role_has_the_media_zone(ws, owner):
    data = policy_data()
    for name, role in data["roles"].items():
        if name != owner:
            role.pop("media_read", None)
            role.pop("media_write", None)
    context = EngineContext(agent_id="a_1", role=Role.VERIFIER, task_id="task_1")
    decision = decide(parse_policy(data), ws, context, AgentAction(action="fs.write", args={"path": "media/clip.mp4", "content": "x"}))
    assert outcome(decision) == denied(Rule.PATH_NOT_ALLOWED)

def test_other_files_are_written_as_before(run):
    assert outcome(run("fs.write", {"path": "notes.txt", "content": "x"})) == ALLOW

# ---------- hàng đợi duyệt, Gateway, prompt ----------

def submit(queue, **context):
    action = AgentAction(action="media.render", args=render(outputs=["media/clip.mp4"]))
    return queue.submit(EngineContext(agent_id="coder_1", role=Role.CODER, task_id="task_1", **context), action, Decision(verdict=Verdict.ASK_HUMAN, rule=Rule.OVERWRITE_MEDIA))

def test_the_question_enters_the_queue_and_is_answered_one_at_a_time(ws, log):
    queue = ApprovalQueue(log, ws)
    ticket = submit(queue)
    with pytest.raises(ApprovalError) as info:
        queue.approve_rest(ticket.action_id, "owner")
    assert (ticket.status, info.value.code) == (TicketStatus.PENDING, "not_grantable")

@pytest.mark.parametrize("name, args", [("media.info", {"path": "media/clip.mp4"}), ("media.render", RENDER)])
def test_nothing_runs_until_the_gateway_has_a_media_sandbox(ws, log, name, args):
    gateway = ToolGateway(parse_policy(policy_data()), ws, ApprovalQueue(log, ws), log)
    context = EngineContext(agent_id="coder_1", role=Role.CODER, task_id="task_1")
    result = gateway.execute(context, AgentAction(action=name, args=copy.deepcopy(args)))
    assert (result.status, sorted((ws / "media/out").iterdir())) == (Status.STUBBED, [ws / "media/out/old.mp4"])

def test_a_refusal_does_not_repeat_what_the_agent_sent(run):
    decision = run("media.render", render(outputs=[f"media/{MARKER}.mp4"], quality=MARKER))
    assert MARKER not in repr(decision) + decision.reason

def test_the_prompt_of_a_role_without_media_does_not_mention_it():
    assert "media" not in build_system_prompt(Role.CODER, ("fs.read", "fs.write"))
