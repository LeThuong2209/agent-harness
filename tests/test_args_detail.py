import copy
import json
import pytest
from harness.bus import _result_body
from harness.gateway import Status, ToolResult
from harness.policy_engine import ARG_SCHEMAS, OPTIONAL_ARGS, Rule
from harness.schema import AgentAction
from test_bus_gateway import act
from test_console import start, world
from test_gateway import clock, ctx, gw, make, queue, read
from test_policy_engine import VALID_ARGS, policy, run, ws

# Sau 4E: agent bị `bad_args` phải biết khóa nào sai, và log phải giữ lại điều đó. Chỉ nêu tên khóa có trong schema.

MARKER = "s3cr3t-marker"
SHA = "a" * 64

def detail(missing=(), invalid=(), unknown=0):
    return {"missing": list(missing), "invalid": list(invalid), "unknown_keys": unknown}

# ---------- Policy Engine ----------

@pytest.mark.parametrize("action, args, expected", [
    ("shell.run", {}, detail(["command"])),
    ("shell.run", {"cmd": ["pytest"]}, detail(["command"], unknown=1)),
    ("shell.run", {"command": "pytest -q"}, detail(invalid=["command"])),
    ("shell.run", {"command": ["pytest"], "cwd": "x", "env": {}}, detail(unknown=2)),
    ("fs.write", {}, detail(["content", "path"])),
    ("fs.write", {"path": "", "content": 5}, detail(invalid=["content", "path"])),
    ("fs.write", {"path": "", "text": "x"}, detail(["content"], ["path"], 1)),
    ("fs.read", {"path": "workspace/a.py", "offset": -1}, detail(invalid=["offset"])),
    ("fs.read", {"offset": 1, "sha256": "x"}, detail(["path"], ["sha256"])),
    ("net.fetch", {"url": 5, "offset": True, "sha256": SHA}, detail(invalid=["offset", "url"])),
    ("fs.read", {"path": "workspace/a.py", 1: "x"}, detail(unknown=1)),
])
def test_the_detail_says_which_keys_are_wrong(run, action, args, expected):
    decision = run(action, args)
    assert (decision.rule, decision.detail) == (Rule.BAD_ARGS, expected)

@pytest.mark.parametrize("args", [None, [], "x", 5])
def test_args_that_are_not_an_object_miss_every_required_key(run, args):
    assert run("fs.write", args).detail == detail(["content", "path"])

@pytest.mark.parametrize("action", sorted(ARG_SCHEMAS))
def test_every_key_of_the_schema_can_be_named(run, action):
    required, optional = ARG_SCHEMAS[action], OPTIONAL_ARGS.get(action, {})
    assert run(action, {}).detail == detail(sorted(required))
    assert run(action, {key: object() for key in (*required, *optional)}).detail == detail(invalid=sorted((*required, *optional)))

@pytest.mark.parametrize("action", sorted(VALID_ARGS))
def test_accepted_args_have_no_detail(run, action):
    assert run(action, copy.deepcopy(VALID_ARGS[action])).detail is None

@pytest.mark.parametrize("action, args", [("rm.everything", {}), ("role.grant", {}), ("fs.read", {"path": "../x"}), ("fs.read", {"path": "policy/x"})])
def test_other_refusals_have_no_detail(run, action, args):
    assert run(action, args).detail is None

def test_the_detail_never_copies_what_the_agent_sent(run):
    decision = run("fs.write", {MARKER: MARKER, "path": MARKER + "\x00", "content": [MARKER]})
    assert decision.detail == detail(invalid=["content", "path"], unknown=1)

# ---------- Gateway và log ----------

BAD = AgentAction(action="shell.run", args={MARKER: [MARKER]})

def test_the_gateway_passes_the_detail_on(gw):
    result = gw.execute(ctx(), BAD)
    assert (result.status, result.rule, result.detail) == (Status.DENIED, Rule.BAD_ARGS, detail(["command"], unknown=1))

def test_the_log_keeps_the_detail_and_nothing_the_agent_sent(gw, events, log_path):
    gw.execute(ctx(), BAD)
    assert events("decided")[0]["data"]["detail"] == detail(["command"], unknown=1)
    assert MARKER not in log_path.read_text(encoding="utf-8")

@pytest.mark.parametrize("path", ["workspace/src/a.py", "policy/x"])
def test_other_decisions_are_logged_without_a_detail(gw, events, path):
    assert gw.execute(ctx(), read(path)).detail is None
    assert "detail" not in events("decided")[0]["data"]

# ---------- tin kết quả ----------

def test_the_result_message_carries_the_detail():
    body = json.loads(_result_body(ToolResult(Status.DENIED, Rule.BAD_ARGS, "gw_1", detail=detail(["command"]))))
    assert (body["rule"], body["detail"]) == ("bad_args", detail(["command"]))

def test_a_result_without_a_detail_has_no_such_key():
    assert "detail" not in json.loads(_result_body(ToolResult(Status.DENIED, Rule.BAD_INPUT, "gw_1")))

def test_the_agent_is_told_which_key_is_missing(world):
    w = world(coder=[[act("fs.read", file="workspace/src/a.py")]])
    start(w)
    body = json.loads(w.coder.received[1][0].body)
    assert (body["status"], body["rule"], body["detail"]) == ("denied", "bad_args", detail(["path"], unknown=1))
