import json
import re
import pytest
from harness.bus import _result_body
from harness.gateway import Status, ToolResult
from harness.llm import build_system_prompt
from harness.policy import load_policy
from harness.policy_engine import ARG_SCHEMAS, OPTIONAL_ARGS, _args_match_schema
from harness.roles import Role
from test_team_policy import TEAM

# Sau 4E: Verifier thật bị `bad_args` vì prompt không nói tên khóa của `args_json`. Khóa lấy từ schema của Policy Engine.

SHOWN = sorted(set(ARG_SCHEMAS) - {"msg.send", "task.report"})
PREFIX = "args_json of "

def arg_lines(actions, role=Role.CODER):
    """{action: (ví dụ đã đọc bằng JSON, phần sau ví dụ)} theo đúng thứ tự trong prompt."""
    found = {}
    for line in build_system_prompt(role, actions).splitlines():
        if line.startswith(PREFIX):
            action, rest = line[len(PREFIX):].split(": ", 1)
            example, end = json.JSONDecoder().raw_decode(rest)
            assert action not in found
            found[action] = (example, rest[end:])
    return found

@pytest.mark.parametrize("action", SHOWN)
def test_the_example_of_every_action_has_exactly_the_required_keys(action):
    example, _ = arg_lines((action,))[action]
    assert set(example) == set(ARG_SCHEMAS[action])

@pytest.mark.parametrize("action", SHOWN)
def test_the_policy_engine_accepts_the_example(action):
    example, _ = arg_lines((action,))[action]
    assert _args_match_schema(action, example)

@pytest.mark.parametrize("action", SHOWN)
def test_optional_keys_are_named_only_where_they_exist(action):
    _, rest = arg_lines((action,))[action]
    optional = sorted(OPTIONAL_ARGS.get(action, {}))
    assert rest == (f" (optional keys: {', '.join(optional)})" if optional else "")

def test_a_command_is_shown_as_a_list_of_words():
    example, _ = arg_lines(("shell.run",))["shell.run"]
    assert isinstance(example["command"], list) and len(example["command"]) > 1

def test_only_the_actions_of_the_role_are_described_in_a_fixed_order():
    assert list(arg_lines(("shell.run", "fs.read"))) == ["fs.read", "shell.run"]

@pytest.mark.parametrize("actions", [("msg.send", "task.report"), ("a.unknown",), ()])
def test_nothing_is_described_when_there_is_nothing_to_propose(actions):
    prompt = build_system_prompt(Role.LEAD, actions)
    assert arg_lines(actions, Role.LEAD) == {} and "exactly the keys" not in prompt

def test_the_prompt_says_that_other_keys_are_refused():
    line, = [line for line in build_system_prompt(Role.CODER, ("fs.read",)).splitlines() if "exactly the keys" in line]
    assert "refused" in line

@pytest.mark.parametrize("role", list(Role))
def test_every_role_of_the_team_is_told_the_arguments_of_all_its_actions(role):
    actions = load_policy(TEAM).roles[role].actions
    assert set(arg_lines(actions, role)) == set(actions) - {"msg.send", "task.report"}

# Trang dài hơn một tin (4F-3): model phải biết cách lấy phần sau, nếu không chỉ đọc được phần đầu.

def page_lines(actions):
    return [line for line in build_system_prompt(Role.DOC_READER, actions).splitlines() if line.startswith("net.fetch ")]

def test_the_prompt_says_how_to_read_the_rest_of_a_page():
    line, = page_lines(("fs.read", "net.fetch"))
    # Tách từng từ: "offset" không được tính là có chỉ vì nằm trong "next_offset".
    assert {"https", "url", "next_offset", "offset", "sha256"} <= set(re.findall(r"\w+", line)) and "same url" in line

def test_the_keys_named_for_the_rest_of_a_page_are_really_in_a_cut_result():
    line, = page_lines(("net.fetch",))
    meta = {"offset": 0, "total_chars": 50_000, "sha256": "a" * 64}
    body = json.loads(_result_body(ToolResult(Status.EXECUTED, action_id="act_1", data="x" * 50_000, meta=meta)))
    assert body["truncated"] and all(key in line and body[key] for key in ("next_offset", "sha256"))

def test_an_agent_without_the_network_is_not_told_about_pages():
    assert page_lines(("fs.read", "shell.run")) == []
