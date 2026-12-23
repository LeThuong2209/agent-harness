import json
import pytest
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
