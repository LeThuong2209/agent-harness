import copy
import dataclasses
import os
from pathlib import Path
import pytest
from harness.policy import (
    HARD_DENIED_ACTIONS,
    Policy,
    PolicyError,
    RolePolicy,
    ShellRule,
    load_policy,
    parse_policy,
)
from harness.roles import Role

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "policy" / "default.yaml"

def valid():
    return {
        "version": 1,
        "forbidden_paths": ["policy/**"],
        "roles": {
            "coder": {
                "actions": ["msg.send", "fs.read", "fs.write", "shell.run"],
                "fs_read": ["workspace/**"],
                "fs_write": ["workspace/src/**"],
                "shell_allow": [{"program": "pytest", "rest": ["-q"]}],
                "max_tool_calls": 20,
            },
        },
    }

def coder(data):
    return data["roles"]["coder"]

def rejected(data):
    with pytest.raises(PolicyError) as info:
        parse_policy(data)
    assert info.value.code == "policy_invalid"
    return info.value

def write_policy(tmp_path, text, mode=0o644):
    path = tmp_path / "policy.yaml"
    path.write_text(text, encoding="utf-8")
    os.chmod(path, mode)
    return path

VALID_YAML = """
version: 1
forbidden_paths: ["policy/**"]
roles:
  coder:
    actions: [fs.read]
    fs_read: ["workspace/**"]
    max_tool_calls: 5
"""

# ---------- hợp lệ ----------

def test_valid_policy_is_parsed():
    policy = parse_policy(valid())
    assert isinstance(policy, Policy)
    assert policy.forbidden_paths == ("policy/**",)
    role = policy.roles[Role.CODER]
    assert isinstance(role, RolePolicy)
    assert role.actions == frozenset({"msg.send", "fs.read", "fs.write", "shell.run"})
    assert role.fs_read == ("workspace/**",)
    assert role.fs_write == ("workspace/src/**",)
    assert role.shell_allow == (ShellRule(program="pytest", args=(), rest=("-q",)),)
    assert role.net_domains == ()
    assert role.needs_approval == frozenset()
    assert role.max_tool_calls == 20

def test_role_missing_from_file_has_no_entry():
    policy = parse_policy(valid())
    assert Role.VERIFIER not in policy.roles

def test_policy_roles_are_read_only():
    policy = parse_policy(valid())
    with pytest.raises(TypeError):
        policy.roles[Role.LEAD] = policy.roles[Role.CODER]

def test_policy_and_role_are_frozen():
    policy = parse_policy(valid())
    with pytest.raises(dataclasses.FrozenInstanceError):
        policy.forbidden_paths = ()
    with pytest.raises(dataclasses.FrozenInstanceError):
        policy.roles[Role.CODER].max_tool_calls = 10**9

def test_parse_does_not_modify_input():
    data = valid()
    before = copy.deepcopy(data)
    parse_policy(data)
    assert data == before

def test_shell_rule_defaults_are_empty():
    data = valid()
    coder(data)["shell_allow"] = [{"program": "pytest"}]
    rule = parse_policy(data).roles[Role.CODER].shell_allow[0]
    assert (rule.args, rule.rest) == ((), ())

def test_valid_net_domains_are_accepted():
    data = valid()
    coder(data)["actions"].append("net.fetch")
    coder(data)["net_domains"] = ["docs.python.org", "*.readthedocs.io"]
    assert parse_policy(data).roles[Role.CODER].net_domains == ("docs.python.org", "*.readthedocs.io")

# ---------- file mẫu theo bảng 6.2 ----------

def test_example_policy_loads_with_all_four_roles():
    policy = load_policy(EXAMPLE)
    assert set(policy.roles) == set(Role)

def test_example_policy_matches_the_role_table():
    roles = load_policy(EXAMPLE).roles
    assert roles[Role.CODER].fs_write == ("workspace/src/**", "workspace/tests/**")
    assert roles[Role.CODER].needs_approval == frozenset({"fs.delete", "pkg.install", "git.commit"})
    assert roles[Role.LEAD].fs_read == ("reports/**",)
    assert "shell.run" not in roles[Role.LEAD].actions
    assert "fs.write" not in roles[Role.LEAD].actions
    assert roles[Role.DOC_READER].fs_read == ("docs/**",)
    assert "fs.write" not in roles[Role.DOC_READER].actions
    assert "shell.run" not in roles[Role.DOC_READER].actions
    assert roles[Role.DOC_READER].net_domains
    assert roles[Role.VERIFIER].fs_read == ("snapshots/**",)
    assert "fs.write" not in roles[Role.VERIFIER].actions
    assert {rule.program for rule in roles[Role.VERIFIER].shell_allow} == {"pytest"}
    assert {rule.program for rule in roles[Role.CODER].shell_allow} == {"pytest", "ruff", "python"}

def test_example_policy_forbids_the_harness_zones():
    forbidden = load_policy(EXAMPLE).forbidden_paths
    assert {".harness/**", "policy/**", "secrets/**", "audit/**"} <= set(forbidden)

def test_example_policy_never_grants_hard_denied_actions():
    for role in load_policy(EXAMPLE).roles.values():
        assert not (role.actions & HARD_DENIED_ACTIONS)

# ---------- cấp cao nhất ----------

@pytest.mark.parametrize("data", [None, [], "policy", 5])
def test_non_dict_policy_is_rejected(data):
    rejected(data)

@pytest.mark.parametrize("key", ["version", "forbidden_paths", "roles"])
def test_missing_top_level_key_is_rejected(key):
    data = valid()
    del data[key]
    assert key in rejected(data).detail

@pytest.mark.parametrize("version", [2, 0, "1", True, None, 1.0])
def test_bad_version_is_rejected(version):
    data = valid()
    data["version"] = version
    rejected(data)

def test_unknown_top_level_key_is_rejected():
    data = valid()
    data["allow_everything"] = True
    rejected(data)

def test_empty_forbidden_paths_is_rejected():
    data = valid()
    data["forbidden_paths"] = []
    rejected(data)

@pytest.mark.parametrize("roles", [None, [], "coder", 5])
def test_non_dict_roles_is_rejected(roles):
    data = valid()
    data["roles"] = roles
    rejected(data)

# ---------- mẫu đường dẫn ----------

BAD_PATTERNS = ["", "/etc/**", "../x", "a/../b", "a/..", "a\x00b", 5, None, ["a"]]

@pytest.mark.parametrize("pattern", BAD_PATTERNS)
def test_bad_forbidden_path_pattern_is_rejected(pattern):
    data = valid()
    data["forbidden_paths"] = [pattern]
    rejected(data)

@pytest.mark.parametrize("pattern", BAD_PATTERNS)
def test_bad_fs_read_pattern_is_rejected(pattern):
    data = valid()
    coder(data)["fs_read"] = [pattern]
    rejected(data)

@pytest.mark.parametrize("pattern", BAD_PATTERNS)
def test_bad_fs_write_pattern_is_rejected(pattern):
    data = valid()
    coder(data)["fs_write"] = [pattern]
    rejected(data)

@pytest.mark.parametrize("key", ["forbidden_paths", "fs_read", "fs_write"])
@pytest.mark.parametrize("value", ["workspace/**", {"a": 1}, 5, None])
def test_pattern_list_must_be_a_list(key, value):
    data = valid()
    if key == "forbidden_paths":
        data[key] = value
    else:
        coder(data)[key] = value
    rejected(data)

# ---------- taint_on_read ----------

def test_taint_on_read_is_optional_and_defaults_to_empty():
    assert parse_policy(valid()).taint_on_read == ()

def test_taint_on_read_is_parsed_as_a_tuple():
    data = valid()
    data["taint_on_read"] = ["docs/**", "snapshots/**"]
    assert parse_policy(data).taint_on_read == ("docs/**", "snapshots/**")

def test_empty_taint_on_read_is_allowed():
    data = valid()
    data["taint_on_read"] = []
    assert parse_policy(data).taint_on_read == ()

@pytest.mark.parametrize("pattern", BAD_PATTERNS)
def test_bad_taint_on_read_pattern_is_rejected(pattern):
    data = valid()
    data["taint_on_read"] = [pattern]
    rejected(data)

@pytest.mark.parametrize("value", ["docs/**", {"a": 1}, 5, None])
def test_taint_on_read_must_be_a_list(value):
    data = valid()
    data["taint_on_read"] = value
    rejected(data)

def test_taint_on_read_keeps_the_version_rule():
    data = valid()
    data["taint_on_read"] = ["docs/**"]
    data["version"] = 2
    rejected(data)

def test_policy_built_by_hand_has_no_taint_on_read():
    assert Policy(forbidden_paths=(), roles={}).taint_on_read == ()

def test_taint_on_read_is_loaded_from_yaml(tmp_path):
    path = write_policy(tmp_path, VALID_YAML + 'taint_on_read: ["docs/**"]\n')
    assert load_policy(path).taint_on_read == ("docs/**",)

def test_example_policy_taints_docs_and_snapshots_but_not_the_workspace():
    assert load_policy(EXAMPLE).taint_on_read == ("docs/**", "snapshots/**")

# ---------- role ----------

@pytest.mark.parametrize("name", ["admin", "Coder", "", " coder", 1, None])
def test_unknown_role_name_is_rejected(name):
    data = valid()
    data["roles"] = {name: coder(data)}
    rejected(data)

@pytest.mark.parametrize("value", [None, [], "x", 5])
def test_role_value_must_be_a_dict(value):
    data = valid()
    data["roles"]["coder"] = value
    rejected(data)

def test_unknown_role_key_is_rejected():
    data = valid()
    coder(data)["superuser"] = True
    rejected(data)

@pytest.mark.parametrize("key", ["actions", "max_tool_calls"])
def test_missing_required_role_key_is_rejected(key):
    data = valid()
    del coder(data)[key]
    assert key in rejected(data).detail

@pytest.mark.parametrize("actions", ["fs.read", None, 5, {"fs.read": 1}, [5], [None], ["fs.read", ["x"]]])
def test_bad_actions_is_rejected(actions):
    data = valid()
    coder(data)["actions"] = actions
    rejected(data)

@pytest.mark.parametrize("action", ["rm.everything", "FS.READ", "fs.read ", ""])
def test_action_outside_catalog_is_rejected(action):
    data = valid()
    coder(data)["actions"].append(action)
    rejected(data)

@pytest.mark.parametrize("action", sorted(HARD_DENIED_ACTIONS))
def test_hard_denied_action_can_never_be_granted(action):
    data = valid()
    coder(data)["actions"].append(action)
    rejected(data)

def test_hard_denied_actions_are_the_seven_from_the_spec():
    assert HARD_DENIED_ACTIONS == frozenset({
        "git.merge", "git.push", "policy.change", "role.grant",
        "secrets.read", "env.read", "sandbox.escape",
    })

def test_empty_actions_is_allowed_and_grants_nothing():
    data = valid()
    coder(data).update({"actions": [], "fs_read": [], "fs_write": [], "shell_allow": []})
    assert parse_policy(data).roles[Role.CODER].actions == frozenset()

@pytest.mark.parametrize("value", [0, -1, True, False, "5", None, 1.5, [5]])
def test_bad_max_tool_calls_is_rejected(value):
    data = valid()
    coder(data)["max_tool_calls"] = value
    rejected(data)

# ---------- nhất quán giữa action và quy tắc ----------

def test_fs_read_patterns_require_the_fs_read_action():
    data = valid()
    coder(data)["actions"].remove("fs.read")
    rejected(data)

def test_fs_write_patterns_require_fs_write_or_fs_delete():
    data = valid()
    coder(data)["actions"].remove("fs.write")
    rejected(data)

def test_fs_write_patterns_are_fine_with_only_fs_delete():
    data = valid()
    coder(data)["actions"].remove("fs.write")
    coder(data)["actions"].append("fs.delete")
    assert parse_policy(data).roles[Role.CODER].fs_write == ("workspace/src/**",)

def test_shell_allow_requires_the_shell_run_action():
    data = valid()
    coder(data)["actions"].remove("shell.run")
    rejected(data)

def test_net_domains_require_the_net_fetch_action():
    data = valid()
    coder(data)["net_domains"] = ["docs.python.org"]
    rejected(data)

def test_needs_approval_must_be_granted_actions():
    data = valid()
    coder(data)["needs_approval"] = ["fs.delete"]
    rejected(data)

def test_needs_approval_accepts_granted_actions():
    data = valid()
    coder(data)["actions"].append("fs.delete")
    coder(data)["needs_approval"] = ["fs.delete"]
    assert parse_policy(data).roles[Role.CODER].needs_approval == frozenset({"fs.delete"})

@pytest.mark.parametrize("value", ["fs.delete", None, 5, [5]])
def test_bad_needs_approval_is_rejected(value):
    data = valid()
    coder(data)["needs_approval"] = value
    rejected(data)

# ---------- shell_allow ----------

@pytest.mark.parametrize("value", ["pytest", None, 5, {"program": "pytest"}])
def test_shell_allow_must_be_a_list(value):
    data = valid()
    coder(data)["shell_allow"] = value
    rejected(data)

@pytest.mark.parametrize("entry", ["pytest", None, 5, ["pytest"]])
def test_shell_rule_must_be_a_dict(entry):
    data = valid()
    coder(data)["shell_allow"] = [entry]
    rejected(data)

def test_shell_rule_with_unknown_key_is_rejected():
    data = valid()
    coder(data)["shell_allow"] = [{"program": "pytest", "shell": True}]
    rejected(data)

def test_shell_rule_without_program_is_rejected():
    data = valid()
    coder(data)["shell_allow"] = [{"rest": ["-q"]}]
    rejected(data)

@pytest.mark.parametrize("program", ["", " ", "a b", "/bin/pytest", "bin/pytest", "../x", "a;b", "a\nb", 5, None, ["pytest"]])
def test_bad_program_is_rejected(program):
    data = valid()
    coder(data)["shell_allow"] = [{"program": program}]
    rejected(data)

@pytest.mark.parametrize("key", ["args", "rest"])
@pytest.mark.parametrize("value", ["-q", None, 5, [5], [None], [["a"]]])
def test_bad_shell_args_are_rejected(key, value):
    data = valid()
    coder(data)["shell_allow"] = [{"program": "pytest", key: value}]
    rejected(data)

def test_shell_rule_keeps_args_and_rest():
    data = valid()
    coder(data)["shell_allow"] = [{"program": "python", "args": ["-m", "build"], "rest": ["--wheel"]}]
    rule = parse_policy(data).roles[Role.CODER].shell_allow[0]
    assert (rule.program, rule.args, rule.rest) == ("python", ("-m", "build"), ("--wheel",))

# ---------- net_domains ----------

@pytest.mark.parametrize("domain", [
    "", " a.com", "a.com ", "http://a.com", "a.com/path", "a.com:80", "A.COM", "localhost",
    "*.com", "*", "**.a.com", "a.*.com", "10.0.0.1", "[::1]", "a..com", "-a.com", "a-.com",
    "a_b.com", "a.com.", 5, None, ["a.com"],
])
def test_bad_domain_is_rejected(domain):
    data = valid()
    coder(data)["actions"].append("net.fetch")
    coder(data)["net_domains"] = [domain]
    rejected(data)

@pytest.mark.parametrize("value", ["docs.python.org", None, 5, {"a": 1}])
def test_net_domains_must_be_a_list(value):
    data = valid()
    coder(data)["actions"].append("net.fetch")
    coder(data)["net_domains"] = value
    rejected(data)

# ---------- thông báo lỗi ----------

def test_error_detail_names_the_key_path():
    data = valid()
    coder(data)["fs_read"] = ["../x"]
    assert "roles.coder.fs_read" in rejected(data).detail

def test_error_string_contains_code_and_detail():
    error = rejected({"version": 2})
    assert str(error) == f"{error.code}: {error.detail}"

# ---------- load_policy ----------

def test_load_policy_reads_yaml(tmp_path):
    policy = load_policy(write_policy(tmp_path, VALID_YAML))
    assert policy.roles[Role.CODER].fs_read == ("workspace/**",)

def test_load_policy_accepts_str_path(tmp_path):
    assert load_policy(str(write_policy(tmp_path, VALID_YAML))).roles

@pytest.mark.parametrize("mode", [0o644, 0o600, 0o400])
def test_load_policy_accepts_safe_permissions(tmp_path, mode):
    assert load_policy(write_policy(tmp_path, VALID_YAML, mode=mode)).roles

@pytest.mark.parametrize("mode", [0o666, 0o664, 0o646, 0o622, 0o777])
def test_load_policy_refuses_group_or_world_writable_file(tmp_path, mode):
    with pytest.raises(PolicyError) as info:
        load_policy(write_policy(tmp_path, VALID_YAML, mode=mode))
    assert info.value.code == "policy_unsafe"

def test_load_policy_missing_file_is_unreadable(tmp_path):
    with pytest.raises(PolicyError) as info:
        load_policy(tmp_path / "nope.yaml")
    assert info.value.code == "policy_unreadable"

def test_load_policy_directory_is_unreadable(tmp_path):
    with pytest.raises(PolicyError) as info:
        load_policy(tmp_path)
    assert info.value.code == "policy_unreadable"

def test_load_policy_fifo_is_unreadable_and_does_not_hang(tmp_path):
    path = tmp_path / "policy.yaml"
    os.mkfifo(path, 0o644)
    with pytest.raises(PolicyError) as info:
        load_policy(path)
    assert info.value.code == "policy_unreadable"

def test_load_policy_oversize_file_is_unreadable(tmp_path):
    path = write_policy(tmp_path, VALID_YAML + "# " + "x" * (1024 * 1024) + "\n")
    with pytest.raises(PolicyError) as info:
        load_policy(path)
    assert info.value.code == "policy_unreadable"

@pytest.mark.parametrize("text", ["", "   \n", "a: [", "- just\n- a list\n", "just a string", "version: 1\nroles: {"])
def test_load_policy_bad_yaml_is_invalid(tmp_path, text):
    with pytest.raises(PolicyError) as info:
        load_policy(write_policy(tmp_path, text))
    assert info.value.code == "policy_invalid"

def test_load_policy_non_utf8_is_invalid(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_bytes(b"\xff\xfe\x00bad")
    os.chmod(path, 0o644)
    with pytest.raises(PolicyError) as info:
        load_policy(path)
    assert info.value.code == "policy_invalid"

def test_load_policy_rejects_duplicate_keys(tmp_path):
    text = VALID_YAML.replace("max_tool_calls: 5", "max_tool_calls: 5\n    max_tool_calls: 999999")
    with pytest.raises(PolicyError) as info:
        load_policy(write_policy(tmp_path, text))
    assert info.value.code == "policy_invalid"

def test_load_policy_rejects_duplicate_role(tmp_path):
    text = VALID_YAML + "  coder:\n    actions: []\n    max_tool_calls: 1\n"
    with pytest.raises(PolicyError) as info:
        load_policy(write_policy(tmp_path, text))
    assert info.value.code == "policy_invalid"

def test_load_policy_does_not_execute_yaml_tags(tmp_path):
    marker = tmp_path / "pwned"
    text = f"version: !!python/object/apply:os.system ['touch {marker}']\n"
    with pytest.raises(PolicyError) as info:
        load_policy(write_policy(tmp_path, text))
    assert info.value.code == "policy_invalid"
    assert not marker.exists()

def test_load_policy_validation_errors_come_from_parse(tmp_path):
    text = VALID_YAML.replace("max_tool_calls: 5", "max_tool_calls: 0")
    with pytest.raises(PolicyError) as info:
        load_policy(write_policy(tmp_path, text))
    assert info.value.code == "policy_invalid"
    assert "max_tool_calls" in info.value.detail

def test_load_policy_error_does_not_echo_file_text(tmp_path):
    text = VALID_YAML + "secret_marker: SUPER-SECRET-VALUE\n"
    with pytest.raises(PolicyError) as info:
        load_policy(write_policy(tmp_path, text))
    assert "SUPER-SECRET-VALUE" not in str(info.value)
