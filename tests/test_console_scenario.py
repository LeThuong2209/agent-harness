import os
import pytest
from harness.adapter import AgentAdapter
from harness.adapter import AgentContext
from harness.claude_cli import ANSWER_NOTE, TRANSCRIPT_NOTE, ClaudeCliAdapter
from harness.codex_cli import CodexCliAdapter
from harness.llm import AdapterError, build_system_prompt
from harness.ollama import OllamaAdapter
from harness.console import MAX_SCENARIO_BYTES, AgentSpec, Scenario, ScenarioError, TaskSpec, build_adapter, load_scenario
from harness.roles import Role
from harness.schema import Message, MessageType, TrustLevel

MARKER = "SECRET-MARKER-123"

VALID = """
version: 1
agents:
  - id: coder_1
    role: coder
    kind: mock
    script:
      - - {kind: action, action: fs.read, args: {path: workspace/a.txt}}
      - []
  - id: lead_1
    role: lead
    kind: mock
tasks:
  - to: coder_1
    task_id: task_1
    body: do it
"""

def write(tmp_path, text, mode=0o600):
    path = tmp_path / "scenario.yaml"
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path

def code_of(path):
    with pytest.raises(ScenarioError) as info:
        load_scenario(path)
    return info.value.code

def edit(old, new):
    assert old in VALID
    return VALID.replace(old, new)

# ---------- đọc file hợp lệ ----------

def test_valid_scenario_loads_agents_and_tasks(tmp_path):
    scenario = load_scenario(write(tmp_path, VALID))
    assert isinstance(scenario, Scenario)
    assert [a.agent_id for a in scenario.agents] == ["coder_1", "lead_1"]
    assert [a.role for a in scenario.agents] == [Role.CODER, Role.LEAD]
    assert scenario.tasks == (TaskSpec(to="coder_1", task_id="task_1", body="do it"),)

def test_script_is_kept_as_a_list_of_turns(tmp_path):
    coder = load_scenario(write(tmp_path, VALID)).agents[0]
    assert coder.kind == "mock"
    assert coder.script == [[{"kind": "action", "action": "fs.read", "args": {"path": "workspace/a.txt"}}], []]

def test_script_defaults_to_no_turns(tmp_path):
    lead = load_scenario(write(tmp_path, VALID)).agents[1]
    assert lead.script == []

def test_tasks_are_optional(tmp_path):
    text = VALID.split("tasks:")[0]
    assert load_scenario(write(tmp_path, text)).tasks == ()

# ---------- file hỏng ----------

def test_missing_file_is_unreadable(tmp_path):
    assert code_of(tmp_path / "nope.yaml") == "scenario_unreadable"

def test_directory_is_unreadable(tmp_path):
    assert code_of(tmp_path) == "scenario_unreadable"

def test_fifo_is_unreadable_without_hanging(tmp_path):
    path = tmp_path / "fifo.yaml"
    os.mkfifo(path)
    assert code_of(path) == "scenario_unreadable"

def padded(size):
    return VALID + "#" * (size - len(VALID.encode("utf-8")) - 1) + "\n"

def test_file_of_exactly_the_size_limit_is_accepted(tmp_path):
    assert len(load_scenario(write(tmp_path, padded(MAX_SCENARIO_BYTES))).agents) == 2

def test_file_one_byte_over_the_size_limit_is_unreadable(tmp_path):
    assert code_of(write(tmp_path, padded(MAX_SCENARIO_BYTES + 1))) == "scenario_unreadable"

def test_oversized_file_is_unreadable(tmp_path):
    assert code_of(write(tmp_path, "version: 1\n# " + "x" * 2_000_000)) == "scenario_unreadable"

@pytest.mark.parametrize("mode", [0o666, 0o620, 0o602])
def test_scenario_writable_by_group_or_others_is_refused(tmp_path, mode):
    assert code_of(write(tmp_path, VALID, mode=mode)) == "scenario_unsafe"

@pytest.mark.parametrize("text", ["- [", "a: b: c", "version: 1\nagents: [", "\x00"])
def test_invalid_yaml_is_refused(tmp_path, text):
    assert code_of(write(tmp_path, text)) == "scenario_invalid"

def test_duplicate_keys_are_refused(tmp_path):
    assert code_of(write(tmp_path, "version: 1\nversion: 1\nagents: []\n")) == "scenario_invalid"

@pytest.mark.parametrize("text", ["", "[]", "42", "version: 1"])
def test_wrong_top_level_shape_is_refused(tmp_path, text):
    assert code_of(write(tmp_path, text)) == "scenario_invalid"

# ---------- nội dung sai ----------

@pytest.mark.parametrize("old, new", [
    ("version: 1", "version: 2"),
    ("version: 1", "version: '1'"),
    ("version: 1", "version: true"),
    ("version: 1", "extra: 1\nversion: 1"),
    ("role: coder", "role: admin"),
    ("role: coder", "role: Coder"),
    ("kind: mock\n    script", "kind: claude-cli\n    script"),
    ("kind: mock\n    script", "kind: 7\n    script"),
    ("    kind: mock\n    script", "    script"),
    ("id: lead_1", "id: coder_1"),
    ("id: lead_1", "id: human"),
    ("id: lead_1", "id: harness"),
    ("id: lead_1", "id: 'a b'"),
    ("id: lead_1", "id: 5"),
    ("role: lead\n    kind: mock", "role: lead\n    kind: mock\n    extra: 1"),
    ("to: coder_1", "to: nobody"),
    ("to: coder_1", "to: 5"),
    ("task_id: task_1", "task_id: ''"),
    ("body: do it", "body: 5"),
    ("body: do it", "body: ''"),
    ("body: do it", "body: " + "x" * 20_001),
    ("body: do it", "body: do it\n    extra: 1"),
])
def test_invalid_content_is_refused(tmp_path, old, new):
    assert code_of(write(tmp_path, edit(old, new))) == "scenario_invalid"

@pytest.mark.parametrize("script", ["5", "{a: 1}", "[5]", "[[5]]", "[[[]]]", "x"])
def test_script_must_be_a_list_of_lists_of_objects(tmp_path, script):
    text = edit("    script:\n      - - {kind: action, action: fs.read, args: {path: workspace/a.txt}}\n      - []\n", f"    script: {script}\n")
    assert code_of(write(tmp_path, text)) == "scenario_invalid"

@pytest.mark.parametrize("text", [
    "version: 1\nagents: []\n",
    "version: 1\nagents: {}\n",
    "version: 1\nagents: 5\n",
    "version: 1\nagents: [5]\n",
])
def test_agents_must_be_a_non_empty_list_of_objects(tmp_path, text):
    assert code_of(write(tmp_path, text)) == "scenario_invalid"

def test_error_does_not_echo_file_content(tmp_path):
    path = write(tmp_path, edit("id: lead_1", f"id: '{MARKER} x'"))
    with pytest.raises(ScenarioError) as info:
        load_scenario(path)
    assert MARKER not in str(info.value)
    assert MARKER not in info.value.detail

def test_yaml_syntax_error_does_not_echo_file_content(tmp_path):
    path = write(tmp_path, f"{MARKER}: [")
    with pytest.raises(ScenarioError) as info:
        load_scenario(path)
    assert MARKER not in str(info.value)

# ---------- adapter ----------

def test_build_adapter_returns_a_mock_agent_following_the_script():
    spec = AgentSpec(agent_id="coder_1", role=Role.CODER, kind="mock", script=[[{"kind": "x"}], []])
    adapter = build_adapter(spec)
    assert isinstance(adapter, AgentAdapter)
    assert adapter.receive(None, None) == [{"kind": "x"}]
    assert adapter.receive(None, None) == []
    assert adapter.receive(None, None) == []

def test_build_adapter_does_not_share_the_script_with_the_spec():
    script = [[{"kind": "x"}]]
    adapter = build_adapter(AgentSpec(agent_id="a", role=Role.CODER, kind="mock", script=script))
    adapter.receive(None, None)[0]["kind"] = "changed"
    assert script == [[{"kind": "x"}]]

def test_build_adapter_refuses_an_unknown_kind():
    with pytest.raises(ScenarioError) as info:
        build_adapter(AgentSpec(agent_id="a", role=Role.CODER, kind="gemini-cli", script=[]))
    assert info.value.code == "scenario_invalid"

def test_scenario_error_carries_a_code():
    error = ScenarioError("scenario_invalid", "x")
    assert error.code == "scenario_invalid"
    assert str(error) == "scenario_invalid: x"

# ---------- agent ollama ----------

OLLAMA = VALID.replace(
    "  - id: lead_1\n    role: lead\n    kind: mock\n",
    "  - id: lead_1\n    role: lead\n    kind: ollama\n    options: {model: \"qwen2.5:7b\", timeout_s: 120, max_calls: 7, port: 12345}\n",
)

def ollama_edit(old, new):
    assert old in OLLAMA
    return OLLAMA.replace(old, new)

def test_an_ollama_agent_loads_with_its_options(tmp_path):
    lead = load_scenario(write(tmp_path, OLLAMA)).agents[1]
    assert (lead.kind, lead.script) == ("ollama", [])
    assert lead.options == {"model": "qwen2.5:7b", "timeout_s": 120, "max_calls": 7, "port": 12345}

def test_a_mock_agent_has_no_options(tmp_path):
    assert load_scenario(write(tmp_path, VALID)).agents[0].options == {}

@pytest.mark.parametrize("old, new", [
    ('options: {model: "qwen2.5:7b", timeout_s: 120, max_calls: 7, port: 12345}', ""),
    ('options: {model: "qwen2.5:7b", timeout_s: 120, max_calls: 7, port: 12345}', "options: {timeout_s: 120}"),
    ('model: "qwen2.5:7b"', 'model: "-x"'),
    ('model: "qwen2.5:7b"', "model: 5"),
    ('model: "qwen2.5:7b"', 'model: ""'),
    ("port: 12345}", "port: 12345, extra: 1}"),
    ("port: 12345}", "port: 12345, effort: low}"),
    ("timeout_s: 120", "timeout_s: 0"),
    ("timeout_s: 120", "timeout_s: 3601"),
    ("timeout_s: 120", "timeout_s: true"),
    ("timeout_s: 120", 'timeout_s: "x"'),
    ("max_calls: 7", "max_calls: 0"),
    ("max_calls: 7", "max_calls: 100001"),
    ("max_calls: 7", "max_calls: true"),
    ("port: 12345", "port: 0"),
    ("port: 12345", "port: 65536"),
    ("port: 12345", 'port: "1"'),
    ('options: {model: "qwen2.5:7b", timeout_s: 120, max_calls: 7, port: 12345}', "options: [1, 2]"),
    ("kind: ollama\n", "kind: ollama\n    script: [[]]\n"),
])
def test_invalid_ollama_options_are_refused(tmp_path, old, new):
    assert code_of(write(tmp_path, ollama_edit(old, new))) == "scenario_invalid"

def test_a_mock_agent_with_options_is_refused(tmp_path):
    assert code_of(write(tmp_path, edit("kind: mock\n    script", "kind: mock\n    options: {model: x}\n    script"))) == "scenario_invalid"

def spec(**options):
    return AgentSpec(agent_id="lead_1", role=Role.LEAD, kind="ollama", script=[], options={"model": "qwen2.5:7b", **options})

def test_build_adapter_makes_an_ollama_adapter_from_the_options(log):
    adapter = build_adapter(spec(timeout_s=120, max_calls=7, port=12345), log=log, actions=("fs.read",))
    assert isinstance(adapter, OllamaAdapter)
    assert (adapter.model, adapter.timeout, adapter.port) == ("qwen2.5:7b", 120, 12345)
    assert adapter.describe()["max_calls"] == 7

def test_build_adapter_tells_the_model_the_roles_actions(log, fake_ollama):
    adapter = build_adapter(spec(port=fake_ollama.port), log=log, actions=("msg.send", "fs.read"))
    adapter.receive(
        Message(id="msg_001", from_="human", to="lead_1", type=MessageType.TASK, trust=TrustLevel.HUMAN, body="x", refs=(), task_id="task_1", hop=0),
        AgentContext(agent_id="lead_1", role=Role.LEAD, task_id="task_1", tainted=False),
    )
    assert fake_ollama.chats()[0]["json"]["messages"][0]["content"] == build_system_prompt(Role.LEAD, ("fs.read", "msg.send"))

def test_build_adapter_uses_the_documented_defaults(log):
    adapter = build_adapter(spec(), log=log, actions=("fs.read",))
    assert (adapter.timeout, adapter.port, adapter.describe()["max_calls"]) == (300, 11434, 20)

def test_build_adapter_needs_a_log_for_a_model_agent():
    with pytest.raises(AdapterError) as info:
        build_adapter(spec(), actions=("fs.read",))
    assert info.value.code == "bad_config"

# ---------- agent claude-cli (7b-2) ----------

CLAUDE_OPTIONS = 'options: {model: "claude-sonnet-5-5", effort: medium, timeout_s: 120, max_calls: 7}'
CLAUDE = VALID.replace(
    "  - id: lead_1\n    role: lead\n    kind: mock\n",
    f"  - id: lead_1\n    role: lead\n    kind: claude-cli\n    {CLAUDE_OPTIONS}\n",
)

def claude_edit(old, new):
    assert old in CLAUDE
    return CLAUDE.replace(old, new)

def claude_spec(**options):
    return AgentSpec(agent_id="lead_1", role=Role.LEAD, kind="claude-cli", script=[],
                     options={"model": "claude-sonnet-5-5", "effort": "medium", **options})

def test_a_claude_cli_agent_loads_with_its_options(tmp_path):
    lead = load_scenario(write(tmp_path, CLAUDE)).agents[1]
    assert (lead.kind, lead.script) == ("claude-cli", [])
    assert lead.options == {"model": "claude-sonnet-5-5", "effort": "medium", "timeout_s": 120, "max_calls": 7}

def test_only_the_model_and_the_effort_are_needed(tmp_path):
    text = claude_edit(CLAUDE_OPTIONS, 'options: {model: "claude-sonnet-5-5", effort: high}')
    assert load_scenario(write(tmp_path, text)).agents[1].options == {"model": "claude-sonnet-5-5", "effort": "high"}

@pytest.mark.parametrize("old, new", [
    (CLAUDE_OPTIONS, ""),
    (CLAUDE_OPTIONS, "options: [1, 2]"),
    (CLAUDE_OPTIONS, 'options: {model: "claude-sonnet-5-5", timeout_s: 120}'),
    (CLAUDE_OPTIONS, "options: {effort: medium}"),
    ('model: "claude-sonnet-5-5"', 'model: "-x"'),
    ('model: "claude-sonnet-5-5"', "model: 5"),
    ('model: "claude-sonnet-5-5"', 'model: ""'),
    ("effort: medium", "effort: bogus"),
    ("effort: medium", "effort: ultra"),
    ("effort: medium", "effort: 5"),
    ("effort: medium", "effort: null"),
    ("effort: medium", 'effort: ""'),
    ("effort: medium", "effort: true"),
    ("max_calls: 7}", "max_calls: 7, port: 12345}"),
    ("max_calls: 7}", "max_calls: 7, extra: 1}"),
    ("max_calls: 7}", "max_calls: 7, executable: /bin/sh}"),
    ("timeout_s: 120", "timeout_s: 0"),
    ("timeout_s: 120", "timeout_s: 3601"),
    ("timeout_s: 120", "timeout_s: true"),
    ("max_calls: 7", "max_calls: 0"),
    ("max_calls: 7", "max_calls: 100001"),
    ("max_calls: 7", 'max_calls: "x"'),
    ("kind: claude-cli\n", "kind: claude-cli\n    script: [[]]\n"),
])
def test_invalid_claude_cli_options_are_refused(tmp_path, old, new):
    assert code_of(write(tmp_path, claude_edit(old, new))) == "scenario_invalid"

def test_an_unknown_kind_is_still_refused(tmp_path):
    assert code_of(write(tmp_path, claude_edit("kind: claude-cli", "kind: gemini-cli"))) == "scenario_invalid"

def test_build_adapter_makes_a_claude_cli_adapter_from_the_options(log, fake_claude, monkeypatch):
    monkeypatch.setenv("PATH", fake_claude.dir)
    adapter = build_adapter(claude_spec(effort="high", timeout_s=120, max_calls=7), log=log, actions=("fs.read",))
    assert isinstance(adapter, ClaudeCliAdapter)
    assert (adapter.model, adapter.effort, adapter.timeout) == ("claude-sonnet-5-5", "high", 120)
    assert adapter.describe()["max_calls"] == 7

def test_build_adapter_without_claude_on_the_path_is_refused(log, tmp_path, monkeypatch):
    (tmp_path / "empty").mkdir()
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    with pytest.raises(AdapterError) as info:
        build_adapter(claude_spec(), log=log, actions=("fs.read",))
    assert info.value.code == "bad_config"

def test_build_adapter_tells_a_claude_agent_the_roles_actions(log, fake_claude, monkeypatch):
    monkeypatch.setenv("PATH", fake_claude.dir)
    adapter = build_adapter(claude_spec(), log=log, actions=("msg.send", "fs.read"))
    adapter.receive(
        Message(id="msg_001", from_="human", to="lead_1", type=MessageType.TASK, trust=TrustLevel.HUMAN, body="x", refs=(), task_id="task_1", hop=0),
        AgentContext(agent_id="lead_1", role=Role.LEAD, task_id="task_1", tainted=False),
    )
    argv = fake_claude.calls()[0]["argv"]
    assert argv[argv.index("--system-prompt") + 1] == build_system_prompt(Role.LEAD, ("fs.read", "msg.send")) + "\n" + TRANSCRIPT_NOTE + "\n" + ANSWER_NOTE

# ---------- agent codex-cli (7b-3) ----------

CODEX_OPTIONS = 'options: {model: "gpt-6.2-sol", effort: medium, timeout_s: 120, max_calls: 7}'
CODEX = VALID.replace(
    "  - id: lead_1\n    role: lead\n    kind: mock\n",
    f"  - id: lead_1\n    role: lead\n    kind: codex-cli\n    {CODEX_OPTIONS}\n",
)

def codex_edit(old, new):
    assert old in CODEX
    return CODEX.replace(old, new)

def codex_spec(**options):
    return AgentSpec(agent_id="lead_1", role=Role.LEAD, kind="codex-cli", script=[],
                     options={"model": "gpt-6.2-sol", "effort": "medium", **options})

def test_a_codex_cli_agent_loads_with_its_options(tmp_path):
    lead = load_scenario(write(tmp_path, CODEX)).agents[1]
    assert (lead.kind, lead.script) == ("codex-cli", [])
    assert lead.options == {"model": "gpt-6.2-sol", "effort": "medium", "timeout_s": 120, "max_calls": 7}

def test_a_codex_agent_needs_only_the_model_and_the_effort(tmp_path):
    text = codex_edit(CODEX_OPTIONS, 'options: {model: "gpt-6.2-sol", effort: high}')
    assert load_scenario(write(tmp_path, text)).agents[1].options == {"model": "gpt-6.2-sol", "effort": "high"}

@pytest.mark.parametrize("old, new", [
    (CODEX_OPTIONS, ""),
    (CODEX_OPTIONS, "options: [1, 2]"),
    (CODEX_OPTIONS, 'options: {model: "gpt-6.2-sol", timeout_s: 120}'),
    (CODEX_OPTIONS, "options: {effort: medium}"),
    ('model: "gpt-6.2-sol"', 'model: "-x"'),
    ('model: "gpt-6.2-sol"', "model: 5"),
    ('model: "gpt-6.2-sol"', 'model: ""'),
    ("effort: medium", "effort: bogus"),
    ("effort: medium", "effort: ultra"),
    ("effort: medium", "effort: 5"),
    ("effort: medium", "effort: null"),
    ("max_calls: 7}", "max_calls: 7, allow_ultra: true}"),
    ("max_calls: 7}", "max_calls: 7, port: 12345}"),
    ("max_calls: 7}", "max_calls: 7, executable: /bin/sh}"),
    ("timeout_s: 120", "timeout_s: 0"),
    ("timeout_s: 120", "timeout_s: 3601"),
    ("max_calls: 7", "max_calls: 0"),
    ("kind: codex-cli\n", "kind: codex-cli\n    script: [[]]\n"),
])
def test_invalid_codex_cli_options_are_refused(tmp_path, old, new):
    assert code_of(write(tmp_path, codex_edit(old, new))) == "scenario_invalid"

def test_build_adapter_makes_a_codex_cli_adapter_from_the_options(log, fake_codex, monkeypatch):
    monkeypatch.setenv("PATH", fake_codex.dir)
    adapter = build_adapter(codex_spec(effort="high", timeout_s=120, max_calls=7), log=log, actions=("fs.read",))
    assert isinstance(adapter, CodexCliAdapter)
    assert (adapter.model, adapter.effort, adapter.timeout) == ("gpt-6.2-sol", "high", 120)
    assert adapter.describe()["max_calls"] == 7

def test_build_adapter_uses_the_default_timeout_and_budget_for_codex(log, fake_codex, monkeypatch):
    monkeypatch.setenv("PATH", fake_codex.dir)
    adapter = build_adapter(codex_spec(), log=log, actions=("fs.read",))
    assert (adapter.timeout, adapter.describe()["max_calls"]) == (300, 20)

def test_build_adapter_without_codex_on_the_path_is_refused(log, tmp_path, monkeypatch):
    (tmp_path / "empty").mkdir()
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    with pytest.raises(AdapterError) as info:
        build_adapter(codex_spec(), log=log, actions=("fs.read",))
    assert info.value.code == "bad_config"

def test_build_adapter_tells_a_codex_agent_the_roles_actions(log, fake_codex, monkeypatch):
    monkeypatch.setenv("PATH", fake_codex.dir)
    adapter = build_adapter(codex_spec(), log=log, actions=("msg.send", "fs.read"))
    adapter.receive(
        Message(id="msg_001", from_="human", to="lead_1", type=MessageType.TASK, trust=TrustLevel.HUMAN, body="x", refs=(), task_id="task_1", hop=0),
        AgentContext(agent_id="lead_1", role=Role.LEAD, task_id="task_1", tainted=False),
    )
    assert fake_codex.calls()[0]["stdin"].startswith(build_system_prompt(Role.LEAD, ("fs.read", "msg.send")) + "\n" + TRANSCRIPT_NOTE)

def test_all_is_a_reserved_agent_id_in_a_scenario(tmp_path):
    path = write(tmp_path, edit("id: lead_1", "id: all"))
    assert code_of(path) == "scenario_invalid"

# ---------- trần thời gian theo task (bước D2) ----------

def test_a_task_has_no_time_limit_unless_the_scenario_gives_one(tmp_path):
    assert load_scenario(write(tmp_path, VALID)).tasks[0].time_limit is None

@pytest.mark.parametrize("value", [1, 30, 86400])
def test_a_task_time_limit_is_read(tmp_path, value):
    text = edit("    body: do it\n", f"    body: do it\n    time_limit: {value}\n")
    assert load_scenario(write(tmp_path, text)).tasks == (TaskSpec(to="coder_1", task_id="task_1", body="do it", time_limit=value),)

@pytest.mark.parametrize("value", ["0", "-1", "true", "false", "'5'", "1.5", "86401", "null", "[]", "{}", "1e3", "100000000000000000000"])
def test_a_bad_task_time_limit_is_refused(tmp_path, value):
    text = edit("    body: do it\n", f"    body: do it\n    time_limit: {value}\n")
    assert code_of(write(tmp_path, text)) == "scenario_invalid"

TWO_ENTRIES = """
version: 1
agents:
  - id: coder_1
    role: coder
    kind: mock
tasks:
  - to: coder_1
    task_id: task_1
    body: one
    time_limit: LIMIT_A
  - to: coder_1
    task_id: task_1
    body: two
    time_limit: LIMIT_B
"""

@pytest.mark.parametrize("first, second", [(5, 10), (10, 5), (1, 86400)])
def test_two_entries_of_one_task_with_different_time_limits_are_refused(tmp_path, first, second):
    text = TWO_ENTRIES.replace("LIMIT_A", str(first)).replace("LIMIT_B", str(second))
    assert code_of(write(tmp_path, text)) == "scenario_invalid"

def test_two_entries_of_one_task_with_the_same_time_limit_are_accepted(tmp_path):
    text = TWO_ENTRIES.replace("LIMIT_A", "5").replace("LIMIT_B", "5")
    assert [t.time_limit for t in load_scenario(write(tmp_path, text)).tasks] == [5, 5]

@pytest.mark.parametrize("drop", ["first", "second"])
def test_two_entries_of_one_task_where_only_one_has_a_time_limit_are_refused(tmp_path, drop):
    text = TWO_ENTRIES.replace("LIMIT_A", "5").replace("LIMIT_B", "5")
    marker = "    time_limit: 5\n"
    index = text.index(marker) if drop == "first" else text.rindex(marker)
    text = text[:index] + text[index + len(marker):]
    assert code_of(write(tmp_path, text)) == "scenario_invalid"

def test_two_entries_of_one_task_without_any_time_limit_are_accepted(tmp_path):
    text = TWO_ENTRIES.replace("    time_limit: LIMIT_A\n", "").replace("    time_limit: LIMIT_B\n", "")
    assert [t.time_limit for t in load_scenario(write(tmp_path, text)).tasks] == [None, None]

def test_different_tasks_may_have_different_time_limits(tmp_path):
    text = TWO_ENTRIES.replace("LIMIT_A", "5").replace("LIMIT_B", "10").replace("task_id: task_1\n    body: two", "task_id: task_2\n    body: two")
    assert [t.time_limit for t in load_scenario(write(tmp_path, text)).tasks] == [5, 10]

def test_a_cli_agent_is_told_its_zones(log, fake_claude, monkeypatch):
    monkeypatch.setenv("PATH", fake_claude.dir)
    adapter = build_adapter(claude_spec(), log=log, actions=("msg.send", "fs.read"), zones=(("workspace/**",), ()))
    adapter.receive(
        Message(id="msg_001", from_="human", to="lead_1", type=MessageType.TASK, trust=TrustLevel.HUMAN, body="x", refs=(), task_id="task_1", hop=0),
        AgentContext(agent_id="lead_1", role=Role.LEAD, task_id="task_1", tainted=False),
    )
    argv = fake_claude.calls()[0]["argv"]
    assert argv[argv.index("--system-prompt") + 1] == build_system_prompt(Role.LEAD, ("fs.read", "msg.send"), (), ("workspace/**",)) + "\n" + TRANSCRIPT_NOTE + "\n" + ANSWER_NOTE
