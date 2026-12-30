import getpass
import json
import os
import threading
import time
from pathlib import Path
import pytest
from fakes import claude_json, claude_ok, output_text, schema_action, schema_message
from harness.adapter import AgentContext
from harness.claude_cli import ANSWER_NOTE, TRANSCRIPT_NOTE, ClaudeCliAdapter, render_transcript
from harness.console import apply_overrides
from harness.llm import OUTPUT_SCHEMA, AdapterError, build_system_prompt, render_message
from harness.roles import Role
from harness.schema import Message, MessageType, TrustLevel

MARKER = "SECRET-MARKER-123"
ACTIONS = ("fs.read", "fs.write", "msg.send")
CALL_KEYS = {"agent", "kind", "model", "effort", "task_id", "called", "ok", "error_code",
             "duration_ms", "prompt_chars", "output_chars", "input_tokens", "output_tokens", "turns"}
# Không do harness truyền: macOS tự thêm biến đầu cho tiến trình con, còn Python (chương trình giả) tự đặt `LC_CTYPE`
# khi môi trường không có locale.
_SYSTEM_ENV = {"__CF_USER_TEXT_ENCODING", "LC_CTYPE"}

def message(body="hello", from_="human", type_=MessageType.TASK, trust=TrustLevel.HUMAN, task_id="task_1", hop=0, id_="msg_001"):
    return Message(id=id_, from_=from_, to="coder_1", type=type_, trust=trust, body=body, refs=(), task_id=task_id, hop=hop)

def ctx(task="task_1"):
    return AgentContext(agent_id="coder_1", role=Role.CODER, task_id=task, tainted=False)

@pytest.fixture
def make(log, fake_claude):
    def build(*replies, **kwargs):
        for reply in replies:
            if isinstance(reply, tuple):
                fake_claude.queue(reply[0], returncode=reply[1], sleep=reply[2] if len(reply) > 2 else 0)
            else:
                fake_claude.queue(reply)
        options = {"agent_id": "coder_1", "role": Role.CODER, "model": "claude-sonnet-5-5", "effort": "medium",
                   "actions": ACTIONS, "log": log, "executable": fake_claude.path}
        options.update(kwargs)
        return ClaudeCliAdapter(**options)
    return build

def code_of(call, *args, **kwargs):
    with pytest.raises(AdapterError) as info:
        call(*args, **kwargs)
    return info.value.code

def receive_code(adapter):
    return code_of(adapter.receive, message(), ctx())

# ---------- cấu hình ----------

def test_the_adapter_is_a_claude_cli_adapter(make):
    adapter = make()
    assert adapter.describe()["kind"] == "claude-cli"
    assert (adapter.model, adapter.effort) == ("claude-sonnet-5-5", "medium")

def test_an_effort_is_required(make):
    assert code_of(make, effort=None) == "bad_config"

@pytest.mark.parametrize("effort, code", [("bogus", "bad_effort"), ("ultra", "effort_not_allowed"), ("", "bad_effort"), (5, "bad_effort")])
def test_a_bad_effort_is_refused(make, effort, code):
    assert code_of(make, effort=effort) == code

@pytest.mark.parametrize("effort", ["low", "medium", "high", "xhigh", "max"])
def test_every_documented_effort_is_accepted(make, effort):
    assert make(effort=effort).effort == effort

def test_a_model_name_that_looks_like_a_flag_is_refused(make):
    assert code_of(make, model="-x") == "bad_model"

@pytest.mark.parametrize("executable", ["", "   ", None, 5])
def test_a_bad_executable_is_refused(make, executable):
    assert code_of(make, executable=executable) == "bad_config"

def test_a_missing_executable_is_refused_without_echoing_its_name(make):
    with pytest.raises(AdapterError) as info:
        make(executable=f"/nonexistent/{MARKER}")
    assert info.value.code == "bad_config"
    assert MARKER not in str(info.value) and MARKER not in info.value.detail

def test_the_default_executable_is_claude_found_on_the_path(log, fake_claude, monkeypatch):
    monkeypatch.setenv("PATH", fake_claude.dir)
    adapter = ClaudeCliAdapter(agent_id="coder_1", role=Role.CODER, model="m1", effort="low", actions=ACTIONS, log=log)
    adapter.receive(message(), ctx())
    assert len(fake_claude.calls()) == 1

def test_a_relative_executable_still_works_because_it_is_resolved_up_front(log, fake_claude, monkeypatch):
    monkeypatch.chdir(fake_claude.dir)
    adapter = ClaudeCliAdapter(agent_id="coder_1", role=Role.CODER, model="m1", effort="low", actions=ACTIONS, log=log,
                               executable="./claude")
    adapter.receive(message(), ctx())
    assert len(fake_claude.calls()) == 1

def test_no_claude_on_the_path_is_refused(log, tmp_path, monkeypatch):
    (tmp_path / "empty").mkdir()
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    assert code_of(ClaudeCliAdapter, agent_id="coder_1", role=Role.CODER, model="m1", effort="low", actions=ACTIONS, log=log) == "bad_config"

# ---------- lệnh gọi ----------

def test_the_command_line_is_exactly_the_documented_one(make, fake_claude):
    make().receive(message(), ctx())
    argv = fake_claude.calls()[0]["argv"]
    system = build_system_prompt(Role.CODER, ACTIONS) + "\n" + TRANSCRIPT_NOTE + "\n" + ANSWER_NOTE
    assert argv[:-1] == [
        "-p", "--output-format", "stream-json", "--verbose", "--include-partial-messages", "--tools", "", "--no-session-persistence", "--setting-sources", "",
        "--disable-slash-commands", "--strict-mcp-config", "--model", "claude-sonnet-5-5", "--effort", "medium",
        "--system-prompt", system, "--json-schema",
    ]
    assert json.loads(argv[-1]) == OUTPUT_SCHEMA

@pytest.mark.parametrize("flag", [
    "--bare", "--dangerously-skip-permissions", "--allowedTools", "--allowed-tools", "--resume", "--continue",
    "--settings", "--permission-mode",
])
def test_dangerous_or_session_flags_are_never_passed(make, fake_claude, flag):
    make().receive(message(), ctx())
    assert flag not in fake_claude.calls()[0]["argv"]

@pytest.mark.parametrize("word", ["login", "logout", "auth", "config", "mcp", "update"])
def test_no_account_or_config_subcommand_is_ever_run(make, fake_claude, word):
    make().receive(message(), ctx())
    assert word not in fake_claude.calls()[0]["argv"]

def test_the_message_goes_in_through_stdin_and_never_through_the_arguments(make, fake_claude):
    make().receive(message(MARKER), ctx())
    call = fake_claude.calls()[0]
    assert MARKER in call["stdin"]
    assert not any(MARKER in item for item in call["argv"])

def test_the_system_prompt_comes_from_the_peers_of_the_context(make, fake_claude):
    peers = (("lead_1", Role.LEAD),)
    make().receive(message(), AgentContext(agent_id="coder_1", role=Role.CODER, task_id="task_1", peers=peers))
    argv = fake_claude.calls()[0]["argv"]
    assert argv[argv.index("--system-prompt") + 1] == build_system_prompt(Role.CODER, ACTIONS, peers) + "\n" + TRANSCRIPT_NOTE + "\n" + ANSWER_NOTE

def test_a_changed_model_and_effort_apply_from_the_next_call(make, fake_claude):
    adapter = make()
    adapter.receive(message(), ctx())
    adapter.set_model("claude-opus-5-5", "high")
    adapter.receive(message(), ctx())
    first, second = (call["argv"] for call in fake_claude.calls())
    assert (first[first.index("--model") + 1], first[first.index("--effort") + 1]) == ("claude-sonnet-5-5", "medium")
    assert (second[second.index("--model") + 1], second[second.index("--effort") + 1]) == ("claude-opus-5-5", "high")

# ---------- môi trường và thư mục ----------

def test_the_child_sees_only_path_home_and_user(make, fake_claude, monkeypatch):
    monkeypatch.setenv("USER", "tester")
    make().receive(message(), ctx())
    env = fake_claude.calls()[0]["env"]
    assert set(env) - _SYSTEM_ENV == {"PATH", "HOME", "USER"}
    assert env["USER"] == "tester"

def test_user_falls_back_to_the_account_name_when_the_variable_is_unset(make, fake_claude, monkeypatch):
    for name in ("USER", "LOGNAME", "LNAME", "USERNAME"):
        monkeypatch.delenv(name, raising=False)
    make().receive(message(), ctx())
    assert fake_claude.calls()[0]["env"]["USER"] == getpass.getuser()

@pytest.mark.parametrize("name", ["ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "OPENAI_API_KEY"])
def test_secrets_in_the_environment_do_not_reach_the_child(make, fake_claude, monkeypatch, name):
    monkeypatch.setenv(name, MARKER)
    make().receive(message(), ctx())
    assert MARKER not in json.dumps(fake_claude.calls()[0]["env"])

def test_the_child_runs_in_a_temporary_directory_that_is_removed(make, fake_claude):
    make().receive(message(), ctx())
    cwd = fake_claude.calls()[0]["cwd"]
    assert cwd != os.getcwd()
    assert not Path(cwd).exists()

# ---------- lịch sử dồn thành một văn bản ----------

def test_a_transcript_is_the_turns_with_their_roles():
    assert render_transcript([{"role": "user", "content": "a"}]) == "### user\na"
    assert render_transcript([
        {"role": "user", "content": "a"}, {"role": "assistant", "content": "b"}, {"role": "user", "content": "c"},
    ]) == "### user\na\n\n### assistant\nb\n\n### user\nc"

def test_the_first_call_sends_only_the_rendered_message(make, fake_claude):
    msg = message("do it")
    make().receive(msg, ctx())
    assert fake_claude.calls()[0]["stdin"] == "### user\n" + render_message(msg, ctx())

def test_the_second_call_carries_the_earlier_exchange_in_order(make, fake_claude):
    first_reply = claude_ok(schema_message("lead_1", "report", "done"))
    adapter = make(first_reply)
    first, second = message("one", id_="msg_001"), message("two", id_="msg_002")
    adapter.receive(first, ctx())
    adapter.receive(second, ctx())
    assert fake_claude.calls()[1]["stdin"] == render_transcript([
        {"role": "user", "content": render_message(first, ctx())},
        {"role": "assistant", "content": output_text(schema_message("lead_1", "report", "done"))},
        {"role": "user", "content": render_message(second, ctx())},
    ])

def test_another_task_does_not_see_the_history_of_the_first(make, fake_claude):
    adapter = make()
    adapter.receive(message("FIRST-BODY", task_id="task_1"), ctx("task_1"))
    adapter.receive(message("second", task_id="task_2"), ctx("task_2"))
    assert "FIRST-BODY" not in fake_claude.calls()[1]["stdin"]

def test_untrusted_content_keeps_its_markers(make, fake_claude):
    make().receive(message(MARKER, trust=TrustLevel.UNTRUSTED_DATA, from_="doc_1"), ctx())
    stdin = fake_claude.calls()[0]["stdin"]
    assert "BEGIN-UNTRUSTED-" in stdin and "END-UNTRUSTED-" in stdin

def test_the_system_prompt_explains_the_transcript_format(make, fake_claude):
    make().receive(message(), ctx())
    argv = fake_claude.calls()[0]["argv"]
    assert "### user" in argv[argv.index("--system-prompt") + 1]

# ---------- đọc đầu ra ----------

def test_the_structured_output_becomes_the_proposed_items(make):
    adapter = make(claude_ok(schema_message("lead_1", "report", "done")))
    assert adapter.receive(message(), ctx()) == [{"kind": "message", "to": "lead_1", "type": "report", "body": "done"}]

def test_an_action_item_is_returned_with_its_arguments(make):
    adapter = make(claude_ok(schema_action("fs.write", path="workspace/src/a.py", content="x")))
    assert adapter.receive(message(), ctx()) == [
        {"kind": "action", "action": "fs.write", "args": {"path": "workspace/src/a.py", "content": "x"}}]

def test_no_items_is_a_valid_answer(make):
    assert make(claude_ok()).receive(message(), ctx()) == []

def test_the_result_text_is_used_when_there_is_no_structured_output(make):
    adapter = make(claude_json(result=output_text(schema_message("lead_1", "report", "from result"))))
    assert adapter.receive(message(), ctx())[0]["body"] == "from result"

def test_the_structured_output_wins_over_the_result_text(make):
    adapter = make(claude_json(structured={"outputs": [schema_message("lead_1", "report", "structured")]},
                               result=output_text(schema_message("lead_1", "report", "text"))))
    assert adapter.receive(message(), ctx())[0]["body"] == "structured"

@pytest.mark.parametrize("stdout", [
    claude_json(result="not json"),
    claude_json(result=5),
    claude_json(),
    claude_json(structured=["x"], result=output_text()),
    claude_json(structured={"outputs": "x"}),
    claude_json(structured={"outputs": [{"kind": "other"}]}),
    json.dumps({"result": output_text()}),
    json.dumps({"is_error": False}),
    "{}",
    "[]",
    '"text"',
    "5",
    "null",
    "not json at all",
])
def test_an_answer_that_is_not_in_the_expected_format_is_bad_output(make, stdout):
    assert receive_code(make(stdout)) == "bad_output"

@pytest.mark.parametrize("stdout, returncode, code", [
    (claude_json(is_error=True, result="Not logged in", api_error="no_credential"), 1, "unavailable"),
    (claude_json(is_error=True, result="x", terminal_reason="api_error", api_error_status=404), 1, "model_rejected"),
    (claude_json(is_error=True, result="x", terminal_reason="api_error", api_error_status=500), 1, "unavailable"),
    (claude_json(is_error=True, result="x", api_error_status=429), 1, "unavailable"),
    (claude_json(is_error=True, result="x"), 0, "unavailable"),
    (claude_ok(schema_message("lead_1")).replace('"is_error": false', '"is_error": true'), 0, "unavailable"),
    (claude_json(structured={"outputs": []}, result=output_text(), api_error="overloaded"), 0, "unavailable"),
    (claude_json(structured={"outputs": []}, result=output_text(), subtype="error_max_turns"), 0, "unavailable"),
    (claude_ok(), 1, "unavailable"),
    ("not json at all", 1, "unavailable"),
    ("", 1, "unavailable"),
    ("", 0, "bad_output"),
])
def test_a_failure_of_the_program_is_reported_by_its_kind(make, stdout, returncode, code):
    assert receive_code(make((stdout, returncode))) == code

def test_a_call_that_takes_too_long_times_out(make):
    adapter = make(("{}", 0, 30), timeout=1)
    assert receive_code(adapter) == "timeout"

def test_too_much_output_is_refused(make):
    assert receive_code(make("x" * 1_100_000)) == "bad_output"

def test_a_program_that_vanishes_after_construction_is_unavailable(make, fake_claude):
    adapter = make()
    os.remove(fake_claude.path)
    assert receive_code(adapter) == "unavailable"

@pytest.mark.parametrize("stdout, returncode", [
    (claude_json(is_error=True, result=MARKER, api_error=MARKER), 1),
    (claude_json(result=MARKER), 0),
    (MARKER, 0),
])
def test_errors_and_the_log_never_copy_what_the_program_printed(make, events, stdout, returncode):
    adapter = make((stdout, returncode))
    with pytest.raises(AdapterError) as info:
        adapter.receive(message(), ctx())
    assert MARKER not in str(info.value) and MARKER not in info.value.detail
    assert MARKER not in json.dumps(events("adapter_call"))

# ---------- log, ngân sách, ngắt mạch ----------

def test_every_call_is_logged_with_the_model_and_effort_but_no_content(make, events):
    make(claude_ok(schema_message("lead_1", "report", MARKER))).receive(message(MARKER), ctx())
    (entry,) = [e["data"] for e in events("adapter_call")]
    assert set(entry) == CALL_KEYS
    assert (entry["agent"], entry["kind"], entry["model"], entry["effort"]) == ("coder_1", "claude-cli", "claude-sonnet-5-5", "medium")
    assert (entry["called"], entry["ok"], entry["error_code"]) == (True, True, None)
    assert MARKER not in json.dumps(entry)

def test_a_failed_call_is_logged_with_its_code(make, events):
    adapter = make((claude_json(is_error=True, result="x", api_error="no_credential"), 1))
    assert receive_code(adapter) == "unavailable"
    (entry,) = [e["data"] for e in events("adapter_call")]
    assert (entry["ok"], entry["error_code"]) == (False, "unavailable")

def test_the_call_budget_stops_the_program_from_being_started(make, fake_claude):
    adapter = make(max_calls=1)
    adapter.receive(message(), ctx())
    assert receive_code(adapter) == "budget_exhausted"
    assert len(fake_claude.calls()) == 1

def test_three_failures_in_a_row_open_the_circuit_and_stop_calling(make, fake_claude):
    adapter = make((claude_json(is_error=True, result="x"), 1))
    assert [receive_code(adapter) for _ in range(3)] == ["unavailable"] * 3
    assert receive_code(adapter) == "circuit_open"
    assert len(fake_claude.calls()) == 3

# ---------- cờ --effort và lệnh model ----------

def test_the_effort_flag_changes_the_effort_of_a_claude_agent(make, log):
    adapter = make()
    apply_overrides({"coder_1": adapter}, log, {}, {"coder_1": "high"})
    assert adapter.effort == "high"

def test_ultra_is_refused_for_a_claude_agent_unless_allowed(make, log):
    adapter = make()
    assert code_of(apply_overrides, {"coder_1": adapter}, log, {}, {"coder_1": "ultra"}) == "effort_not_allowed"
    assert adapter.effort == "medium"

# ---------- hủy lần gọi (7b-4) ----------

def test_a_cancel_stops_a_running_claude_call_and_logs_it(make, events):
    adapter = make((claude_ok(), 0, 30), timeout=60)
    timer = threading.Timer(0.5, adapter.cancel)
    timer.start()
    started = time.monotonic()
    try:
        assert receive_code(adapter) == "cancelled"
    finally:
        timer.cancel()
    assert time.monotonic() - started < 10
    (entry,) = [e["data"] for e in events("adapter_call")]
    assert (entry["called"], entry["ok"], entry["error_code"]) == (True, False, "cancelled")

def test_after_a_cancel_claude_is_never_started_again(fake_claude, make):
    adapter = make()
    adapter.cancel()
    assert [receive_code(adapter) for _ in range(2)] == ["cancelled"] * 2
    assert fake_claude.calls() == []

# ---------- token (quyết định #11) ----------

USAGE = {"input_tokens": 2, "cache_creation_input_tokens": 2462, "cache_read_input_tokens": 649, "output_tokens": 4}
INPUT_FIELDS = ["input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"]
MISSING = object()

def ok_with(usage, *items):
    return claude_json(structured={"outputs": list(items)}, result=output_text(*items), usage=usage)

def usage_with(field, value):
    usage = dict(USAGE)
    if value is MISSING:
        del usage[field]
    else:
        usage[field] = value
    return usage

def tokens_logged(events):
    (entry,) = [e["data"] for e in events("adapter_call")]
    return entry["input_tokens"], entry["output_tokens"]

def test_the_three_input_counts_are_added_and_the_output_count_is_taken_as_is(make, events):
    make(ok_with(USAGE)).receive(message(), ctx())
    assert tokens_logged(events) == (3113, 4)

def test_a_reply_without_usage_logs_null_tokens(make, events):
    make(claude_ok()).receive(message(), ctx())
    assert tokens_logged(events) == (None, None)

@pytest.mark.parametrize("usage", ["x", [], 5, None, True, [USAGE]])
def test_a_usage_that_is_not_an_object_logs_null_tokens(make, events, usage):
    make(ok_with(usage)).receive(message(), ctx())
    assert tokens_logged(events) == (None, None)

@pytest.mark.parametrize("field", INPUT_FIELDS)
@pytest.mark.parametrize("bad", [MISSING, -1, True, 1.5, "7", None, [1]])
def test_one_bad_input_count_makes_the_input_total_null_and_keeps_the_output(make, events, field, bad):
    make(ok_with(usage_with(field, bad))).receive(message(), ctx())
    assert tokens_logged(events) == (None, 4)

@pytest.mark.parametrize("bad", [MISSING, -1, True, 1.5, "7", None])
def test_a_bad_output_count_is_null_and_keeps_the_input_total(make, events, bad):
    make(ok_with(usage_with("output_tokens", bad))).receive(message(), ctx())
    assert tokens_logged(events) == (3113, None)

def test_zero_counts_are_kept(make, events):
    usage = {"input_tokens": 0, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0, "output_tokens": 0}
    make(ok_with(usage)).receive(message(), ctx())
    assert tokens_logged(events) == (0, 0)

def test_other_usage_fields_are_ignored_and_never_logged(make, events):
    usage = dict(USAGE, service_tier=MARKER, iterations=[{"input_tokens": 99}], output_tokens_details={"thinking_tokens": 5})
    make(ok_with(usage)).receive(message(), ctx())
    assert tokens_logged(events) == (3113, 4)
    assert MARKER not in json.dumps(events("adapter_call"))

def test_a_failed_call_logs_null_tokens_even_if_usage_is_present(make, events):
    adapter = make((claude_json(is_error=True, result="x", api_error="no_credential", usage=USAGE), 1))
    assert receive_code(adapter) == "unavailable"
    assert tokens_logged(events) == (None, None)

def test_tokens_are_logged_when_the_answer_is_not_usable(make, events):
    adapter = make(claude_json(result="this is not JSON", usage=USAGE))
    assert receive_code(adapter) == "bad_output"
    assert tokens_logged(events) == (3113, 4)

# ---------- số lượt model trong một lần gọi (3.65) ----------

def turns_logged(events):
    (entry,) = [e["data"] for e in events("adapter_call")]
    return entry["turns"]

@pytest.mark.parametrize("turns", [1, 2])
def test_the_turn_count_of_the_program_is_logged(make, events, turns):
    make(claude_json(structured={"outputs": []}, num_turns=turns, usage=USAGE)).receive(message(), ctx())
    assert turns_logged(events) == turns
    assert tokens_logged(events) == (3113, 4)

def test_the_turn_count_is_logged_when_the_answer_is_plain_text(make, events):
    make(claude_json(result=output_text(), num_turns=2)).receive(message(), ctx())
    assert turns_logged(events) == 2

def test_a_reply_without_a_turn_count_logs_null_and_still_works(make, events):
    data = json.loads(claude_ok())
    del data["num_turns"]
    make(json.dumps(data)).receive(message(), ctx())
    assert turns_logged(events) is None

def test_a_failed_program_logs_null_turns(make, events):
    adapter = make((claude_json(is_error=True, result="x", num_turns=4), 1))
    assert receive_code(adapter) == "unavailable"
    assert turns_logged(events) is None

def test_the_model_is_told_to_answer_through_the_tool_and_not_as_text():
    # 3.76: viết thành chữ thì CLI bắt gọi `StructuredOutput` và model phải trả lời lại từ đầu.
    assert "StructuredOutput" in ANSWER_NOTE and "exactly once" in ANSWER_NOTE and "Never write it as text" in ANSWER_NOTE
