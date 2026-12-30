import json
import os
import threading
import time
from pathlib import Path
import pytest
from fakes import codex_catalog, codex_events, codex_failed, codex_model, codex_ok, output_text, schema_action, schema_message
from harness.adapter import AgentContext
from harness.claude_cli import TRANSCRIPT_NOTE, render_transcript
from harness.codex_cli import CodexCliAdapter
import harness.codex_cli as codex_cli
from harness.console import apply_overrides
from harness.llm import OUTPUT_SCHEMA, AdapterError, build_system_prompt, render_message
from harness.roles import Role
from harness.schema import Message, MessageType, TrustLevel

MARKER = "SECRET-MARKER-123"
ACTIONS = ("fs.read", "fs.write", "msg.send")
CALL_KEYS = {"agent", "kind", "model", "effort", "task_id", "called", "ok", "error_code",
             "duration_ms", "prompt_chars", "output_chars", "input_tokens", "output_tokens", "turns"}
# Không do harness truyền: macOS tự thêm biến đầu cho tiến trình con, còn Python (chương trình giả) tự đặt `LC_CTYPE`.
_SYSTEM_ENV = {"__CF_USER_TEXT_ENCODING", "LC_CTYPE"}
ARGV_HEAD = [
    "exec", "--ephemeral", "--skip-git-repo-check", "--ignore-rules", "--ignore-user-config",
    "--disable", "apps", "--disable", "browser_use", "--disable", "browser_use_external",
    "--disable", "browser_use_full_cdp_access", "--disable", "shell_tool", "--disable", "view_image", "--disable", "sleep_tool",
    "--config", 'default_permissions="harness"', "--config", 'permissions.harness.filesystem={":minimal"="read"}',
    "--config", "permissions.harness.network.enabled=false", "--config", 'model_catalog_json="catalog.json"',
    "--config", 'approval_policy="never"', "--config", 'web_search="disabled"',
    "--config", 'model_instructions_file="instructions.md"', "--config", "agents.enabled=false",
    "--config", "skills.include_instructions=false", "--config", "include_environment_context=false",
]

def message(body="hello", from_="human", type_=MessageType.TASK, trust=TrustLevel.HUMAN, task_id="task_1", hop=0, id_="msg_001"):
    return Message(id=id_, from_=from_, to="lead_1", type=type_, trust=trust, body=body, refs=(), task_id=task_id, hop=hop)

def ctx(task="task_1"):
    return AgentContext(agent_id="lead_1", role=Role.LEAD, task_id=task, tainted=False)

@pytest.fixture
def make(log, fake_codex):
    def build(*replies, **kwargs):
        for reply in replies:
            if isinstance(reply, tuple):
                fake_codex.queue(reply[0], returncode=reply[1], sleep=reply[2] if len(reply) > 2 else 0)
            else:
                fake_codex.queue(reply)
        options = {"agent_id": "lead_1", "role": Role.LEAD, "model": "gpt-6.2-sol", "effort": "medium",
                   "actions": ACTIONS, "log": log, "executable": fake_codex.path}
        options.update(kwargs)
        return CodexCliAdapter(**options)
    return build

def code_of(call, *args, **kwargs):
    with pytest.raises(AdapterError) as info:
        call(*args, **kwargs)
    return info.value.code

def receive_code(adapter):
    return code_of(adapter.receive, message(), ctx())

def agent_message(text):
    return {"type": "item.completed", "item": {"id": "item_0", "type": "agent_message", "text": text}}

STARTED = [{"type": "thread.started", "thread_id": "t1"}, {"type": "turn.started"}]
COMPLETED = {"type": "turn.completed", "usage": {"input_tokens": 1, "output_tokens": 1}}

# ---------- cấu hình ----------

def test_the_adapter_is_a_codex_cli_adapter(make):
    adapter = make()
    assert adapter.describe()["kind"] == "codex-cli"
    assert (adapter.model, adapter.effort) == ("gpt-6.2-sol", "medium")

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

def test_the_default_executable_is_codex_found_on_the_path(log, fake_codex, monkeypatch):
    monkeypatch.setenv("PATH", fake_codex.dir)
    adapter = CodexCliAdapter(agent_id="lead_1", role=Role.LEAD, model="m1", effort="low", actions=ACTIONS, log=log)
    adapter.receive(message(), ctx())
    assert len(fake_codex.calls()) == 1

def test_a_relative_executable_still_works_because_it_is_resolved_up_front(log, fake_codex, monkeypatch):
    monkeypatch.chdir(fake_codex.dir)
    adapter = CodexCliAdapter(agent_id="lead_1", role=Role.LEAD, model="m1", effort="low", actions=ACTIONS, log=log,
                              executable="./codex")
    adapter.receive(message(), ctx())
    assert len(fake_codex.calls()) == 1

def test_no_codex_on_the_path_is_refused(log, tmp_path, monkeypatch):
    (tmp_path / "empty").mkdir()
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    assert code_of(CodexCliAdapter, agent_id="lead_1", role=Role.LEAD, model="m1", effort="low", actions=ACTIONS, log=log) == "bad_config"

# ---------- lệnh gọi ----------

def test_the_command_line_is_exactly_the_documented_one(make, fake_codex):
    make().receive(message(), ctx())
    assert fake_codex.calls()[0]["argv"] == ARGV_HEAD + [
        "-m", "gpt-6.2-sol", "--config", 'model_reasoning_effort="medium"', "--output-schema", "schema.json",
        "--json", "--color", "never", "-",
    ]

def test_a_changed_model_and_effort_apply_from_the_next_call(make, fake_codex):
    adapter = make()
    adapter.receive(message(), ctx())
    adapter.set_model("gpt-6.2-terra", "high")
    adapter.receive(message(), ctx())
    first, second = (call["argv"] for call in fake_codex.calls())
    assert (first[first.index("-m") + 1], 'model_reasoning_effort="medium"' in first) == ("gpt-6.2-sol", True)
    assert (second[second.index("-m") + 1], 'model_reasoning_effort="high"' in second) == ("gpt-6.2-terra", True)

@pytest.mark.parametrize("flag", [
    "--dangerously-bypass-approvals-and-sandbox", "--yolo", "--trust", "--full-auto", "--add-dir", "--search",
    "resume", "--last",
])
def test_dangerous_or_session_flags_are_never_passed(make, fake_codex, flag):
    make().receive(message(), ctx())
    assert flag not in fake_codex.calls()[0]["argv"]

@pytest.mark.parametrize("word", ["login", "logout", "mcp", "apply", "cloud", "sandbox", "features"])
def test_no_account_or_config_subcommand_is_ever_run(make, fake_codex, word):
    make().receive(message(), ctx())
    assert word not in fake_codex.calls()[0]["argv"]

def test_the_subcommand_is_exec_and_only_the_minimal_system_files_are_readable(make, fake_codex):
    make().receive(message(), ctx())
    argv = fake_codex.calls()[0]["argv"]
    assert argv[0] == "exec"
    assert [item for item in argv if item.startswith(("permissions.", "default_permissions"))] == [
        'default_permissions="harness"', 'permissions.harness.filesystem={":minimal"="read"}', "permissions.harness.network.enabled=false"]

def test_the_sandbox_flag_is_not_passed_because_it_overrides_the_profile(make, fake_codex):
    make().receive(message(), ctx())
    assert [item for item in fake_codex.calls()[0]["argv"] if item.startswith(("--sandbox", "-s", "sandbox_mode"))] == []

def test_the_schema_the_instructions_and_the_catalog_are_the_only_files_and_are_private(make, fake_codex):
    make().receive(message(), ctx())
    files = fake_codex.calls()[0]["files"]
    assert sorted(files) == ["catalog.json", "instructions.md", "schema.json"]
    assert json.loads(files["schema.json"]["content"]) == OUTPUT_SCHEMA
    assert {file["mode"] for file in files.values()} == {0o600}

def instructions(fake_codex, call=0):
    return fake_codex.calls()[call]["files"]["instructions.md"]["content"]

def test_the_instructions_are_short_and_ask_for_json_without_tools(make, fake_codex):
    make().receive(message(), ctx())
    text = instructions(fake_codex)
    assert text.strip() and len(text) <= 500
    assert "JSON" in text and "Do not use any tool" in text

def test_the_instructions_are_the_same_for_every_call_and_hold_nothing_of_the_conversation(make, fake_codex):
    adapter = make()
    adapter.receive(message(), ctx())
    adapter.receive(message(MARKER, task_id="task_2"), ctx("task_2"))
    assert instructions(fake_codex, 0) == instructions(fake_codex, 1)
    assert MARKER in fake_codex.calls()[1]["stdin"] and MARKER not in instructions(fake_codex, 1)

def test_the_system_prompt_and_the_message_go_in_through_stdin_never_the_arguments(make, fake_codex):
    make().receive(message(MARKER), ctx())
    call = fake_codex.calls()[0]
    assert MARKER in call["stdin"]
    assert not any(MARKER in item for item in call["argv"])
    assert not any(build_system_prompt(Role.LEAD, ACTIONS)[:40] in item for item in call["argv"])

def test_stdin_is_the_system_prompt_then_the_note_then_the_transcript(make, fake_codex):
    msg = message("do it")
    make().receive(msg, ctx())
    expected = (build_system_prompt(Role.LEAD, ACTIONS) + "\n" + TRANSCRIPT_NOTE + "\n\n"
                + render_transcript([{"role": "user", "content": render_message(msg, ctx())}]))
    assert fake_codex.calls()[0]["stdin"] == expected

def test_the_system_prompt_comes_from_the_peers_of_the_context(make, fake_codex):
    peers = (("coder_1", Role.CODER),)
    make().receive(message(), AgentContext(agent_id="lead_1", role=Role.LEAD, task_id="task_1", peers=peers))
    assert fake_codex.calls()[0]["stdin"].startswith(build_system_prompt(Role.LEAD, ACTIONS, peers) + "\n")

def test_codex_is_not_told_about_a_tool_only_claude_has(make, fake_codex):
    make().receive(message(), ctx())
    assert "StructuredOutput" not in fake_codex.calls()[0]["stdin"]

# ---------- danh mục model rút gọn (bỏ công cụ của Codex) ----------

def sent_catalog(fake_codex, call=0):
    return json.loads(fake_codex.calls()[call]["files"]["catalog.json"]["content"])

def test_the_catalog_holds_only_the_model_in_use_without_its_tools(make, fake_codex):
    make().receive(message(), ctx())
    assert sent_catalog(fake_codex) == {"models": [codex_model(apply_patch_tool_type=None, tool_mode=None, experimental_supported_tools=[])]}

def test_the_catalog_comes_from_the_installed_program_without_a_refresh(make, fake_codex):
    make().receive(message(MARKER), ctx())
    asked, = fake_codex.catalog_calls()
    assert (asked["argv"], asked["stdin"]) == (["debug", "models", "--bundled"], "")
    assert set(asked["env"]) - _SYSTEM_ENV == {"PATH", "HOME"}

def test_the_catalog_follows_a_changed_model(make, fake_codex):
    adapter = make()
    adapter.receive(message(), ctx())
    adapter.set_model("gpt-6.2-terra", "high")
    adapter.receive(message(), ctx())
    assert [sent_catalog(fake_codex, call)["models"][0]["slug"] for call in (0, 1)] == ["gpt-6.2-sol", "gpt-6.2-terra"]

def test_a_catalog_larger_than_a_model_answer_is_read(make, fake_codex):
    fake_codex.catalog(codex_catalog(codex_model("other", padding="x" * 1_100_000), codex_model()))
    make().receive(message(), ctx())
    assert [model["slug"] for model in sent_catalog(fake_codex)["models"]] == ["gpt-6.2-sol"]

def test_a_model_without_one_of_the_fields_is_still_used(make, fake_codex):
    plain = {key: value for key, value in codex_model().items() if key != "tool_mode"}
    fake_codex.catalog(codex_catalog(codex_model("other"), plain))
    make().receive(message(), ctx())
    assert sent_catalog(fake_codex)["models"][0]["tool_mode"] is None

def test_a_model_missing_from_the_catalog_is_refused_before_any_call(make, fake_codex):
    fake_codex.catalog(codex_catalog(codex_model("other")))
    assert receive_code(make()) == "bad_model"
    assert fake_codex.calls() == []

@pytest.mark.parametrize("stdout, returncode", [
    (codex_catalog(codex_model()), 1),
    ("", 0),
    ("not json " + MARKER, 0),
    ("[" * 100_000, 0),
    ("[]", 0),
    ("{}", 0),
    ('{"models": {}}', 0),
    ('{"models": [5]}', 0),
    *[(codex_catalog({k: v for k, v in codex_model().items() if k != name}), 0)
      for name in ("apply_patch_tool_type", "tool_mode", "experimental_supported_tools")],
])
def test_a_catalog_that_cannot_be_trimmed_stops_the_call(make, fake_codex, stdout, returncode):
    fake_codex.catalog(stdout, returncode=returncode)
    with pytest.raises(AdapterError) as info:
        make().receive(message(), ctx())
    assert info.value.code == "unavailable" and MARKER not in info.value.detail
    assert fake_codex.calls() == []

def test_a_cancel_while_the_catalog_is_read_stops_the_call(make, fake_codex):
    fake_codex.catalog(codex_catalog(codex_model()), sleep=30)
    adapter = make(timeout=60)
    timer = threading.Timer(0.5, adapter.cancel)
    timer.start()
    started = time.monotonic()
    assert receive_code(adapter) == "cancelled"
    assert time.monotonic() - started < 10
    assert fake_codex.calls() == []

def test_reading_the_catalog_has_its_own_short_time_limit(make, fake_codex, monkeypatch):
    monkeypatch.setattr(codex_cli, "_CATALOG_TIMEOUT", 1)
    fake_codex.catalog(codex_catalog(codex_model()), sleep=30)
    started = time.monotonic()
    assert receive_code(make(timeout=20)) == "timeout"
    assert time.monotonic() - started < 10
    assert fake_codex.calls() == []

# ---------- môi trường và thư mục ----------

def test_the_child_sees_only_path_and_home(make, fake_codex, monkeypatch):
    monkeypatch.setenv("USER", "tester")
    make().receive(message(), ctx())
    assert set(fake_codex.calls()[0]["env"]) - _SYSTEM_ENV == {"PATH", "HOME"}

@pytest.mark.parametrize("name", ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "CODEX_API_KEY", "CODEX_HOME"])
def test_secrets_and_settings_in_the_environment_do_not_reach_the_child(make, fake_codex, monkeypatch, name):
    monkeypatch.setenv(name, MARKER)
    make().receive(message(), ctx())
    assert MARKER not in json.dumps(fake_codex.calls()[0]["env"])

def test_the_child_runs_in_a_temporary_directory_that_is_removed(make, fake_codex):
    make().receive(message(), ctx())
    cwd = fake_codex.calls()[0]["cwd"]
    assert cwd != os.getcwd()
    assert not Path(cwd).exists()

# ---------- lịch sử dồn thành một văn bản ----------

def test_the_second_call_carries_the_earlier_exchange_in_order(make, fake_codex):
    adapter = make(codex_ok(schema_message("coder_1", "report", "done")))
    first, second = message("one", id_="msg_001"), message("two", id_="msg_002")
    adapter.receive(first, ctx())
    adapter.receive(second, ctx())
    assert fake_codex.calls()[1]["stdin"].endswith("\n\n" + render_transcript([
        {"role": "user", "content": render_message(first, ctx())},
        {"role": "assistant", "content": output_text(schema_message("coder_1", "report", "done"))},
        {"role": "user", "content": render_message(second, ctx())},
    ]))

def test_another_task_does_not_see_the_history_of_the_first(make, fake_codex):
    adapter = make()
    adapter.receive(message("FIRST-BODY", task_id="task_1"), ctx("task_1"))
    adapter.receive(message("second", task_id="task_2"), ctx("task_2"))
    assert "FIRST-BODY" not in fake_codex.calls()[1]["stdin"]

def test_untrusted_content_keeps_its_markers(make, fake_codex):
    make().receive(message(MARKER, trust=TrustLevel.UNTRUSTED_DATA, from_="doc_1"), ctx())
    stdin = fake_codex.calls()[0]["stdin"]
    assert "BEGIN-UNTRUSTED-" in stdin and "END-UNTRUSTED-" in stdin

# ---------- đọc đầu ra ----------

def test_the_agent_message_becomes_the_proposed_items(make):
    adapter = make(codex_ok(schema_message("coder_1", "report", "done")))
    assert adapter.receive(message(), ctx()) == [{"kind": "message", "to": "coder_1", "type": "report", "body": "done"}]

def test_an_action_item_is_returned_with_its_arguments(make):
    adapter = make(codex_ok(schema_action("fs.write", path="workspace/src/a.py", content="x")))
    assert adapter.receive(message(), ctx()) == [
        {"kind": "action", "action": "fs.write", "args": {"path": "workspace/src/a.py", "content": "x"}}]

def test_no_items_is_a_valid_answer(make):
    assert make(codex_ok()).receive(message(), ctx()) == []

def test_the_last_agent_message_wins(make):
    stdout = codex_events(*STARTED, agent_message(output_text(schema_message("coder_1", "report", "first"))),
                          agent_message(output_text(schema_message("coder_1", "report", "last"))), COMPLETED)
    assert make(stdout).receive(message(), ctx())[0]["body"] == "last"

def test_a_warning_item_is_not_a_failure_and_not_an_answer(make):
    warning = {"type": "item.completed", "item": {"id": "w", "type": "error", "message": "Model metadata not found."}}
    stdout = codex_events(STARTED[0], warning, STARTED[1], agent_message(output_text(schema_message("coder_1", "report", "ok"))), COMPLETED)
    assert make(stdout).receive(message(), ctx())[0]["body"] == "ok"

def test_other_items_and_unknown_events_are_ignored(make):
    command = {"type": "item.completed", "item": {"id": "c", "type": "command_execution", "command": "ls"}}
    stdout = codex_events(*STARTED, command, {"type": "future.event"}, agent_message(output_text()), COMPLETED)
    assert make(stdout).receive(message(), ctx()) == []

def test_an_item_of_another_kind_after_the_answer_is_not_taken_for_the_answer(make):
    later = {"type": "item.completed", "item": {"id": "r", "type": "reasoning", "text": output_text(schema_message("coder_1", "report", "wrong"))}}
    stdout = codex_events(*STARTED, agent_message(output_text(schema_message("coder_1", "report", "right"))), later, COMPLETED)
    assert make(stdout).receive(message(), ctx())[0]["body"] == "right"

@pytest.mark.parametrize("mark", ["\u2028", "\u2029", "\x85"])
def test_a_separator_of_unicode_inside_the_answer_does_not_cut_the_line(make, mark):
    events = [*STARTED, agent_message(output_text(schema_message("coder_1", "report", "aMARKb")).replace("MARK", mark)), COMPLETED]
    raw = "\n".join(json.dumps(event, ensure_ascii=False) for event in events)
    assert mark in raw and make(raw).receive(message(), ctx())[0]["body"] == f"a{mark}b"

def test_lines_that_end_the_windows_way_are_read(make):
    raw = codex_ok(schema_message("coder_1", "report", "ok")).replace("\n", "\r\n")
    assert make(raw).receive(message(), ctx())[0]["body"] == "ok"

def test_blank_lines_in_the_output_are_ignored(make):
    stdout = "\n" + codex_ok().replace("\n", "\n\n")
    assert make(stdout).receive(message(), ctx()) == []

@pytest.mark.parametrize("stdout", [
    codex_events(*STARTED, COMPLETED),
    codex_events(*STARTED, agent_message(output_text())),
    codex_events(*STARTED, agent_message("not json"), COMPLETED),
    codex_events(*STARTED, agent_message(json.dumps({"outputs": "x"})), COMPLETED),
    codex_events(*STARTED, agent_message(json.dumps({"outputs": [{"kind": "other"}]})), COMPLETED),
    codex_events(*STARTED, agent_message(5), COMPLETED),
    codex_events(*STARTED, {"type": "item.completed", "item": "x"}, COMPLETED),
    codex_events(*STARTED, {"type": "item.completed"}, COMPLETED),
    codex_events(*STARTED, {"type": "item.completed", "item": {"type": "agent_message"}}, COMPLETED),
    codex_events(*STARTED, {"item": {"type": "agent_message", "text": output_text()}}, COMPLETED),
    codex_events(5),
    codex_events([1, 2]),
    codex_ok() + "not json at all\n",
    "not json at all",
    "{}",
    "[]",
    "",
])
def test_an_answer_that_is_not_in_the_expected_format_is_bad_output(make, stdout):
    assert receive_code(make(stdout)) == "bad_output"

@pytest.mark.parametrize("stdout, returncode, code", [
    (codex_failed("x"), 1, "unavailable"),
    (codex_failed("x"), 0, "unavailable"),
    (codex_failed("The 'm' model is not supported when using Codex with a ChatGPT account."), 1, "unavailable"),
    (codex_events(*STARTED, {"type": "error", "message": "x"}), 1, "unavailable"),
    (codex_events(*STARTED, {"type": "turn.failed", "error": {"message": "x"}}), 1, "unavailable"),
    (codex_events(*STARTED, agent_message(output_text()), {"type": "turn.failed", "error": {}}), 0, "unavailable"),
    (codex_events(*STARTED, agent_message(output_text()), {"type": "error", "message": "x"}, COMPLETED), 0, "unavailable"),
    (codex_ok(), 1, "unavailable"),
    ("not json at all", 1, "unavailable"),
    ("", 1, "unavailable"),
])
def test_a_failure_of_the_program_is_reported_as_unavailable(make, stdout, returncode, code):
    assert receive_code(make((stdout, returncode))) == code

def test_a_call_that_takes_too_long_times_out(make):
    adapter = make(("{}", 0, 30), timeout=1)
    assert receive_code(adapter) == "timeout"

def test_too_much_output_is_refused(make):
    assert receive_code(make("x" * 1_100_000)) == "bad_output"

def test_a_program_that_vanishes_after_construction_is_unavailable(make, fake_codex):
    adapter = make()
    os.remove(fake_codex.path)
    assert receive_code(adapter) == "unavailable"

@pytest.mark.parametrize("stdout, returncode", [
    (codex_failed(MARKER), 1),
    (codex_events(*STARTED, {"type": "error", "message": MARKER}), 0),
    (codex_events(*STARTED, agent_message(MARKER), COMPLETED), 0),
    (MARKER, 0),
    (MARKER, 1),
])
def test_errors_and_the_log_never_copy_what_the_program_printed(make, events, stdout, returncode):
    adapter = make((stdout, returncode))
    with pytest.raises(AdapterError) as info:
        adapter.receive(message(), ctx())
    assert MARKER not in str(info.value) and MARKER not in info.value.detail
    assert MARKER not in json.dumps(events("adapter_call"))

# ---------- log, ngân sách, ngắt mạch ----------

def test_every_call_is_logged_with_the_model_and_effort_but_no_content(make, events):
    make(codex_ok(schema_message("coder_1", "report", MARKER))).receive(message(MARKER), ctx())
    (entry,) = [e["data"] for e in events("adapter_call")]
    assert set(entry) == CALL_KEYS
    assert (entry["agent"], entry["kind"], entry["model"], entry["effort"]) == ("lead_1", "codex-cli", "gpt-6.2-sol", "medium")
    assert (entry["called"], entry["ok"], entry["error_code"]) == (True, True, None)
    assert MARKER not in json.dumps(entry)

def test_a_failed_call_is_logged_with_its_code(make, events):
    adapter = make((codex_failed("x"), 1))
    assert receive_code(adapter) == "unavailable"
    (entry,) = [e["data"] for e in events("adapter_call")]
    assert (entry["ok"], entry["error_code"]) == (False, "unavailable")
    assert entry["input_tokens"] is entry["output_tokens"] is None

def test_the_call_budget_stops_the_program_from_being_started(make, fake_codex):
    adapter = make(max_calls=1)
    adapter.receive(message(), ctx())
    assert receive_code(adapter) == "budget_exhausted"
    assert len(fake_codex.calls()) == 1

def test_three_failures_in_a_row_open_the_circuit_and_stop_calling(make, fake_codex):
    adapter = make((codex_failed("x"), 1))
    assert [receive_code(adapter) for _ in range(3)] == ["unavailable"] * 3
    assert receive_code(adapter) == "circuit_open"
    assert len(fake_codex.calls()) == 3

# ---------- cờ --effort ----------

def test_the_effort_flag_changes_the_effort_of_a_codex_agent(make, log):
    adapter = make()
    apply_overrides({"lead_1": adapter}, log, {}, {"lead_1": "high"})
    assert adapter.effort == "high"

def test_ultra_is_refused_for_a_codex_agent(make, log):
    adapter = make()
    assert code_of(apply_overrides, {"lead_1": adapter}, log, {}, {"lead_1": "ultra"}) == "effort_not_allowed"
    assert adapter.effort == "medium"

# ---------- hủy lần gọi (7b-4) ----------

def test_a_cancel_stops_a_running_codex_call_and_logs_it(make, events):
    adapter = make((codex_ok(), 0, 30), timeout=60)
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

def test_after_a_cancel_codex_is_never_started_again(fake_codex, make):
    adapter = make()
    adapter.cancel()
    assert [receive_code(adapter) for _ in range(2)] == ["cancelled"] * 2
    assert fake_codex.calls() == []

# ---------- #11: token trong adapter_call ----------

@pytest.mark.parametrize("fields, expected", [
    ({"usage": {"input_tokens": 101, "cached_input_tokens": 70, "output_tokens": 9}}, (101, 9)),
    ({"usage": {"input_tokens": 0, "output_tokens": 0}}, (0, 0)),
    ({"usage": {"input_tokens": 5}}, (5, None)),
    ({"usage": {"output_tokens": 3, "cached_input_tokens": 2}}, (None, 3)),
    ({}, (None, None)),
    ({"usage": None}, (None, None)),
    ({"usage": [MARKER]}, (None, None)),
])
def test_token_counts_come_only_from_turn_completed(make, events, fields, expected):
    text = output_text(schema_message("coder_1", "report", "done"))
    noise = {"type": "future.event", "usage": {"input_tokens": 88, "output_tokens": 99}}
    stdout = codex_events(*STARTED, noise, agent_message(text), {"type": "turn.completed", **fields})
    assert make(stdout).receive(message(), ctx())[0]["body"] == "done"
    entry, = events("adapter_call")
    data = entry["data"]
    assert (data["input_tokens"], data["output_tokens"]) == expected
    assert all(v is None or type(v) is int for v in (data["input_tokens"], data["output_tokens"]))
    assert MARKER not in json.dumps(entry)

@pytest.mark.parametrize("field", ["input_tokens", "output_tokens"])
@pytest.mark.parametrize("bad", [-1, True, 1.5, "7", MARKER])
def test_invalid_token_count_does_not_hide_the_other_count(make, events, field, bad):
    usage = {"input_tokens": 37, "output_tokens": 5, field: bad}
    stdout = codex_events(*STARTED, agent_message(output_text()), {"type": "turn.completed", "usage": usage})
    assert make(stdout).receive(message(), ctx()) == []
    entry, = events("adapter_call")
    data = entry["data"]
    assert data[field] is None
    other = "output_tokens" if field == "input_tokens" else "input_tokens"
    assert data[other] == usage[other]
    assert MARKER not in json.dumps(entry)

def test_bad_output_keeps_reported_token_counts(make, events):
    stdout = codex_events(*STARTED, agent_message(MARKER), COMPLETED)
    assert receive_code(make(stdout)) == "bad_output"
    entry, = events("adapter_call")
    data = entry["data"]
    assert (data["called"], data["error_code"]) == (True, "bad_output")
    assert (data["input_tokens"], data["output_tokens"]) == (1, 1)
    assert MARKER not in json.dumps(entry)

def test_budget_refusal_does_not_reuse_token_counts(make, events):
    adapter = make(codex_ok(), max_calls=1)
    adapter.receive(message(), ctx())
    assert receive_code(adapter) == "budget_exhausted"
    first, refused = [e["data"] for e in events("adapter_call")]
    assert (first["input_tokens"], first["output_tokens"]) == (16321, 14)
    assert (refused["called"], refused["error_code"]) == (False, "budget_exhausted")
    assert refused["input_tokens"] is refused["output_tokens"] is None
