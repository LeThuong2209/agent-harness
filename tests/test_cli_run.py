import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
import pytest
from fakes import claude_json, claude_ok, codex_failed, codex_ok, output_text, schema_action, schema_message
from harness.__main__ import _open_log
from harness.auditlog import verify
from harness.llm import build_system_prompt
from harness.roles import Role

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy" / "default.yaml"
MARKER = "SECRET-MARKER-123"
FILE = "workspace/src/a.py"

SCENARIO = f"""
version: 1
agents:
  - id: coder_1
    role: coder
    kind: mock
    script:
      - - {{kind: action, action: fs.delete, args: {{path: {FILE}}}}}
  - id: lead_1
    role: lead
    kind: mock
tasks:
  - to: coder_1
    task_id: task_1
    body: {MARKER}
"""

@pytest.fixture
def env(tmp_path):
    workspace = tmp_path / "ws"
    (workspace / "workspace" / "src").mkdir(parents=True)
    (workspace / FILE).write_text("x", encoding="utf-8")
    scenario = tmp_path / "scenario.yaml"
    scenario.write_text(SCENARIO, encoding="utf-8")
    scenario.chmod(0o600)
    return {"workspace": workspace, "scenario": scenario, "log": tmp_path / "run.log", "tmp": tmp_path}

def args_for(env, **override):
    values = {"policy": POLICY, "scenario": env["scenario"], "log": env["log"], "workspace": env["workspace"], **override}
    return ["run", values["policy"], "--scenario", values["scenario"], "--log", values["log"], "--workspace", values["workspace"]]

def run_cli(*args, stdin="", cwd=ROOT, env_extra=None):
    environment = {**os.environ, **(env_extra or {})}
    return subprocess.run(
        [sys.executable, "-m", "harness", *map(str, args)],
        cwd=cwd, input=stdin, capture_output=True, text=True, timeout=60, env=environment,
    )

class Session:
    """Chạy `harness run` và gõ lệnh từng dòng như người dùng; mọi lần chờ đều có hạn để test không treo."""
    def __init__(self, args, cwd=ROOT, env_extra=None):
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "harness", *map(str, args)],
            cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**os.environ, **(env_extra or {})},
        )
        self.lines = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for line in self.proc.stdout:
            self.lines.put(line.rstrip("\n"))
        self.lines.put(None)

    def send(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def read(self, timeout=20):
        return self.lines.get(timeout=timeout)

    def wait_for(self, predicate, timeout=20):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                line = self.lines.get(timeout=max(0.05, deadline - time.monotonic()))
            except queue.Empty:
                break
            if line is None:
                break
            if predicate(line):
                return line
        raise AssertionError("expected output did not arrive")

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            return self.proc.wait(timeout=20)
        finally:
            self.proc.kill()
            self.proc.stderr.close()

# ---------- chạy và thoát ----------

def test_quit_exits_0_and_leaves_an_intact_log(env):
    result = run_cli(*args_for(env), "--no-draft", stdin="quit\n")
    assert result.returncode == 0
    assert result.stderr == ""
    assert verify(env["log"]) > 0

def test_end_of_input_exits_0_after_the_queued_work(env):
    result = run_cli(*args_for(env), stdin="")
    assert result.returncode == 0
    assert verify(env["log"]) > 0

def test_the_verify_command_accepts_the_log_of_a_run(env):
    run_cli(*args_for(env), stdin="")
    assert run_cli("verify", env["log"]).returncode == 0

def test_unknown_commands_are_reported_and_the_run_goes_on(env):
    result = run_cli(*args_for(env), stdin="bogus\nquit\n")
    assert result.returncode == 0
    assert "error unknown_command" in result.stdout

def test_agent_and_task_text_is_not_echoed_by_the_harness(env):
    result = run_cli(*args_for(env), stdin="quit\n")
    assert result.returncode == 0
    assert MARKER not in result.stdout + result.stderr

# ---------- duyệt khi bus đang chạy ----------

def approve_the_pending_request(session):
    """Hỏi `pending` cho tới khi agent đã đề xuất (bus chạy cùng lúc), rồi duyệt; trả về dòng đã liệt kê."""
    line = None
    for _ in range(100):
        session.send("pending")
        line = session.wait_for(lambda text: text.startswith("act_") or text == "no pending requests")
        if line.startswith("act_"):
            break
        time.sleep(0.1)
    assert line.startswith("act_")
    action_id = line.split()[0]
    session.send(f"approve {action_id}")
    assert session.wait_for(lambda text: text.startswith("ok approve")) == f"ok approve {action_id} status=executed"
    return line

def test_a_request_can_be_approved_while_the_bus_is_running(env):
    session = Session([*args_for(env), "--no-draft"])
    try:
        assert "agent=coder_1" in approve_the_pending_request(session)
        session.send("quit")
    finally:
        code = session.close()
    assert code == 0
    assert not (env["workspace"] / FILE).exists()
    assert verify(env["log"]) > 0

def test_the_workspace_defaults_to_the_current_directory(env):
    session = Session(
        ["run", POLICY, "--scenario", env["scenario"], "--log", env["log"], "--no-draft"],
        cwd=env["workspace"], env_extra={"PYTHONPATH": str(ROOT)},
    )
    try:
        approve_the_pending_request(session)
        session.send("quit")
    finally:
        code = session.close()
    assert code == 0
    assert not (env["workspace"] / FILE).exists()

def test_undecodable_input_is_reported_as_a_bad_command_and_the_run_goes_on(env):
    result = subprocess.run(
        [sys.executable, "-m", "harness", *map(str, args_for(env))],
        cwd=ROOT, input=b"\xff\xfe\nquit\n", capture_output=True, timeout=60,
    )
    assert result.returncode == 0
    assert b"error unknown_command" in result.stdout

# ---------- lỗi cấu hình ----------

def test_missing_arguments_exit_2_with_usage():
    result = run_cli("run")
    assert result.returncode == 2
    assert "--scenario" in result.stderr

def test_missing_scenario_option_exits_2(env):
    result = run_cli("run", POLICY, "--log", env["log"], "--workspace", env["workspace"])
    assert result.returncode == 2
    assert "--scenario" in result.stderr

@pytest.mark.parametrize("extra", [["--bogus", "x"], ["extra_positional"], ["--log"]])
def test_unknown_or_incomplete_options_exit_2(env, extra):
    result = run_cli(*args_for(env), *extra)
    assert result.returncode == 2
    assert "--scenario" in result.stderr
    assert "Traceback" not in result.stderr

MALFORMED = {
    "option without a value": lambda env: ["run", POLICY, "--scenario"],
    "last option without a value": lambda env: [*args_for(env), "--workspace"],
    "repeated option": lambda env: [*args_for(env), "--log", str(env["log"])],
    "unknown option first": lambda env: ["run", "--bogus", "--scenario", str(env["scenario"])],
}

@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_malformed_run_lines_exit_2_with_usage(env, name):
    result = run_cli(*MALFORMED[name](env))
    assert result.returncode == 2
    assert "--scenario" in result.stderr
    assert "Traceback" not in result.stderr

def test_missing_policy_exits_2_with_its_code(env):
    result = run_cli(*args_for(env, policy=env["tmp"] / "nope.yaml"))
    assert result.returncode == 2
    assert "policy_unreadable" in result.stderr
    assert "Traceback" not in result.stderr

def test_invalid_scenario_exits_2_with_its_code(env):
    env["scenario"].write_text("version: 2\nagents: []\n", encoding="utf-8")
    result = run_cli(*args_for(env))
    assert result.returncode == 2
    assert "scenario_invalid" in result.stderr
    assert "Traceback" not in result.stderr

def test_corrupt_existing_log_exits_2_and_is_left_untouched(env):
    env["log"].write_text("not a log\n", encoding="utf-8")
    result = run_cli(*args_for(env), stdin="quit\n")
    assert result.returncode == 2
    assert "log_corrupt" in result.stderr
    assert env["log"].read_text(encoding="utf-8") == "not a log\n"

def test_missing_workspace_exits_2_with_its_code(env):
    result = run_cli(*args_for(env, workspace=env["tmp"] / "nope"), stdin="quit\n")
    assert result.returncode == 2
    assert "bad_config" in result.stderr
    assert "Traceback" not in result.stderr

def test_default_log_is_audit_run_log_in_the_current_directory(env):
    result = run_cli(
        "run", POLICY, "--scenario", env["scenario"], "--workspace", env["workspace"],
        stdin="quit\n", cwd=env["tmp"], env_extra={"PYTHONPATH": str(ROOT)},
    )
    assert result.returncode == 0
    assert verify(env["tmp"] / "audit" / "run.log") > 0

# ---------- agent model (Ollama giả) ----------

DEV_POLICY = ROOT / "policy" / "dev-review.yaml"
HELLO = "workspace/src/hello.py"

def ollama_scenario(env, port):
    env["scenario"].write_text(f"""version: 1
agents:
  - id: coder_1
    role: coder
    kind: ollama
    options: {{model: "qwen2.5:7b", port: {port}, max_calls: 5}}
  - id: lead_1
    role: lead
    kind: mock
tasks:
  - to: coder_1
    task_id: task_1
    body: {MARKER}
""", encoding="utf-8")
    env["scenario"].chmod(0o600)

def log_events(env, type_):
    return [json.loads(line)["data"] for line in env["log"].read_text(encoding="utf-8").splitlines() if json.loads(line)["type"] == type_]

def model_args(env, *extra):
    return [*args_for(env, policy=DEV_POLICY), *extra]

def test_a_model_agent_runs_the_whole_loop(env, fake_ollama):
    ollama_scenario(env, fake_ollama.port)
    fake_ollama.queue(output_text(schema_action("fs.write", path=HELLO, content="print('hi')\n"), schema_message("lead_1", "report", "done")))
    result = run_cli(*model_args(env, "--no-draft"), stdin="")
    assert result.returncode == 0
    assert (env["workspace"] / HELLO).read_text(encoding="utf-8") == "print('hi')\n"
    assert len(fake_ollama.chats()) == 1
    assert [(c["model"], c["ok"]) for c in log_events(env, "adapter_call")] == [("qwen2.5:7b", True)]
    assert MARKER not in json.dumps(log_events(env, "adapter_call"))
    assert MARKER not in result.stdout + result.stderr
    assert verify(env["log"]) > 0

def test_the_model_is_told_the_actions_its_role_may_propose(env, fake_ollama):
    ollama_scenario(env, fake_ollama.port)
    run_cli(*model_args(env), stdin="")
    allowed = ("msg.send", "task.report", "fs.read", "fs.search", "fs.write", "fs.edit", "fs.delete", "shell.run", "pkg.install", "git.commit")
    assert fake_ollama.chats()[0]["json"]["messages"][0]["content"] == build_system_prompt(Role.CODER, allowed, (("lead_1", Role.LEAD),), ("workspace/**",), ("workspace/src/**", "workspace/tests/**"), owner=True)

def test_the_model_is_told_which_agent_it_may_message_and_not_to_use_msg_send_as_an_action(env, fake_ollama):
    ollama_scenario(env, fake_ollama.port)
    run_cli(*model_args(env), stdin="")
    system = fake_ollama.chats()[0]["json"]["messages"][0]["content"]
    assert "lead_1 (lead)" in system
    (line,) = [line for line in system.splitlines() if line.startswith("Actions you may propose")]
    assert "msg.send" not in line and "task.report" not in line

def test_the_model_flag_changes_the_model_and_is_recorded(env, fake_ollama):
    ollama_scenario(env, fake_ollama.port)
    result = run_cli(*model_args(env, "--model", "coder_1=qwen2.5:3b"), stdin="")
    assert result.returncode == 0
    assert fake_ollama.chats()[0]["json"]["model"] == "qwen2.5:3b"
    assert [d["model"] for d in log_events(env, "control") if d.get("command") == "model"] == ["qwen2.5:3b"]

@pytest.mark.parametrize("extra, code", [
    (["--model", "nobody=x"], "scenario_invalid"),
    (["--model", "coder_1=-x"], "bad_model"),
    (["--effort", "coder_1=high"], "bad_effort"),
    (["--effort", "coder_1=ultra"], "effort_not_allowed"),
])
def test_bad_overrides_exit_2_with_their_code(env, fake_ollama, extra, code):
    ollama_scenario(env, fake_ollama.port)
    result = run_cli(*model_args(env, *extra), stdin="quit\n")
    assert result.returncode == 2
    assert code in result.stderr
    assert "Traceback" not in result.stderr
    assert fake_ollama.chats() == []

@pytest.mark.parametrize("extra", [
    ["--model"], ["--model", "coder_1"], ["--model", "=x"], ["--model", "coder_1="],
    ["--model", "coder_1=a", "--model", "coder_1=b"], ["--effort", "coder_1"],
])
def test_malformed_override_flags_exit_2_with_usage(env, extra):
    result = run_cli(*args_for(env), *extra)
    assert result.returncode == 2
    assert "--model" in result.stderr
    assert "Traceback" not in result.stderr

def test_a_model_server_that_is_down_is_an_alert_and_a_logged_failure(env):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    ollama_scenario(env, port)
    result = run_cli(*model_args(env), stdin="")
    assert result.returncode == 0
    assert "Traceback" not in result.stderr
    assert [(c["ok"], c["error_code"]) for c in log_events(env, "adapter_call")] == [(False, "unavailable")]
    assert [a["error_type"] for a in log_events(env, "alert") if a["reason"] == "adapter_error"] == ["AdapterError"]

def test_usage_says_so_when_there_are_no_model_agents(env):
    result = run_cli(*args_for(env), stdin="usage\nquit\n")
    assert "no model adapters" in result.stdout

def test_usage_models_and_the_model_command_work_while_running(env, fake_ollama):
    ollama_scenario(env, fake_ollama.port)
    fake_ollama.queue(output_text(schema_message("lead_1", "report", "done")))
    session = Session(model_args(env))
    try:
        line = ""
        for _ in range(100):
            session.send("usage")
            line = session.wait_for(lambda text: text.startswith("coder_1 kind=ollama"))
            if "calls=1/5" in line:
                break
            time.sleep(0.1)
        assert line == "coder_1 kind=ollama model=qwen2.5:7b effort=- calls=1/5 circuit=closed"
        session.send("model coder_1 qwen2.5:3b")
        assert session.wait_for(lambda text: text.startswith("ok model")) == "ok model coder_1 kind=ollama model=qwen2.5:3b effort=-"
        session.send("usage")
        assert "model=qwen2.5:3b" in session.wait_for(lambda text: text.startswith("coder_1 kind=ollama"))
        session.send("models")
        assert session.wait_for(lambda text: text.startswith("coder_1 ")) == "coder_1 qwen2.5:7b"
        session.send("quit")
    finally:
        code = session.close()
    assert code == 0
    assert [d["model"] for d in log_events(env, "control") if d.get("command") == "model"] == ["qwen2.5:3b"]

# ---------- agent claude-cli với chương trình `claude` giả (7b-2) ----------

def claude_scenario(env, options='{model: "claude-sonnet-5-5", effort: medium, max_calls: 5}'):
    env["scenario"].write_text(f"""version: 1
agents:
  - id: coder_1
    role: coder
    kind: claude-cli
    options: {options}
  - id: lead_1
    role: lead
    kind: mock
tasks:
  - to: coder_1
    task_id: task_1
    body: {MARKER}
""", encoding="utf-8")
    env["scenario"].chmod(0o600)

def with_claude_first(fake_claude):
    return {"PATH": fake_claude.dir + os.pathsep + os.environ["PATH"]}

def test_a_claude_cli_agent_runs_the_whole_loop(env, fake_claude):
    claude_scenario(env)
    fake_claude.queue(claude_ok(schema_action("fs.write", path=HELLO, content="print('hi')\n"), schema_message("lead_1", "report", "done")))
    fake_claude.queue()
    result = run_cli(*model_args(env, "--no-draft"), stdin="", env_extra=with_claude_first(fake_claude))
    assert result.returncode == 0
    assert (env["workspace"] / HELLO).read_text(encoding="utf-8") == "print('hi')\n"
    assert len(fake_claude.calls()) == 1
    entries = log_events(env, "adapter_call")
    assert [(e["kind"], e["model"], e["effort"], e["ok"]) for e in entries] == [("claude-cli", "claude-sonnet-5-5", "medium", True)]
    assert MARKER not in json.dumps(entries)
    assert MARKER not in result.stdout + result.stderr
    assert verify(env["log"]) > 0

def test_the_effort_flag_reaches_the_command_and_is_recorded(env, fake_claude):
    claude_scenario(env)
    result = run_cli(*model_args(env, "--effort", "coder_1=high"), stdin="", env_extra=with_claude_first(fake_claude))
    assert result.returncode == 0
    argv = fake_claude.calls()[0]["argv"]
    assert argv[argv.index("--effort") + 1] == "high"
    assert [d["effort"] for d in log_events(env, "control") if d.get("command") == "model"] == ["high"]

def test_a_failing_claude_is_an_alert_not_a_crash(env, fake_claude):
    claude_scenario(env)
    fake_claude.queue(claude_json(is_error=True, result=MARKER, api_error="no_credential"), returncode=1)
    result = run_cli(*model_args(env), stdin="", env_extra=with_claude_first(fake_claude))
    assert result.returncode == 0
    assert [d["error_code"] for d in log_events(env, "adapter_call")] == ["unavailable"]
    assert [d["reason"] for d in log_events(env, "alert")] == ["adapter_error"]
    assert MARKER not in json.dumps(log_events(env, "adapter_call") + log_events(env, "alert"))
    assert MARKER not in result.stdout + result.stderr
    assert "Traceback" not in result.stderr

def test_a_missing_claude_exits_2_before_anything_runs(env, tmp_path):
    claude_scenario(env)
    (tmp_path / "empty").mkdir()
    result = run_cli(*model_args(env), stdin="", env_extra={"PATH": str(tmp_path / "empty")})
    assert result.returncode == 2
    assert "bad_config" in result.stderr
    assert "Traceback" not in result.stderr

def test_a_claude_scenario_without_effort_exits_2_and_never_calls_claude(env, fake_claude):
    claude_scenario(env, options='{model: "claude-sonnet-5-5"}')
    result = run_cli(*model_args(env), stdin="", env_extra=with_claude_first(fake_claude))
    assert result.returncode == 2
    assert "options: missing key" in result.stderr
    assert fake_claude.calls() == []

# ---------- agent codex-cli với chương trình `codex` giả (7b-3) ----------

def codex_scenario(env, options='{model: "gpt-6.2-sol", effort: medium, max_calls: 5}'):
    env["scenario"].write_text(f"""version: 1
agents:
  - id: coder_1
    role: coder
    kind: mock
  - id: lead_1
    role: lead
    kind: codex-cli
    options: {options}
tasks:
  - to: lead_1
    task_id: task_1
    body: {MARKER}
""", encoding="utf-8")
    env["scenario"].chmod(0o600)

def with_codex_first(fake_codex):
    return {"PATH": fake_codex.dir + os.pathsep + os.environ["PATH"]}

def test_a_codex_cli_agent_runs_the_whole_loop(env, fake_codex):
    codex_scenario(env)
    fake_codex.queue(codex_ok(schema_message("coder_1", "report", "review done")))
    fake_codex.queue()
    result = run_cli(*model_args(env), stdin="", env_extra=with_codex_first(fake_codex))
    assert result.returncode == 0
    assert len(fake_codex.calls()) >= 1
    entries = log_events(env, "adapter_call")
    assert {(e["kind"], e["model"], e["effort"], e["ok"]) for e in entries} == {("codex-cli", "gpt-6.2-sol", "medium", True)}
    assert MARKER not in json.dumps(entries)
    assert MARKER not in result.stdout + result.stderr
    assert verify(env["log"]) > 0

def test_the_effort_flag_reaches_the_codex_command_and_is_recorded(env, fake_codex):
    codex_scenario(env)
    result = run_cli(*model_args(env, "--effort", "lead_1=high"), stdin="", env_extra=with_codex_first(fake_codex))
    assert result.returncode == 0
    assert 'model_reasoning_effort="high"' in fake_codex.calls()[0]["argv"]
    assert [d["effort"] for d in log_events(env, "control") if d.get("command") == "model"] == ["high"]

def test_a_failing_codex_is_an_alert_not_a_crash(env, fake_codex):
    codex_scenario(env)
    fake_codex.queue(codex_failed(MARKER), returncode=1)
    result = run_cli(*model_args(env), stdin="", env_extra=with_codex_first(fake_codex))
    assert result.returncode == 0
    assert [d["error_code"] for d in log_events(env, "adapter_call")] == ["unavailable"]
    assert [d["reason"] for d in log_events(env, "alert")] == ["adapter_error"]
    assert MARKER not in json.dumps(log_events(env, "adapter_call") + log_events(env, "alert"))
    assert MARKER not in result.stdout + result.stderr
    assert "Traceback" not in result.stderr

def test_a_missing_codex_exits_2_before_anything_runs(env, tmp_path):
    codex_scenario(env)
    (tmp_path / "empty").mkdir()
    result = run_cli(*model_args(env), stdin="", env_extra={"PATH": str(tmp_path / "empty")})
    assert result.returncode == 2
    assert "bad_config" in result.stderr
    assert "Traceback" not in result.stderr

def test_a_codex_scenario_without_effort_exits_2_and_never_calls_codex(env, fake_codex):
    codex_scenario(env, options='{model: "gpt-6.2-sol"}')
    result = run_cli(*model_args(env), stdin="", env_extra=with_codex_first(fake_codex))
    assert result.returncode == 2
    assert "options: missing key" in result.stderr
    assert fake_codex.calls() == []

# ---------- kill và quit hủy ngay lần gọi model đang chạy (7b-4) ----------

SLOW = 60
LIMIT = 15

def wait_until(predicate, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError("condition was not met in time")

def test_kill_cancels_a_running_claude_call_at_once(env, fake_claude):
    claude_scenario(env)
    fake_claude.queue(claude_ok(), sleep=SLOW)
    session = Session(model_args(env), env_extra=with_claude_first(fake_claude))
    try:
        wait_until(lambda: len(fake_claude.calls()) == 1)
        started = time.monotonic()
        session.send("kill coder_1")
        assert session.wait_for(lambda text: text.startswith("ok kill")) == "ok kill coder_1"
        assert time.monotonic() - started < LIMIT
        session.send("quit")
    finally:
        code = session.close()
    assert code == 0
    assert [d["error_code"] for d in log_events(env, "adapter_call")] == ["cancelled"]
    assert verify(env["log"]) > 0

def test_quit_cancels_a_running_claude_call_and_exits_at_once(env, fake_claude):
    claude_scenario(env)
    fake_claude.queue(claude_ok(), sleep=SLOW)
    session = Session(model_args(env), env_extra=with_claude_first(fake_claude))
    try:
        wait_until(lambda: len(fake_claude.calls()) == 1)
        started = time.monotonic()
        session.send("quit")
        code = session.close()
        assert time.monotonic() - started < LIMIT
    finally:
        session.proc.kill()
    assert code == 0
    assert [d["error_code"] for d in log_events(env, "adapter_call")] == ["cancelled"]
    assert [d["reason"] for d in log_events(env, "control") if d.get("command") == "shutdown"] == ["quit"]

def test_kill_cancels_a_running_codex_call_at_once(env, fake_codex):
    codex_scenario(env)
    fake_codex.queue(codex_ok(), sleep=SLOW)
    session = Session(model_args(env), env_extra=with_codex_first(fake_codex))
    try:
        wait_until(lambda: len(fake_codex.calls()) == 1)
        started = time.monotonic()
        session.send("kill lead_1")
        assert session.wait_for(lambda text: text.startswith("ok kill")) == "ok kill lead_1"
        assert time.monotonic() - started < LIMIT
        session.send("quit")
    finally:
        code = session.close()
    assert code == 0
    assert [d["error_code"] for d in log_events(env, "adapter_call")] == ["cancelled"]

def test_kill_cancels_a_running_ollama_call_and_closes_the_connection(env, fake_ollama):
    ollama_scenario(env, fake_ollama.port)
    fake_ollama.queue(delay=SLOW)
    session = Session(model_args(env))
    try:
        wait_until(lambda: len(fake_ollama.chats()) == 1)
        started = time.monotonic()
        session.send("kill coder_1")
        assert session.wait_for(lambda text: text.startswith("ok kill")) == "ok kill coder_1"
        assert time.monotonic() - started < LIMIT
        session.send("quit")
    finally:
        code = session.close()
    assert code == 0
    assert fake_ollama.client_closed.wait(5)
    assert [d["error_code"] for d in log_events(env, "adapter_call")] == ["cancelled"]

def logged_calls(env):
    try:
        return log_events(env, "adapter_call")
    except ValueError:
        return []

def test_killing_another_agent_does_not_cancel_a_running_claude_call(env, fake_claude):
    claude_scenario(env)
    fake_claude.queue(claude_ok(), sleep=2)
    session = Session(model_args(env), env_extra=with_claude_first(fake_claude))
    try:
        wait_until(lambda: len(fake_claude.calls()) == 1)
        session.send("kill lead_1")
        assert session.wait_for(lambda text: text.startswith("ok kill")) == "ok kill lead_1"
        wait_until(lambda: len(logged_calls(env)) == 1)
        session.send("quit")
    finally:
        code = session.close()
    assert code == 0
    assert [(d["ok"], d["error_code"]) for d in log_events(env, "adapter_call")] == [(True, None)]

# ---------- --log-content (7d) ----------

READ_SCENARIO = f"""
version: 1
agents:
  - id: coder_1
    role: coder
    kind: mock
    script:
      - - {{kind: action, action: fs.read, args: {{path: {FILE}}}}}
  - id: lead_1
    role: lead
    kind: mock
tasks:
  - to: coder_1
    task_id: task_1
    body: go
"""

@pytest.fixture
def read_env(env):
    env["scenario"].write_text(READ_SCENARIO, encoding="utf-8")
    (env["workspace"] / FILE).write_text("FILE-CONTENT-123", encoding="utf-8")
    return env

def harness_entries(env):
    entries = [json.loads(line) for line in env["log"].read_text(encoding="utf-8").splitlines()]
    return [e["data"] for e in entries if e["type"] == "message" and e["data"]["from"] == "harness"]

def test_without_the_flag_the_log_has_no_result_content(read_env):
    assert run_cli(*args_for(read_env), stdin="").returncode == 0
    entries = harness_entries(read_env)
    assert entries and all("body" not in e for e in entries)
    assert "FILE-CONTENT-123" not in read_env["log"].read_text(encoding="utf-8")

def test_the_flag_makes_the_log_keep_the_result_content(read_env):
    assert run_cli(*args_for(read_env), "--log-content", stdin="").returncode == 0
    entries = harness_entries(read_env)
    assert entries and all("FILE-CONTENT-123" in e["body"] for e in entries)

def test_a_log_made_with_the_flag_still_verifies(read_env):
    run_cli(*args_for(read_env), "--log-content", stdin="")
    assert run_cli("verify", read_env["log"]).returncode == 0

def test_the_flag_given_twice_exits_2_with_usage(env):
    result = run_cli(*args_for(env), "--log-content", "--log-content")
    assert result.returncode == 2
    assert "--scenario" in result.stderr

def test_the_usage_mentions_the_flag(env):
    assert "--log-content" in run_cli("run").stderr

def test_a_scenario_cannot_turn_the_flag_on(read_env):
    read_env["scenario"].write_text("log_content: true\n" + READ_SCENARIO, encoding="utf-8")
    result = run_cli(*args_for(read_env), stdin="")
    assert result.returncode == 2
    assert "scenario_invalid" in result.stderr

# ---------- mốc in lúc đang chạy (quyết định #1) ----------

def test_a_log_opened_for_a_run_prints_a_milestone_line_at_entry_100(tmp_path, capsys):
    log = _open_log(str(tmp_path / "audit" / "run.log"))
    for i in range(100):
        log.append("message", {"i": i})
    seq, digest = log.head
    assert capsys.readouterr().out.splitlines() == [f"milestone {seq} {digest}"]

def test_a_log_opened_for_a_run_prints_nothing_before_entry_100(tmp_path, capsys):
    log = _open_log(str(tmp_path / "audit" / "run.log"))
    for i in range(99):
        log.append("message", {"i": i})
    assert capsys.readouterr().out == ""
