import json
import os
import subprocess
import sys
from pathlib import Path
import pytest

# Bước D2 qua dòng lệnh: `time_limit` của một task trong scenario đặt trần thời gian cho task đó.

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy" / "dev-review.yaml"
MARKER = "SECRET-MARKER-123"

@pytest.fixture
def env(tmp_path):
    workspace = tmp_path / "ws"
    (workspace / "workspace" / "src").mkdir(parents=True)
    return {"workspace": workspace, "scenario": tmp_path / "scenario.yaml", "log": tmp_path / "run.log"}

def write_scenario(env, port, limit):
    extra = "" if limit is None else f"    time_limit: {limit}\n"
    env["scenario"].write_text(f"""version: 1
agents:
  - id: coder_1
    role: coder
    kind: ollama
    options: {{model: "qwen2.5:7b", port: {port}, max_calls: 5, timeout_s: 60}}
  - id: lead_1
    role: lead
    kind: mock
tasks:
  - to: coder_1
    task_id: task_1
    body: {MARKER}
{extra}""", encoding="utf-8")
    env["scenario"].chmod(0o600)

def run_cli(env, stdin=""):
    args = ["run", POLICY, "--scenario", env["scenario"], "--log", env["log"], "--workspace", env["workspace"]]
    return subprocess.run([sys.executable, "-m", "harness", *map(str, args)], cwd=ROOT, input=stdin,
                          capture_output=True, text=True, timeout=60, env={**os.environ})

def events(env, type_):
    lines = [json.loads(line) for line in env["log"].read_text(encoding="utf-8").splitlines()]
    return [line["data"] for line in lines if line["type"] == type_]

def test_a_task_with_a_time_limit_is_stopped_when_a_model_call_runs_past_it(env, fake_ollama):
    fake_ollama.queue(delay=20)
    write_scenario(env, fake_ollama.port, 1)
    result = run_cli(env)
    assert result.returncode == 0, result.stderr
    (alert,) = [a for a in events(env, "alert") if a["reason"] == "time_limit_exceeded"]
    assert (alert["task_id"], alert["limit"]) == ("task_1", 1)
    (call,) = events(env, "adapter_call")
    assert (call["ok"], call["error_code"]) == (False, "cancelled")
    assert MARKER not in result.stdout + result.stderr

def test_a_task_without_a_time_limit_is_not_stopped(env, fake_ollama):
    fake_ollama.queue()
    write_scenario(env, fake_ollama.port, None)
    result = run_cli(env)
    assert result.returncode == 0, result.stderr
    assert [a for a in events(env, "alert") if a["reason"] == "time_limit_exceeded"] == []
    (call,) = events(env, "adapter_call")
    assert call["ok"] is True

def test_a_time_limit_that_is_not_reached_does_not_stop_the_task(env, fake_ollama):
    fake_ollama.queue()
    write_scenario(env, fake_ollama.port, 3600)
    result = run_cli(env)
    assert result.returncode == 0, result.stderr
    assert [a for a in events(env, "alert") if a["reason"] == "time_limit_exceeded"] == []

def test_a_bad_time_limit_exits_2_with_the_scenario_code(env, fake_ollama):
    write_scenario(env, fake_ollama.port, 0)
    result = run_cli(env)
    assert result.returncode == 2
    assert "scenario_invalid" in result.stderr
