import json
import os
import time
from types import SimpleNamespace
import pytest
from fake_docker import FakeDocker
from harness.auditlog import verify
from test_cli_run import POLICY, Session, args_for, run_cli

# Bước E0: `run` mặc định dùng bản nháp (`--draft` vẫn nhận, `--no-draft` để ghi thẳng). Agent ghi vào `.harness/drafts/`, workspace chính đứng yên.

FILE = "workspace/src/a.py"
NOTE = "note: draft mode"
SCENARIO = f"""
version: 1
agents:
  - id: coder_1
    role: coder
    kind: mock
    script:
      - - {{kind: action, action: fs.write, args: {{path: {FILE}, content: changed}}}}
        - {{kind: action, action: shell.run, args: {{command: [pytest, -q]}}}}
  - id: lead_1
    role: lead
    kind: mock
tasks:
  - {{to: coder_1, task_id: task_1, body: go}}
"""

@pytest.fixture
def env(tmp_path):
    workspace = tmp_path / "ws"
    (workspace / FILE).parent.mkdir(parents=True)
    (workspace / FILE).write_text("original", encoding="utf-8")
    scenario = tmp_path / "scenario.yaml"
    scenario.write_text(SCENARIO, encoding="utf-8")
    scenario.chmod(0o600)
    return {"workspace": workspace, "scenario": scenario, "log": tmp_path / "run.log", "tmp": tmp_path}

def types(env):
    assert verify(env["log"]) > 0
    return [json.loads(line)["type"] for line in env["log"].read_text(encoding="utf-8").splitlines()]

def drafted(env):
    return [path.read_text(encoding="utf-8") for path in env["workspace"].glob(f".harness/drafts/*/*/work/{FILE}")]

def run_until_done(env, *flags, policy=POLICY):
    """Chạy tới khi cả hai hành động của agent đã đóng trong log rồi mới `quit` (quit dừng ngay, có thể cắt ngang)."""
    session = Session([*args_for(env, policy=policy), *flags])
    deadline = time.monotonic() + 30
    done = 0
    while time.monotonic() < deadline and done < 2 and session.proc.poll() is None:
        text = env["log"].read_text(encoding="utf-8") if env["log"].exists() else ""
        done = sum(text.count(f'"type": "{kind}"') + text.count(f'"type":"{kind}"') for kind in ("executed", "failed", "stubbed"))
        time.sleep(0.05)
    session.send("quit")
    session.proc.stdin.close()
    stderr = session.proc.stderr.read()
    code = session.proc.wait(timeout=20)
    assert done == 2, stderr
    return SimpleNamespace(returncode=code, stderr=stderr)

def test_no_draft_makes_the_agent_write_to_the_workspace(env):
    result = run_until_done(env, "--no-draft")
    assert result.returncode == 0 and NOTE not in result.stderr
    assert (env["workspace"] / FILE).read_text() == "changed"
    assert drafted(env) == [] and "draft_opened" not in types(env)

@pytest.mark.parametrize("flags", [[], ["--draft"]])
def test_by_default_the_workspace_stays_the_same(env, flags):
    result = run_until_done(env, *flags)
    assert result.returncode == 0, result.stderr
    assert (env["workspace"] / FILE).read_text() == "original"
    assert drafted(env) == ["changed"] and types(env).count("draft_opened") == 1

def test_one_note_says_where_changes_go_and_how_to_turn_it_off(env):
    result = run_until_done(env)
    lines = [line for line in result.stderr.splitlines() if NOTE in line]
    assert len(lines) == 1 and ".harness/drafts" in lines[0] and "--no-draft" in lines[0]

@pytest.mark.parametrize("extra", [["--draft", "--draft"], ["--draft=yes"], ["--draft", "yes"], ["--no-draft", "--no-draft"],
                                   ["--no-draft", "yes"], ["--draft", "--no-draft"], ["--no-draft", "--draft"]])
def test_a_wrong_use_of_the_flag_shows_the_usage(env, extra):
    result = run_cli(*args_for(env), *extra, stdin="quit\n")
    assert result.returncode == 2 and "[--draft | --no-draft]" in result.stderr
    assert not env["log"].exists() and (env["workspace"] / FILE).read_text() == "original"

def test_the_sandbox_gets_the_draft_when_both_flags_are_used(env, monkeypatch):
    folder = env["tmp"] / "policy"
    folder.mkdir()
    policy = folder / "default.yaml"
    policy.write_text(POLICY.read_text(encoding="utf-8"), encoding="utf-8")
    fake = FakeDocker(env["tmp"] / "bin")
    monkeypatch.setenv("PATH", f"{fake.dir}{os.pathsep}{os.environ['PATH']}")
    config = folder / "sandbox.yaml"
    config.write_text(f"image: sha256:{'c' * 64}\nprograms: {{pytest: /usr/local/bin/pytest}}\ndocker: {fake.path}\n", encoding="utf-8")
    config.chmod(0o600)
    result = run_until_done(env, "--draft", "--sandbox", policy=policy)
    assert result.returncode == 0, result.stderr
    assert "create" in fake.subcommands() and types(env).count("executed") == 2
    assert (env["workspace"] / FILE).read_text() == "original" and drafted(env) == ["changed"]

# ---------- bước F: ba lệnh trong một phiên thật ----------

def finish(run):
    run.send("quit")
    assert run.close() == 0

def wait_for_changes(run):
    """Hỏi tới khi agent đã ghi xong bản nháp; trả về hash trong dòng cuối."""
    for _ in range(100):
        run.send("changes task_1")
        line = run.wait_for(lambda text: text.startswith(("to apply: ", "error ", "no changes")))
        if line.startswith("to apply: "):
            return line.rsplit(" ", 1)[1]
        time.sleep(0.05)
    raise AssertionError("no changes appeared")

def test_a_session_can_show_and_apply_the_changes(env):
    run = Session([*args_for(env), "--draft"])
    digest = wait_for_changes(run)
    assert (env["workspace"] / FILE).read_text() == "original"
    for _ in range(100):
        run.send(f"apply task_1 {digest}")
        line = run.wait_for(lambda text: text.startswith(("ok apply", "error ")))
        if line != "error task_busy":
            break
        time.sleep(0.05)
    assert line == "ok apply task_1 checkpoint=cp_0001 files=1"
    finish(run)
    assert (env["workspace"] / FILE).read_text() == "changed" and drafted(env) == []
    assert types(env).count("applied") == 1

def test_drafts_of_an_earlier_session_are_announced_and_can_be_discarded(env):
    run_until_done(env, "--draft")
    assert drafted(env) == ["changed"]
    env["log"].unlink()
    env["scenario"].write_text(SCENARIO.split("tasks:")[0] + "tasks: []\n", encoding="utf-8")
    run = Session(args_for(env))
    run.send("discard task_1")
    assert run.wait_for(lambda text: text.startswith(("ok", "error"))) == "ok discard task_1 removed=1"
    run.send("quit")
    run.proc.stdin.close()
    stderr = run.proc.stderr.read()
    assert run.proc.wait(timeout=20) == 0 and drafted(env) == []
    assert "note: drafts of earlier sessions: task_1" in stderr

def test_an_unfinished_checkpoint_is_announced(env):
    folder = env["workspace"] / ".harness/checkpoints/cp_0001"
    folder.mkdir(parents=True)
    result = run_cli(*args_for(env), stdin="quit\n")
    assert "warning: unfinished checkpoints: cp_0001; apply is blocked, use rollback <checkpoint>" in result.stderr

def test_the_number_of_old_drafts_is_announced(env):
    for _ in range(2):
        run_until_done(env, "--draft")
        env["log"].unlink()
    result = run_cli(*args_for(env), stdin="quit\n")
    assert "note: drafts of earlier sessions: task_1 (2)" in result.stderr

# ---------- thoát khi còn bản nháp chưa áp dụng ----------

LEFT = "note: 1 draft(s) not applied; to go on later, run the same command with --resume <task>"

def output_after_quit(run):
    """Mọi dòng stdout từ lúc gõ `quit` tới khi tiến trình thoát."""
    run.send("quit")
    lines = []
    while (line := run.read()) is not None:
        lines.append(line)
    assert run.close() == 0
    return lines

def test_quit_names_the_task_and_the_folder_of_a_draft_that_was_not_applied(env):
    run = Session(args_for(env))
    wait_for_changes(run)
    lines = output_after_quit(run)
    folder, = env["workspace"].glob(".harness/drafts/*/*/work")
    assert lines[-3] == LEFT and lines[-2].startswith("  task_1 ") and lines[-1].startswith("anchor ")
    assert os.path.samefile(lines[-2].removeprefix("  task_1 "), folder)

def test_end_of_input_names_it_too(env):
    result = run_cli(*args_for(env), stdin="")
    assert result.returncode == 0 and LEFT in result.stdout.splitlines()

def test_nothing_is_said_when_the_draft_was_discarded(env):
    run = Session(args_for(env))
    wait_for_changes(run)
    for _ in range(100):
        run.send("discard task_1")
        line = run.wait_for(lambda text: text.startswith(("ok discard", "error ")))
        if line != "error task_busy":
            break
        time.sleep(0.05)
    assert line == "ok discard task_1 removed=1"
    assert not any("not applied" in line for line in output_after_quit(run))

def test_nothing_is_said_about_a_task_that_only_read(env):
    env["scenario"].write_text(SCENARIO.replace(f"action: fs.write, args: {{path: {FILE}, content: changed}}",
                                               f"action: fs.read, args: {{path: {FILE}}}"), encoding="utf-8")
    assert "fs.read" in env["scenario"].read_text(encoding="utf-8")
    result = run_cli(*args_for(env), stdin="")
    assert types(env).count("draft_opened") == 1 and "not applied" not in result.stdout

def test_nothing_is_said_without_drafts(env):
    result = run_cli(*args_for(env), "--no-draft", stdin="")
    assert (env["workspace"] / FILE).read_text() == "changed" and "not applied" not in result.stdout
