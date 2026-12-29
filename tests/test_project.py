import io
import json
import os
import pytest
import yaml
from harness.__main__ import USAGE, _parse_work
from harness.auditlog import verify
from harness.console import MAX_GOAL, MAX_LINE, ConsoleError, ScenarioError, line_limit, parse_command, start_reader
from harness.gateway import Status
from harness.policy import load_policy
from harness.project import MAX_TASK_TEXT, check_exposure, load_project, read_task_text
from harness.tui import Editor
from test_apply import worked
from test_cli_run import ROOT, Session, run_cli
from test_console import drain
from test_draft import A, policy
from test_gateway import ctx, make, outside, write, ws

# 3.73: `work <thư mục>` đọc `harness.yaml` một lần; mỗi việc mới chỉ cần lời yêu cầu (`new`, `--task-file`).

FILE = "workspace/src/a.py"
RULES = "lead_1 splits the work. End with a report."
CONFIG = {
    "version": 1,
    "policy": str(ROOT / "policy" / "default.yaml"),
    "agents": [
        {"id": "lead_1", "role": "lead", "kind": "mock", "script": [[{"kind": "message", "to": "coder_1", "type": "task", "body": "do it"}]]},
        {"id": "coder_1", "role": "coder", "kind": "mock", "script": [[{"kind": "action", "action": "fs.write", "args": {"path": FILE, "content": "changed"}}]]},
    ],
    "new_task": {"to": "lead_1", "rules": RULES, "max_calls": 14, "max_tokens": 50000, "max_hop": 20, "time_limit": 900},
}

def changed(**top):
    data = json.loads(json.dumps(CONFIG))
    data.update(top)
    return data

def without(key):
    data = changed()
    del data["new_task"][key]
    return data

def new_task(**values):
    return changed(new_task={**CONFIG["new_task"], **values})

@pytest.fixture
def folder(tmp_path):
    made = tmp_path / "site"
    (made / FILE).parent.mkdir(parents=True)
    (made / FILE).write_text("original", encoding="utf-8")
    save(made, CONFIG)
    return made

def save(folder, data):
    path = folder / "harness.yaml"
    path.write_text(data if isinstance(data, str) else yaml.safe_dump(data), encoding="utf-8")
    path.chmod(0o600)

def code(call, *args):
    with pytest.raises(ValueError) as caught:
        call(*args)
    return caught.value.code

# ---------- harness.yaml ----------

def test_the_file_gives_the_agents_and_what_every_task_gets(folder):
    project = load_project(folder)
    assert [agent.agent_id for agent in project.scenario.agents] == ["lead_1", "coder_1"] and project.scenario.tasks == ()
    task = project.task("task_7", "Add a button")
    assert (task.to, task.task_id, task.max_calls, task.max_tokens, task.max_hop, task.time_limit) == ("lead_1", "task_7", 14, 50000, 20, 900)
    assert task.body.index("Add a button") < task.body.index(RULES)

def test_the_policy_path_starts_at_the_folder_of_the_file(folder):
    (folder.parent / "p.yaml").write_text("x")
    save(folder, changed(policy="../p.yaml"))
    assert os.path.samefile(load_project(folder).policy, folder.parent / "p.yaml")

@pytest.mark.parametrize("data", [
    "[]", "a: [", changed(version=2), changed(version=True), changed(extra=1), changed(tasks=[]), changed(agents=[]), changed(policy=""), changed(policy=5),
    changed(new_task=None), without("to"), without("rules"), without("max_calls"), without("max_tokens"), without("max_hop"), without("time_limit"),
    new_task(to="nobody"), new_task(rules=" "), new_task(rules="x" * 4001), new_task(max_calls=0), new_task(max_tokens=True), new_task(max_hop=101),
    new_task(time_limit=86401), new_task(body="x"),
])
def test_a_wrong_file_is_refused(folder, data):
    save(folder, data)
    assert code(load_project, folder) == "project_invalid"

def test_a_wrong_file_never_shows_its_text(folder):
    save(folder, changed(SECRET_MARKER="SECRET_MARKER"))
    with pytest.raises(ScenarioError) as caught:
        load_project(folder)
    assert "SECRET_MARKER" not in str(caught.value) and "scenario" not in str(caught.value)

def test_a_missing_file_says_which_one(folder):
    (folder / "harness.yaml").unlink()
    with pytest.raises(ScenarioError, match="project_unreadable.*harness.yaml"):
        load_project(folder)

def test_a_file_others_can_write_is_refused(folder):
    (folder / "harness.yaml").chmod(0o666)
    assert code(load_project, folder) == "project_unsafe"

# ---------- agent không được chạm vào cấu hình ----------

def exposed(folder, tmp_path, reads=("workspace/**",), writes=("workspace/src/**",), forbidden=(".harness/**",), policy_path=None):
    data = {"version": 1, "forbidden_paths": list(forbidden), "roles": {"coder": {
        "actions": ["fs.read", "fs.write"], "fs_read": list(reads), "fs_write": list(writes), "max_tool_calls": 5}}}
    path = policy_path or tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    path.chmod(0o600)
    save(folder, changed(policy=str(path)))
    check_exposure(load_policy(path), load_project(folder))

@pytest.mark.parametrize("zones", [{"reads": ("**",)}, {"writes": ("**",)}, {"reads": ("*.yaml",)}, {"writes": ("HARNESS.yaml",)}, {"reads": ("workspace/**", "harness.yaml")}])
def test_a_policy_that_lets_an_agent_touch_the_file_is_refused(folder, tmp_path, zones):
    assert code(lambda: exposed(folder, tmp_path, **zones)) == "project_exposed"

def test_a_forbidden_file_is_safe_even_in_a_wide_zone(folder, tmp_path):
    exposed(folder, tmp_path, reads=("**",), forbidden=(".harness/**", "harness.yaml"))

def test_a_narrow_policy_is_accepted(folder, tmp_path):
    exposed(folder, tmp_path)

def test_a_policy_kept_where_an_agent_can_write_is_refused(folder, tmp_path):
    assert code(lambda: exposed(folder, tmp_path, policy_path=folder / "workspace/src/policy.yaml")) == "project_exposed"

@pytest.mark.parametrize("linked", ["harness.yaml", "policy"])
def test_a_link_into_a_zone_of_an_agent_is_refused(folder, tmp_path, linked):
    inside = folder / "workspace/src/real.yaml"
    exposed(folder, tmp_path)
    path = folder / "harness.yaml" if linked == "harness.yaml" else tmp_path / "policy.yaml"
    path.rename(inside)
    path.symlink_to(inside)
    project = load_project(folder)
    assert code(check_exposure, load_policy(project.policy), project) == "project_exposed"

def test_a_link_kept_in_a_zone_of_an_agent_is_refused(folder, tmp_path):
    exposed(folder, tmp_path)
    link = folder / "workspace/src/link.yaml"
    link.symlink_to(tmp_path / "policy.yaml")
    save(folder, changed(policy="workspace/src/link.yaml"))
    project = load_project(folder)
    assert code(check_exposure, load_policy(project.policy), project) == "project_exposed"

# ---------- tệp yêu cầu ----------

def text_file(tmp_path, text, mode=0o644):
    path = tmp_path / "goal.md"
    path.write_bytes(text if isinstance(text, bytes) else text.encode())
    path.chmod(mode)
    return path

def test_a_request_file_keeps_its_lines(tmp_path):
    assert read_task_text(text_file(tmp_path, "\n# Việc\n- một\n- hai\n\n")) == "# Việc\n- một\n- hai"

@pytest.mark.parametrize("text, mode, wanted", [
    ("", 0o644, "task_text_invalid"), (" \n", 0o644, "task_text_invalid"), (b"\xff\xfe", 0o644, "task_text_invalid"), ("a\x1b[2J", 0o644, "task_text_invalid"),
    ("x" * (MAX_TASK_TEXT + 1), 0o644, "task_text_invalid"), ("x", 0o666, "task_text_unsafe"),
])
def test_a_wrong_request_file_is_refused(tmp_path, text, mode, wanted):
    assert code(read_task_text, text_file(tmp_path, text, mode)) == wanted

def test_a_missing_request_file_is_refused(tmp_path):
    assert code(read_task_text, tmp_path / "none.md") == code(read_task_text, tmp_path) == "task_text_unreadable"

# ---------- độ dài dòng ----------

def test_only_new_may_be_long():
    assert (line_limit("new x"), line_limit(" new x"), line_limit("newer x"), line_limit("say a b c"), line_limit("")) == (MAX_GOAL + 4, MAX_GOAL + 4, MAX_LINE, MAX_LINE, MAX_LINE)
    assert parse_command("new " + "ế" * MAX_GOAL).args == ("ế" * MAX_GOAL,)
    assert code(parse_command, "new " + "x" * (MAX_GOAL + 1)) == "line_too_long" == code(parse_command, "say a b " + "x" * MAX_LINE)
    assert code(parse_command, "new") == "bad_arguments"

def test_the_reader_lets_a_long_request_through_and_cuts_a_longer_one():
    fits = "new " + "x" * MAX_GOAL
    lines = drain(start_reader(io.StringIO(f"{fits}\n{fits}xyz\nok\n")))
    assert lines[0] == fits and len(lines[1]) == len(fits) + 1 and lines[2] == "ok"

def test_the_editor_takes_a_long_request_but_not_a_longer_one():
    editor = Editor()
    for key in "/new " + "x" * (MAX_GOAL + 50):
        editor.key(key)
    sent = editor.key("enter")
    assert len(sent) == len("/new ") + MAX_GOAL + 1 and code(parse_command, sent[1:]) == "line_too_long"

# ---------- tên task ----------

def test_the_next_name_follows_drafts_checkpoints_and_this_session(make):
    old = make(policy=policy(), drafts=True)
    assert old.next_task_id(()) == "task_1"
    worked(old, "task_3")
    old.apply_changes("task_3", old.changes("task_3").digest, "human")
    assert old.next_task_id(()) == "task_4"
    assert old.execute(ctx(task="task_8"), write(A)).status is Status.EXECUTED
    old.close()
    new = make(policy=policy(), drafts=True)
    assert new.next_task_id(()) == "task_9" and new.next_task_id(["task_12", "other", "task_x", "task_099"]) == "task_13"

def test_a_draft_held_by_a_running_session_keeps_its_name(make):
    running = make(policy=policy(), drafts=True)
    worked(running, "task_1")
    assert make(policy=policy(), drafts=True).next_task_id(()) == "task_2"

# ---------- dòng lệnh ----------

@pytest.mark.parametrize("extra", [[], ["--no-tui"], ["--task-file", "g.md"], ["--resume", "task_1"], ["--sandbox", "--net"], ["--log", "x.log"], ["--model", "lead_1=m"]])
def test_work_takes_a_folder_and_flags(extra):
    parsed = _parse_work(["site", *extra])
    assert parsed is not None and parsed[0] == "site" and ("--tui" in parsed[1]) == ("--no-tui" not in extra)

@pytest.mark.parametrize("argv", [[], ["a", "b"], ["--no-tui"], ["a", "--scenario", "s"], ["a", "--workspace", "w"], ["a", "--task-file"], ["a", "--bogus"], ["a", "--tui"],
                                  ["a", "--no-tui", "--no-tui"], ["a", "--resume", "b c"], ["a", "--task-file", "g", "--resume", "task_1"], ["a", "--task-file", "g", "--task-file", "h"]])
def test_a_wrong_use_of_work_is_refused(argv):
    assert _parse_work(argv) is None and "python -m harness work <folder>" in USAGE

def test_run_does_not_know_the_flags_of_work(folder):
    result = run_cli("run", "p", "--scenario", "s", "--no-tui")
    assert result.returncode == 2 and "usage:" in result.stderr

# ---------- cả phiên ----------

def work(folder, *extra):
    return Session(["work", folder, "--no-tui", *extra])

def entries(folder):
    log = folder / "audit" / "work.log"
    assert verify(log) > 0
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]

def end(run):
    run.send("quit")
    run.proc.stdin.close()
    stderr = run.proc.stderr.read()
    assert run.proc.wait(timeout=20) == 0, stderr
    return stderr

def bodies(folder):
    return [entry["data"] for entry in entries(folder) if entry["type"] == "message" and entry["data"]["from"] == "human"]

def usage(run, task):
    run.send("usage")
    return run.wait_for(lambda line: line.startswith(f"task {task} calls=")), run.wait_for(lambda line: line.startswith(f"task {task} tokens="))

def test_a_plain_request_becomes_a_limited_task_that_can_be_applied(folder):
    run = work(folder)
    run.send("new Thêm nút Clear vào form")
    assert run.wait_for(lambda line: line.startswith(("ok new", "error"))) == "ok new lead_1 task_1"
    while True:
        run.send("changes task_1")
        line = run.wait_for(lambda line: line.startswith(("to apply:", "no changes", "error ")))
        if line.startswith("to apply:"):
            break
    run.send(line.removeprefix("to apply: "))
    run.wait_for(lambda line: line.startswith("ok apply task_1"))
    calls, tokens = usage(run, "task_1")
    assert calls.endswith("/14") and tokens.endswith("/50000")
    stderr = end(run)
    assert (folder / FILE).read_text() == "changed" and "new <what you want>" in stderr
    limits = {entry["data"]["command"] for entry in entries(folder) if entry["type"] == "control" and "set_task" in entry["data"]["command"]}
    assert limits == {"set_task_call_limit", "set_task_token_limit", "set_task_hop_limit", "set_task_time_limit"}
    again = work(folder)
    again.send("new next thing")
    assert again.wait_for(lambda line: line.startswith(("ok new", "error"))) == "ok new lead_1 task_2"
    end(again)

def test_two_requests_in_one_session_are_two_tasks(folder):
    run = work(folder)
    for number in (1, 2):
        run.send("new something")
        assert run.wait_for(lambda line: line.startswith(("ok new", "error"))) == f"ok new lead_1 task_{number}"
    end(run)

@pytest.mark.parametrize("command", ["task", "say"])
def test_a_task_named_by_hand_is_limited_too(folder, command):
    run = work(folder)
    run.send(f"{command} coder_1 mine hello")
    run.wait_for(lambda line: line.startswith(f"ok {command}"))
    calls, tokens = usage(run, "mine")
    end(run)
    assert calls.endswith("/14") and tokens.endswith("/50000")

def test_a_second_message_does_not_set_the_limits_again(folder):
    run = work(folder)
    for _ in range(2):
        run.send("say coder_1 mine hello")
        run.wait_for(lambda line: line.startswith("ok say"))
    end(run)
    assert sum(entry["data"].get("command") == "set_task_call_limit" for entry in entries(folder) if entry["type"] == "control") == 1

def test_a_request_file_starts_the_task_at_once(folder, tmp_path):
    run = work(folder, "--task-file", text_file(tmp_path, "line one\nline two\n"))
    run.send("state task_1")
    assert run.wait_for(lambda line: line.startswith(("ok state", "error"))).startswith("ok state")
    assert "new <what you want>" not in end(run)
    assert len(bodies(folder)) == 1

@pytest.mark.parametrize("break_it, wanted", [
    (lambda folder, goal: goal.unlink(), "task_text_unreadable"), (lambda folder, goal: (folder / "harness.yaml").unlink(), "project_unreadable"),
    (lambda folder, goal: save(folder, new_task(to="nobody")), "project_invalid"), (lambda folder, goal: save(folder, changed(policy="none.yaml")), "policy"),
])
def test_a_problem_stops_the_start_before_a_log_exists(folder, tmp_path, break_it, wanted):
    goal = text_file(tmp_path, "x")
    break_it(folder, goal)
    result = run_cli("work", folder, "--no-tui", "--task-file", goal, stdin="quit\n")
    assert result.returncode == 2 and wanted in result.stderr and "Traceback" not in result.stderr and not (folder / "audit").exists()

def test_an_exposed_file_stops_the_start(folder, tmp_path):
    with pytest.raises(ScenarioError):
        exposed(folder, tmp_path, reads=("**",))
    result = run_cli("work", folder, "--no-tui", stdin="quit\n")
    assert result.returncode == 2 and "project_exposed" in result.stderr and not (folder / "audit").exists()

def test_a_resumed_task_gets_the_limits_and_no_message(folder):
    run = work(folder)
    run.send("new go")
    while True:
        run.send("changes task_1")
        if run.wait_for(lambda line: line.startswith(("to apply:", "no changes", "error "))).startswith("to apply:"):
            break
    end(run)
    sent = len(bodies(folder))
    run = work(folder, "--resume", "task_1")
    calls, tokens = usage(run, "task_1")
    assert (calls, tokens) == ("task task_1 calls=0/14", "task task_1 tokens=0/50000")
    assert "note: resumed task_1, 1 file(s) changed" in end(run) and len(bodies(folder)) == sent

def test_a_request_file_that_cannot_be_sent_stops_the_start(folder, tmp_path):
    (folder / ".harness").mkdir(mode=0o700)
    (folder / ".harness/drafts").write_text("not a folder")
    (folder / ".harness/checkpoints").write_text("not a folder")
    result = run_cli("work", folder, "--no-tui", "--task-file", text_file(tmp_path, "x"), stdin="quit\n")
    assert result.returncode == 2 and "Traceback" not in result.stderr and "error: the request was not sent" in result.stderr

def test_the_log_can_be_kept_elsewhere(folder, tmp_path):
    end(work(folder, "--log", tmp_path / "other.log"))
    assert verify(tmp_path / "other.log") >= 0 and (tmp_path / "other.log").exists() and not (folder / "audit").exists()

def test_new_needs_a_project(tmp_path):
    scenario = tmp_path / "s.yaml"
    scenario.write_text(yaml.safe_dump({"version": 1, "agents": CONFIG["agents"]}), encoding="utf-8")
    scenario.chmod(0o600)
    result = run_cli("run", CONFIG["policy"], "--scenario", scenario, "--workspace", tmp_path, "--log", tmp_path / "x.log", stdin="new go\nquit\n")
    assert "error no_project" in result.stdout

def test_work_without_a_terminal_says_what_to_do(folder):
    result = run_cli("work", folder, stdin="quit\n")
    assert result.returncode == 2 and "--no-tui" in result.stderr
