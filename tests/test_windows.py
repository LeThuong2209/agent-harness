import json
import os
import subprocess
import sys
import tomllib
from types import SimpleNamespace
import pytest
from harness import tui, windows
from test_cli_run import ROOT

# 3.80, 3.81: trên Windows, lệnh `harness` chạy harness trong Docker. Không gọi Docker thật: `start.sh` với chương trình giả, và
# `harness.windows` với đường dẫn kiểu Windows trên một hệ thống tệp giả.

DOCKER = ROOT / "harness" / "docker"
HOME = "C:\\Users\\An Le"
APP = "C:\\code\\app"

@pytest.fixture
def container(tmp_path):
    """Chạy `start.sh` với `claude`, `codex`, `harness` giả. Chương trình giả ghi lại lệnh; đăng nhập là tạo một tệp."""
    calls = tmp_path / "calls"
    calls.touch()
    status = {"claude": "auth status", "codex": "login status"}
    for name in ("claude", "codex", "harness"):
        folder = tmp_path / ("bin" if name == "harness" else f"cli/{name}/bin")
        folder.mkdir(parents=True)
        path = folder / name
        signed = tmp_path / f"{name}-signed"
        path.write_text(f'#!/bin/sh\n[ "$*" = "{status.get(name)}" ] && {{ [ -e "{signed}" ]; exit $?; }}\n'
                        f'echo "{name} $*" >> "{calls}"\n[ {name} = harness ] && echo "PATH=$PATH" >> "{calls}" || touch "{signed}"\nexit 0\n', encoding="utf-8")
        path.chmod(0o755)
    def run(*args, signed=(), typed=""):
        for name in signed:
            (tmp_path / f"{name}-signed").touch()
        env = {**os.environ, "HARNESS_CLI_DIR": str(tmp_path / "cli"), "PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin"}
        result = subprocess.run(["sh", str(DOCKER / "start.sh"), *args], input=typed, capture_output=True, text=True, timeout=20, env=env)
        return result, calls.read_text(encoding="utf-8").splitlines()
    return run

def programs(calls):
    path = next(line for line in calls if line.startswith("PATH="))
    return [name for name in ("claude", "codex") if f"/cli/{name}/bin" in path]

@pytest.mark.parametrize("signed", [("claude",), ("codex",), ("claude", "codex")])
def test_the_harness_sees_only_the_programs_that_are_signed_in(container, signed):
    result, calls = container("--task-file", "my request.md", signed=signed)
    assert result.returncode == 0 and calls[0] == "harness --task-file my request.md" and programs(calls) == list(signed)

def test_the_first_run_offers_both_sign_ins(container):
    result, calls = container(typed="y\ny\n")
    assert calls[:3] == ["claude auth login", "codex login --device-auth", "harness "] and programs(calls) == ["claude", "codex"]

def test_one_account_is_enough(container):
    calls = container(typed="n\ny\n")[1]
    assert calls[:2] == ["codex login --device-auth", "harness "] and programs(calls) == ["codex"]

def test_without_any_account_nothing_opens(container):
    result, calls = container(typed="n\nn\n")
    assert result.returncode == 2 and calls == [] and "harness login" in result.stderr

@pytest.mark.parametrize("args", [["--help"], ["verify", "a.log"], ["rollback", "p", "cp_0001"]])
def test_a_command_that_calls_no_model_needs_no_account(container, args):
    result, calls = container(*args)
    assert result.returncode == 0 and calls[0] == "harness " + " ".join(args) and "Sign in" not in result.stdout

def test_login_asks_only_for_what_is_missing_and_opens_nothing(container):
    assert container("login", signed=("claude",), typed="y\n")[1] == ["codex login --device-auth"]

@pytest.mark.parametrize("typed", ["n\nn\n", ""])
def test_login_without_any_account_is_an_error(container, typed):
    result, calls = container("login", typed=typed)
    assert result.returncode == 2 and calls == [] and "not signed in" in result.stderr

def test_login_that_fails_is_an_error(container, tmp_path):
    container("--help")
    for name in ("claude", "codex"):
        path = tmp_path / "cli" / name / "bin" / name
        path.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    result, _ = container("login", typed="y\ny\n")
    assert result.returncode == 2 and "not signed in" in result.stderr

@pytest.mark.parametrize("signed, typed", [((), "y\nn\n"), ((), "n\ny\n"), (("claude",), "n\n")])
def test_login_with_one_account_is_a_success(container, signed, typed):
    assert container("login", signed=signed, typed=typed)[0].returncode == 0

def test_the_container_gets_only_the_system_calls_codex_needs():
    rules = json.loads((DOCKER / "seccomp.json").read_text(encoding="utf-8"))
    added, *rest = rules["syscalls"]
    assert sorted(added["names"]) == ["clone", "mount", "pivot_root", "umount2", "unshare"] and added["action"] == "SCMP_ACT_ALLOW"
    assert rules["defaultAction"] == "SCMP_ACT_ERRNO" and not any("agent-harness" in rule.get("comment", "") for rule in rest)

def test_the_image_runs_as_an_ordinary_user_and_pins_the_programs():
    lines = (DOCKER / "Dockerfile").read_text(encoding="utf-8").splitlines()
    assert "USER node" in lines and lines.index("USER node") > max(i for i, line in enumerate(lines) if line.startswith("RUN"))
    text = "\n".join(lines)
    pinned, = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]
    assert "claude-code@2.1.358" in text and "codex@0.180.0" in text and pinned in text

def test_the_windows_command_needs_nothing_that_windows_lacks():
    code = "import sys; sys.modules.update(fcntl=None, curses=None, yaml=None, termios=None, pty=None); import harness.windows"
    assert subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, timeout=20).returncode == 0

# ---------- thư mục dự án ----------

def find(start, *there):
    return windows.find_project(start, HOME, lambda path: path in there)

def test_the_project_is_found_from_below():
    assert find(APP + "\\src\\ui", APP + "\\harness.yaml") == APP

def test_the_search_stops_at_the_git_root():
    assert find(APP + "\\src", APP + "\\.git", "C:\\code\\harness.yaml") == APP

@pytest.mark.parametrize("home", [HOME, HOME.upper(), HOME + "\\"])
def test_the_search_stops_before_the_user_folder(home):
    start = HOME + "\\app\\src"
    assert windows.find_project(start, home, lambda path: path in (HOME + "\\harness.yaml", "C:\\Users\\.git")) == start

@pytest.mark.parametrize("start", ["D:\\app", "D:\\"])
def test_a_plain_folder_is_itself(start):
    assert find(start) == start

@pytest.mark.parametrize("folder", ["C:\\", "D:\\", "C:\\Users", HOME, HOME.lower()])
def test_a_folder_that_holds_far_more_than_a_project_is_refused(folder):
    assert windows.too_wide(folder, HOME, "C:\\tools\\harness")

@pytest.mark.parametrize("folder", [HOME + "\\app", "C:\\code", "C:\\Users\\An", "D:\\x"])
def test_an_ordinary_folder_is_accepted(folder):
    assert not windows.too_wide(folder, HOME, "C:\\tools\\harness")

@pytest.mark.parametrize("folder", ["C:\\tools", "C:\\tools\\harness", "C:\\tools\\harness\\docker"])
def test_the_folder_of_the_harness_is_refused(folder):
    assert windows.too_wide(folder, HOME, "C:\\tools\\harness")

# ---------- lệnh docker ----------

def test_each_project_is_mounted_at_a_path_of_its_own():
    made = windows.docker_arguments("agent-harness:1", "C:\\code\\My App", "C:\\code\\My App\\src", ["--task-file", "my request.md"], terminal=True)
    assert "C:\\code\\My App:/c/code/My App" in made and made[made.index("-w") + 1] == "/c/code/My App/src"
    assert made[-3:] == ["agent-harness:1", "--task-file", "my request.md"]

def test_the_container_is_locked_down_and_never_gets_the_docker_socket():
    made = windows.docker_arguments("i", APP, APP, [], terminal=True)
    options = [made[k + 1] for k, item in enumerate(made) if item == "--security-opt"]
    assert made[made.index("--cap-drop") + 1] == "ALL" and "no-new-privileges" in options and f"seccomp={DOCKER / 'seccomp.json'}" in options
    assert "docker.sock" not in " ".join(made) and "--privileged" not in made and made.count("-v") == 2

@pytest.mark.parametrize("terminal, flag", [(True, "-it"), (False, "-i")])
def test_a_terminal_is_asked_for_only_when_there_is_one(terminal, flag):
    assert flag in windows.docker_arguments("i", APP, APP, [], terminal=terminal)

def test_docker_does_not_hold_back_a_key_of_the_harness():
    # Mặc định của Docker là `ctrl-p,ctrl-q`: nó giữ Ctrl-P tới phím kế tiếp.
    made = windows.docker_arguments("agent-harness:1", APP, APP, [], terminal=True)
    keys = made[made.index("--detach-keys") + 1].split(",")
    assert made.index("--detach-keys") < made.index("agent-harness:1") and len(keys) == 2
    for key in keys:
        assert key.startswith("ctrl-") and tui.key_name(chr(ord(key[-1].upper()) - 64)) not in tui._KEYS.values()

def test_without_a_terminal_there_are_no_keys_to_set():
    assert "--detach-keys" not in windows.docker_arguments("i", APP, APP, [], terminal=False)

# ---------- cả lệnh, với docker giả ----------

@pytest.fixture
def machine(monkeypatch, tmp_path):
    """Máy Windows giả: `docker` ghi lại lệnh; `state` nói Docker đang chạy không và có những image nào."""
    state = SimpleNamespace(running=True, tags=[], calls=[], cwd=APP, docker="C:\\Program Files\\Docker\\docker.exe", builds=0, code=0)
    def run(argv, **options):
        assert argv[0] == state.docker
        state.calls.append(argv[1:])
        if argv[1] == "version":
            return SimpleNamespace(returncode=0 if state.running else 1, stdout="")
        if argv[1:3] == ["image", "ls"]:
            return SimpleNamespace(returncode=0, stdout="".join(tag + "\n" for tag in state.tags))
        if argv[1] == "build":
            state.tags.append(argv[argv.index("-t") + 1].partition(":")[2])
            return SimpleNamespace(returncode=state.builds, stdout="")
        return SimpleNamespace(returncode=state.code, stdout="")
    monkeypatch.setattr(windows.subprocess, "run", run)
    monkeypatch.setattr(windows.shutil, "which", lambda name: state.docker)
    monkeypatch.setattr(windows.os, "getcwd", lambda: state.cwd)
    monkeypatch.setattr(windows.os.path, "expanduser", lambda path: HOME)
    monkeypatch.setattr(windows.signal, "signal", lambda *args: None)
    return state

def names(state):
    return [" ".join(call[:2]) if call[0] == "image" else call[0] for call in state.calls]

def test_the_first_run_builds_the_image_then_opens(machine):
    assert windows.main([]) == 0 and names(machine) == ["version", "image ls", "build", "run"]

def test_the_next_run_does_not_build(machine):
    windows.main([])
    machine.calls.clear()
    assert windows.main([]) == 0 and names(machine) == ["version", "image ls", "run"]

def test_an_update_builds_again_and_removes_the_old_image(machine):
    machine.tags = ["old1", "<none>"]
    windows.main([])
    assert names(machine) == ["version", "image ls", "build", "image rm", "run"]
    assert machine.calls[3] == ["image", "rm", "agent-harness:old1"]

def test_a_failed_build_opens_nothing_and_keeps_the_old_image(machine, capsys):
    machine.tags, machine.builds = ["old1"], 1
    assert windows.main([]) == 2 and names(machine)[-1] == "build" and "could not be built" in capsys.readouterr().err

def test_the_tag_follows_the_content(tmp_path):
    (tmp_path / "docker").mkdir()
    (tmp_path / "a.py").write_text("1", encoding="utf-8")
    (tmp_path / "docker" / "Dockerfile").write_text("2", encoding="utf-8")
    first = windows.image_tag(tmp_path)
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "a.pyc").write_text("x", encoding="utf-8")
    assert windows.image_tag(tmp_path) == first
    (tmp_path / "docker" / "Dockerfile").write_text("3", encoding="utf-8")
    assert windows.image_tag(tmp_path) != first

def test_the_exit_code_of_the_harness_comes_back(machine):
    machine.code = 7
    assert windows.main([]) == 7

@pytest.mark.parametrize("args", [["login"], ["--help"], ["-h"]])
def test_a_command_without_a_project_works_anywhere_and_mounts_nothing(machine, args):
    machine.cwd = HOME
    assert windows.main(args) == 0 and machine.calls[-1].count("-v") == 1 and machine.calls[-1][-1] == args[0]

@pytest.mark.parametrize("cwd", [HOME, "C:\\", "\\\\server\\share\\app"])
def test_a_wrong_place_is_refused_before_docker_is_called(machine, cwd, capsys):
    machine.cwd = cwd
    assert windows.main([]) == 2 and machine.calls == [] and capsys.readouterr().err.startswith("error: ")

def test_a_missing_docker_is_explained(machine, monkeypatch, capsys):
    monkeypatch.setattr(windows.shutil, "which", lambda name: None)
    assert windows.main([]) == 2 and "docker.com" in capsys.readouterr().err

def test_a_docker_that_is_not_running_is_explained(machine, capsys):
    machine.running = False
    assert windows.main([]) == 2 and names(machine) == ["version"] and "start Docker Desktop" in capsys.readouterr().err

def test_a_docker_inside_the_project_is_never_run(machine, capsys):
    machine.docker = APP + "\\docker.exe"
    assert windows.main([]) == 2 and machine.calls == []

def test_windows_is_told_not_to_look_for_programs_in_the_current_folder(machine, monkeypatch):
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    seen = []
    monkeypatch.setattr(windows.shutil, "which", lambda name: seen.append(os.environ.get("NoDefaultCurrentDirectoryInExePath")) or machine.docker)
    windows.main([])
    assert seen == ["1"]
