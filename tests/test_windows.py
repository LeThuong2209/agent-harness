import json
import os
import subprocess
import pytest
from test_cli_run import ROOT

# 3.80b: bộ chạy trên Windows bằng Docker. Không gọi Docker: chỉ `start.sh` với chương trình giả, và những gì các tệp phải giữ.

WINDOWS = ROOT / "windows"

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
        result = subprocess.run(["sh", str(WINDOWS / "start.sh"), *args], input=typed, capture_output=True, text=True, timeout=20, env=env)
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

def test_login_asks_only_for_what_is_missing_and_opens_nothing(container):
    assert container("login", signed=("claude",), typed="y\n")[1] == ["codex login --device-auth"]

def test_the_container_gets_only_the_system_calls_codex_needs():
    rules = json.loads((WINDOWS / "seccomp.json").read_text(encoding="utf-8"))
    added, *rest = rules["syscalls"]
    assert sorted(added["names"]) == ["clone", "mount", "pivot_root", "umount2", "unshare"] and added["action"] == "SCMP_ACT_ALLOW"
    assert rules["defaultAction"] == "SCMP_ACT_ERRNO" and not any("agent-harness" in rule.get("comment", "") for rule in rest)

def test_the_container_is_locked_down_and_never_gets_the_docker_socket():
    text = (WINDOWS / "harness.ps1").read_text(encoding="utf-8")
    assert all(flag in text for flag in ("'--cap-drop', 'ALL'", "'no-new-privileges'", '"seccomp=$seccomp"'))
    assert "docker.sock" not in text and "privileged'" not in text.replace("'no-new-privileges'", "")

def test_the_image_runs_as_an_ordinary_user_and_pins_the_programs():
    lines = (WINDOWS / "Dockerfile").read_text(encoding="utf-8").splitlines()
    assert "USER node" in lines and lines.index("USER node") > max(i for i, line in enumerate(lines) if line.startswith("RUN"))
    text = "\n".join(lines)
    assert "claude-code@2.1.358" in text and "codex@0.180.0" in text

@pytest.mark.parametrize("name", ["harness.ps1", "install.ps1", "harness.cmd", "install.cmd"])
def test_the_windows_scripts_are_plain_ascii(name):
    # Windows PowerShell 5.1 đọc tệp không có BOM theo bảng mã của máy.
    assert (WINDOWS / name).read_bytes().isascii()
