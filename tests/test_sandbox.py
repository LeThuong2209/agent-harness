import base64
import fcntl
import json
import math
import os
import re
import tempfile
import threading
import time
from pathlib import Path
import pytest
from fake_docker import FakeDocker
from harness import sandbox as sb

IMAGE = "python@sha256:" + "b" * 64
PROGRAMS = {"pytest": "/usr/local/bin/pytest", "python": "/usr/local/bin/python"}
PATH_ENV = "PATH=/usr/local/bin:/usr/bin:/bin"

@pytest.fixture
def fake(tmp_path):
    return FakeDocker(tmp_path / "bin")

@pytest.fixture
def src(tmp_path):
    path = tmp_path / "input"
    path.mkdir()
    (path / "a.txt").write_bytes(b"1")
    return path

def make(tmp_path, fake, **kwargs):
    kwargs.setdefault("timeout", 5)
    kwargs.setdefault("admin_timeout", 10)
    fake.configure(ledger=str(tmp_path / "state" / "sandbox-ledger.jsonl"))
    return sb.DockerSandbox(IMAGE, PROGRAMS, tmp_path / "state", docker=str(fake.path), **kwargs)

def refuse(code, fn, *args, **kwargs):
    with pytest.raises(sb.SandboxError) as info:
        fn(*args, **kwargs)
    assert info.value.code == code
    return info.value

def b64(data):
    return base64.b64encode(data).decode("ascii")

def create_argv(fake):
    return next(argv for argv in fake.argvs() if argv[0] == "create")

def container_name(fake):
    return next(token[len("--name="):] for token in create_argv(fake) if token.startswith("--name="))

def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True

def expected_flags(name, src, run_id, memory=268435456, cpus="1", pids=64, tmpfs=33554432, nofile=256):
    return [
        f"--name={name}", "--label=harness-sandbox=1", f"--label=harness-run={run_id}", "--pull=never",
        "--network=none", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only",
        "--user=65534:65534", "--init", "--ipc=none", "--cgroupns=private", "--log-driver=none",
        f"--memory={memory}", f"--memory-swap={memory}", f"--cpus={cpus}", f"--pids-limit={pids}",
        "--ulimit=core=0:0", f"--ulimit=nofile={nofile}:{nofile}",
        f"--tmpfs=/tmp:rw,noexec,nosuid,nodev,size={tmpfs},mode=1777",
        f"--mount=type=bind,src={src},dst=/work,readonly,bind-recursive=disabled",
        "--workdir=/work", "--entrypoint=/usr/bin/env",
    ]

# ---------- cấu hình ----------

@pytest.mark.parametrize("image", [
    "python:3.13-slim", "python", "python@sha256:abc", "sha256:" + "a" * 63, "python@sha256:" + "A" * 64,
    "", None, 5, "python@sha256:" + "a" * 64 + " --privileged", "py thon@sha256:" + "a" * 64,
])
def test_an_image_that_is_not_pinned_by_digest_is_a_bad_config(tmp_path, fake, image):
    refuse("bad_config", sb.DockerSandbox, image, PROGRAMS, tmp_path / "state", docker=str(fake.path))

@pytest.mark.parametrize("image", [
    "python@sha256:" + "a" * 64, "registry.local:5000/team/img@sha256:" + "0" * 64, "sha256:" + "f" * 64,
])
def test_an_image_pinned_by_digest_or_id_is_accepted(tmp_path, fake, image):
    assert sb.DockerSandbox(image, PROGRAMS, tmp_path / "state", docker=str(fake.path))

@pytest.mark.parametrize("programs", [
    None, [], {}, {"": "/bin/x"}, {"a/b": "/bin/x"}, {"a b": "/bin/x"}, {"pytest": "pytest"}, {"pytest": "./pytest"},
    {"pytest": ""}, {"pytest": "/bin/x,y"}, {"pytest": "/bin/x=y"}, {"pytest": "/bin/../x"}, {"pytest": "/bin/x\ny"},
    {"pytest": 5}, {5: "/bin/x"},
])
def test_a_bad_programs_table_is_a_bad_config(tmp_path, fake, programs):
    refuse("bad_config", sb.DockerSandbox, IMAGE, programs, tmp_path / "state", docker=str(fake.path))

@pytest.mark.parametrize("docker", ["docker", "./docker", "", None, 5])
def test_a_docker_path_that_is_not_absolute_is_a_bad_config(tmp_path, docker):
    refuse("bad_config", sb.DockerSandbox, IMAGE, PROGRAMS, tmp_path / "state", docker=docker)

@pytest.mark.parametrize("name", ["memory_bytes", "cpus", "pids", "timeout", "max_output", "tmpfs_bytes", "nofile", "admin_timeout"])
@pytest.mark.parametrize("value", [0, -1, True, "1"])
def test_a_bad_limit_is_a_bad_config(tmp_path, fake, name, value):
    refuse("bad_config", sb.DockerSandbox, IMAGE, PROGRAMS, tmp_path / "state", docker=str(fake.path), **{name: value})

@pytest.mark.parametrize("env", [{"PATH": "/x"}, {"lower": "1"}, {"A B": "1"}, {"1X": "1"}, {"": "1"}, {"A": "1\n2"}, {"A": "x\x7fy"}, {"A": 5}, {"A": "x\x00y"}, "A=1", []])
def test_a_bad_env_is_a_bad_config(tmp_path, fake, env):
    refuse("bad_config", sb.DockerSandbox, IMAGE, PROGRAMS, tmp_path / "state", docker=str(fake.path), env=env)

def test_a_state_dir_that_is_a_file_is_a_bad_config(tmp_path, fake):
    (tmp_path / "file").write_bytes(b"1")
    refuse("bad_config", sb.DockerSandbox, IMAGE, PROGRAMS, tmp_path / "file", docker=str(fake.path))

def test_a_state_dir_that_is_a_symlink_is_a_bad_config(tmp_path, fake):
    (tmp_path / "real").mkdir()
    os.symlink(tmp_path / "real", tmp_path / "link")
    refuse("bad_config", sb.DockerSandbox, IMAGE, PROGRAMS, tmp_path / "link", docker=str(fake.path))

def test_a_missing_state_dir_is_created_private(tmp_path, fake):
    make(tmp_path, fake)
    assert (tmp_path / "state").stat().st_mode & 0o777 == 0o700

def test_the_defaults_are_the_documented_constants():
    assert (sb.MAX_SANDBOX_MEMORY_BYTES, sb.MAX_SANDBOX_PIDS, sb.SANDBOX_TIMEOUT, sb.SANDBOX_OUTPUT_BYTES) == (268435456, 64, 60, 65536)
    assert (sb.SANDBOX_TMPFS_BYTES, sb.SANDBOX_NOFILE, sb.SANDBOX_ADMIN_TIMEOUT) == (33554432, 256, 10)

# ---------- check_backend ----------

def test_check_backend_asks_the_daemon_and_the_image_and_nothing_else(tmp_path, fake):
    make(tmp_path, fake).check_backend()
    assert fake.subcommands() == ["info", "image inspect"]
    assert fake.argvs()[1] == ["image", "inspect", IMAGE]

def test_a_missing_docker_binary_is_sandbox_unavailable(tmp_path):
    box = sb.DockerSandbox(IMAGE, PROGRAMS, tmp_path / "state", docker=str(tmp_path / "nowhere" / "docker"))
    refuse("sandbox_unavailable", box.check_backend)

def test_a_docker_that_is_not_executable_is_sandbox_unavailable(tmp_path):
    (tmp_path / "docker").write_text("#!/bin/sh\n", encoding="utf-8")
    box = sb.DockerSandbox(IMAGE, PROGRAMS, tmp_path / "state", docker=str(tmp_path / "docker"))
    refuse("sandbox_unavailable", box.check_backend)

def test_a_stopped_daemon_is_sandbox_unavailable(tmp_path, fake):
    fake.configure(info_exit=1)
    refuse("sandbox_unavailable", make(tmp_path, fake).check_backend)

def test_a_daemon_that_hangs_is_sandbox_unavailable_after_the_admin_timeout(tmp_path, fake):
    fake.configure(info_hang=True)
    started = time.monotonic()
    refuse("sandbox_unavailable", make(tmp_path, fake, admin_timeout=0.4).check_backend)
    assert time.monotonic() - started < 5

def test_a_missing_image_is_sandbox_unavailable(tmp_path, fake):
    fake.configure(image_missing=True)
    error = refuse("sandbox_unavailable", make(tmp_path, fake).check_backend)
    assert error.detail == "the sandbox image is not available"

def test_an_image_that_declares_volumes_is_a_bad_config(tmp_path, fake):
    fake.configure(volumes={"/data": {}})
    refuse("bad_config", make(tmp_path, fake).check_backend)

def test_an_image_id_that_differs_from_the_pinned_id_is_a_bad_config(tmp_path, fake):
    fake.configure(image_id="sha256:" + "d" * 64)
    box = sb.DockerSandbox("sha256:" + "e" * 64, PROGRAMS, tmp_path / "state", docker=str(fake.path))
    refuse("bad_config", box.check_backend)

def test_a_pinned_image_id_that_matches_is_accepted(tmp_path, fake):
    fake.configure(image_id="sha256:" + "e" * 64)
    sb.DockerSandbox("sha256:" + "e" * 64, PROGRAMS, tmp_path / "state", docker=str(fake.path)).check_backend()

@pytest.mark.parametrize("setting", [{"info_exit": 1}, {"image_missing": True}, {"create_exit": 1}])
def test_errors_never_echo_what_docker_printed(tmp_path, fake, src, setting):
    fake.configure(**setting)
    with pytest.raises(sb.SandboxError) as info:
        make(tmp_path, fake).run("pytest", ["-q"], src)
    assert "MARKER" not in str(info.value) and "MARKER" not in info.value.detail and "MARKER" not in info.value.output

# ---------- dòng lệnh create ----------

def run_ok(tmp_path, fake, src, args=("-q", "tests"), **kwargs):
    box = make(tmp_path, fake, **kwargs)
    return box, box.run("pytest", list(args), src)

def test_the_create_command_is_exactly_the_expected_one(tmp_path, fake, src):
    box, _ = run_ok(tmp_path, fake, src)
    expected = ["create", *expected_flags(container_name(fake), src, box.run_id), IMAGE, "-i", PATH_ENV,
                "HOME=/tmp", "PYTHONDONTWRITEBYTECODE=1", "/usr/local/bin/pytest", "-q", "tests"]
    assert create_argv(fake) == expected

def test_the_limits_come_from_the_configuration(tmp_path, fake, src):
    box, _ = run_ok(tmp_path, fake, src, memory_bytes=1048576, cpus=0.5, pids=8, tmpfs_bytes=4096, nofile=32)
    flags = create_argv(fake)
    for token in ("--memory=1048576", "--memory-swap=1048576", "--cpus=0.5", "--pids-limit=8",
                  "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=4096,mode=1777", "--ulimit=nofile=32:32"):
        assert token in flags

@pytest.mark.parametrize("index", range(len(expected_flags("N", "/s", "R"))))
def test_every_isolation_flag_is_present_exactly_once(tmp_path, fake, src, index):
    box, _ = run_ok(tmp_path, fake, src)
    token = expected_flags(container_name(fake), src, box.run_id)[index]
    assert create_argv(fake).count(token) == 1

@pytest.mark.parametrize("forbidden", [
    "--privileged", "-v", "--volume", "-p", "--publish", "--env-file", "--cap-add", "--device", "--pid=host",
    "--userns=host", "--network=host", "--ipc=host", "--rm", "-t", "--tty", "--interactive", "--security-opt=seccomp=unconfined",
    "--add-host", "--dns", "--link", "--volumes-from", "--mount=type=bind,src=/,dst=/host",
])
def test_no_dangerous_flag_ever_appears_in_any_docker_command(tmp_path, fake, src, forbidden):
    run_ok(tmp_path, fake, src)
    assert not any(forbidden in argv for argv in fake.argvs())

def test_docker_run_is_never_called(tmp_path, fake, src):
    run_ok(tmp_path, fake, src)
    assert "run" not in fake.subcommands() and "pull" not in fake.subcommands()

def test_arguments_come_after_the_program_and_are_never_interpreted(tmp_path, fake, src):
    args = ["--privileged", "a b;$(x)", "-v", "x:/y"]
    run_ok(tmp_path, fake, src, args=args)
    argv = create_argv(fake)
    assert argv[argv.index("/usr/local/bin/pytest") + 1:] == args
    assert argv.index("/usr/local/bin/pytest") > argv.index(IMAGE)

def test_the_environment_is_only_path_plus_the_configured_variables(tmp_path, fake, src):
    run_ok(tmp_path, fake, src, env={"HOME": "/tmp/h", "ZED": "1", "ALPHA": "2"})
    argv = create_argv(fake)
    assert argv[argv.index(IMAGE) + 1:argv.index("/usr/local/bin/pytest")] == ["-i", PATH_ENV, "ALPHA=2", "HOME=/tmp/h", "ZED=1"]

def test_the_docker_cli_gets_a_minimal_environment_and_an_empty_config_dir(tmp_path, fake, src, monkeypatch):
    monkeypatch.setenv("SECRET_MARKER", "MARKER")
    run_ok(tmp_path, fake, src)
    for call in fake.calls():
        assert "SECRET_MARKER" not in call["env"] and "HOME" not in call["env"]
        assert call["config_listing"] == []

def test_the_docker_config_dir_is_removed_afterwards(tmp_path, fake, src):
    run_ok(tmp_path, fake, src)
    assert not Path(fake.calls()[0]["env"]["DOCKER_CONFIG"]).exists()

def test_the_container_is_started_attached_without_stdin(tmp_path, fake, src):
    run_ok(tmp_path, fake, src)
    assert ["start", "-a", container_name(fake)] in fake.argvs()

def test_the_container_name_and_run_id_are_random_and_labelled(tmp_path, fake, src):
    box, _ = run_ok(tmp_path, fake, src)
    assert re.fullmatch(r"harness-sbx-[0-9a-f]{16}", container_name(fake))
    assert re.fullmatch(r"[0-9a-f]{8}", box.run_id)

def test_two_runs_use_different_container_names(tmp_path, fake, src):
    box, _ = run_ok(tmp_path, fake, src)
    first = container_name(fake)
    box.run("pytest", [], src)
    names = [token for argv in fake.argvs() if argv[0] == "create" for token in argv if token.startswith("--name=")]
    assert len(set(names)) == 2 and first[:12] == "harness-sbx-"

# ---------- đầu vào ----------

@pytest.mark.parametrize("program", ["rm", "", "../pytest", "/usr/local/bin/pytest", "PYTEST", None, 5])
def test_a_program_outside_the_table_is_refused_before_any_docker_call(tmp_path, fake, src, program):
    box = make(tmp_path, fake)
    refuse("unknown_program", box.run, program, [], src)
    assert fake.calls() == []

@pytest.mark.parametrize("args", ["-q", None, [1], [["a"]], ["ok", None], ["a\x00b"]])
def test_bad_arguments_are_a_bad_config(tmp_path, fake, src, args):
    refuse("bad_config", make(tmp_path, fake).run, "pytest", args, src)
    assert fake.calls() == []

@pytest.mark.parametrize("kind", ["relative", "comma", "equals", "space", "newline", "dotdot", "missing", "file", "link", "empty", "none", "int"])
def test_a_bad_input_dir_is_a_bad_config(tmp_path, fake, kind):
    (tmp_path / "file").write_bytes(b"1")
    os.symlink(tmp_path, tmp_path / "link")
    paths = {
        "relative": "input", "comma": str(tmp_path / "a,b"), "equals": str(tmp_path / "a=b"), "space": str(tmp_path / "a b"),
        "newline": str(tmp_path / "a\nb"), "dotdot": str(tmp_path / "x" / ".." / "input"), "missing": str(tmp_path / "missing"),
        "file": str(tmp_path / "file"), "link": str(tmp_path / "link"), "empty": "", "none": None, "int": 5,
    }
    for name in ("a,b", "a=b", "a b", "a\nb"):
        (tmp_path / name).mkdir()
    (tmp_path / "x").mkdir()
    refuse("bad_config", make(tmp_path, fake).run, "pytest", [], paths[kind])
    assert fake.calls() == []

def test_an_input_dir_with_a_dotdot_that_resolves_to_a_real_directory_is_still_refused(tmp_path, fake, src):
    (tmp_path / "x").mkdir()
    refuse("bad_config", make(tmp_path, fake).run, "pytest", [], str(tmp_path / "x" / ".." / "input"))
    assert fake.calls() == []

def test_the_mount_source_is_the_given_input_dir(tmp_path, fake, src):
    run_ok(tmp_path, fake, src)
    assert f"--mount=type=bind,src={src},dst=/work,readonly,bind-recursive=disabled" in create_argv(fake)

# ---------- kết quả ----------

def test_a_normal_run_calls_docker_in_the_expected_order(tmp_path, fake, src):
    run_ok(tmp_path, fake, src)
    assert fake.subcommands() == ["info", "image inspect", "create", "start", "inspect", "rm", "inspect"]

def test_the_backend_is_checked_once_per_sandbox(tmp_path, fake, src):
    box, _ = run_ok(tmp_path, fake, src)
    box.run("pytest", [], src)
    assert fake.subcommands().count("info") == 1

def test_a_normal_run_returns_the_output_exit_code_and_duration(tmp_path, fake, src):
    fake.configure(stdout_b64=b64(b"hello\n"))
    _, result = run_ok(tmp_path, fake, src)
    assert (result.exit_code, result.output, result.oom_killed) == (0, "hello\n", False)
    assert isinstance(result.duration, float) and result.duration >= 0

def test_the_container_is_removed_after_a_normal_run(tmp_path, fake, src):
    run_ok(tmp_path, fake, src)
    assert fake.containers() == []

@pytest.mark.parametrize("code", [1, 2, 3, 125, 126, 127])
def test_a_program_that_fails_is_a_result_not_an_error(tmp_path, fake, src, code):
    fake.configure(exit_code=code, cli_exit=code)
    _, result = run_ok(tmp_path, fake, src)
    assert result.exit_code == code

def test_the_exit_code_comes_from_inspect_not_from_the_docker_cli(tmp_path, fake, src):
    fake.configure(exit_code=5, cli_exit=0)
    assert run_ok(tmp_path, fake, src)[1].exit_code == 5

def test_an_oom_kill_is_reported(tmp_path, fake, src):
    fake.configure(oom=True, exit_code=137)
    result = run_ok(tmp_path, fake, src)[1]
    assert (result.exit_code, result.oom_killed) == (137, True)

def test_stdout_and_stderr_are_both_in_the_output(tmp_path, fake, src):
    fake.configure(stdout_b64=b64(b"out"), stderr_b64=b64(b"err"))
    output = run_ok(tmp_path, fake, src)[1].output
    assert sorted(output) == sorted("outerr")

def test_a_container_docker_could_not_start_is_start_failed(tmp_path, fake, src):
    fake.configure(start_mode="docker_error")
    error = refuse("start_failed", make(tmp_path, fake).run, "pytest", [], src)
    assert "MARKER" not in str(error)
    assert fake.containers() == []

def test_a_failed_create_is_start_failed_and_leaves_no_pending_entry(tmp_path, fake, src):
    fake.configure(create_exit=1)
    box = make(tmp_path, fake)
    refuse("start_failed", box.run, "pytest", [], src)
    assert box.pending() == []

def test_a_create_that_prints_no_container_id_is_start_failed(tmp_path, fake, src):
    fake.configure(create_output="not-an-id")
    refuse("start_failed", make(tmp_path, fake).run, "pytest", [], src)
    assert fake.containers() == []

@pytest.mark.parametrize("output", ["a" * 64 + "x", "a" * 64 + "\nb"])
def test_a_create_that_prints_more_than_a_container_id_is_start_failed(tmp_path, fake, src, output):
    fake.configure(create_output=output)
    refuse("start_failed", make(tmp_path, fake).run, "pytest", [], src)
    assert "start" not in fake.subcommands() and fake.containers() == []

def test_a_create_that_exits_non_zero_is_start_failed_even_if_it_printed_an_id(tmp_path, fake, src):
    fake.configure(create_exit_after=1)
    box = make(tmp_path, fake)
    refuse("start_failed", box.run, "pytest", [], src)
    assert "start" not in fake.subcommands() and fake.containers() == [] and box.pending() == []

@pytest.mark.parametrize("setting", [{"exit_code": "0"}, {"exit_code": True}, {"exit_code": None}, {"oom": 1}, {"oom": "no"}, {"oom": None}])
def test_an_exit_code_or_oom_flag_of_the_wrong_type_is_start_failed(tmp_path, fake, src, setting):
    fake.configure(**setting)
    refuse("start_failed", make(tmp_path, fake).run, "pytest", [], src)
    assert fake.containers() == []

@pytest.mark.parametrize("status", ["running", "paused", "restarting", "removing", "dead", "created", "", None, 5])
def test_a_container_that_is_not_in_the_exited_state_after_the_run_is_start_failed(tmp_path, fake, src, status):
    fake.configure(status=status)
    refuse("start_failed", make(tmp_path, fake).run, "pytest", [], src)
    assert fake.containers() == []

def test_the_output_is_complete_even_when_the_reader_is_slow(tmp_path, fake, src, monkeypatch):
    real = os.read

    def slow(fd, size):
        if threading.current_thread().daemon:
            time.sleep(0.3)
        return real(fd, size)

    monkeypatch.setattr(os, "read", slow)
    fake.configure(stdout_b64=b64(b"hello"))
    assert make(tmp_path, fake).run("pytest", [], src).output == "hello"

@pytest.mark.parametrize("raw, text", [
    (b"a\x1b[31mred\x1b[0m", "a\ufffd[31mred\ufffd[0m"), (b"a\x00b", "a\ufffdb"), (b"a\x07b", "a\ufffdb"),
    (b"a\rb", "a\ufffdb"), (b"a\x7fb", "a\ufffdb"), (b"a\nb\tc", "a\nb\tc"), (b"ok\xffbad", "ok\ufffdbad"),
])
def test_control_bytes_and_bad_utf8_are_replaced_in_the_output(tmp_path, fake, src, raw, text):
    fake.configure(stdout_b64=b64(raw))
    assert run_ok(tmp_path, fake, src)[1].output == text

# ---------- giới hạn đầu ra ----------

def test_an_output_of_exactly_the_limit_is_accepted(tmp_path, fake, src):
    fake.configure(stdout_b64=b64(b"x" * 100))
    assert run_ok(tmp_path, fake, src, max_output=100)[1].output == "x" * 100

def test_an_output_one_byte_over_the_limit_is_an_output_limit_error(tmp_path, fake, src):
    fake.configure(stdout_b64=b64(b"x" * 101))
    error = refuse("output_limit", make(tmp_path, fake, max_output=100).run, "pytest", [], src)
    assert error.truncated is True and error.output == "x" * 100

def test_a_flood_without_newlines_is_stopped_and_cleaned_up(tmp_path, fake, src):
    fake.configure(start_mode="flood")
    started = time.monotonic()
    error = refuse("output_limit", make(tmp_path, fake, max_output=1000).run, "pytest", [], src)
    assert len(error.output) <= 1000 and error.truncated is True
    assert time.monotonic() - started < 10
    assert fake.containers() == [] and ["kill", container_name(fake)] in fake.argvs()

def test_a_flood_on_both_streams_shares_one_limit(tmp_path, fake, src):
    fake.configure(start_mode="flood_both")
    error = refuse("output_limit", make(tmp_path, fake, max_output=5000).run, "pytest", [], src)
    assert len(error.output) <= 5000

def test_an_output_cut_inside_a_character_does_not_crash(tmp_path, fake, src):
    fake.configure(stdout_b64=b64("ééé".encode()))
    error = refuse("output_limit", make(tmp_path, fake, max_output=3).run, "pytest", [], src)
    assert error.output == "é\ufffd"

# ---------- hết giờ và hủy ----------

def test_a_run_that_takes_too_long_is_killed_and_removed(tmp_path, fake, src):
    fake.configure(start_mode="hang", stdout_b64=b64(b"partial"))
    box = make(tmp_path, fake, timeout=0.5)
    started = time.monotonic()
    error = refuse("timeout", box.run, "pytest", [], src)
    assert time.monotonic() - started < 8
    assert error.output == "partial"
    assert fake.subcommands().index("kill") < fake.subcommands().index("rm")
    assert fake.containers() == [] and box.pending() == []

def test_the_attached_docker_cli_process_is_gone_after_a_timeout(tmp_path, fake, src):
    fake.configure(start_mode="hang")
    refuse("timeout", make(tmp_path, fake, timeout=0.4).run, "pytest", [], src)
    pid = next(call["pid"] for call in fake.calls() if call["argv"][0] == "start")
    assert not alive(pid)

def test_a_create_that_takes_longer_than_the_deadline_is_a_timeout_and_cleaned_by_name(tmp_path, fake, src):
    fake.configure(create_sleep=3)
    box = make(tmp_path, fake, timeout=0.5)
    started = time.monotonic()
    refuse("timeout", box.run, "pytest", [], src)
    assert time.monotonic() - started < 8
    assert any(argv[:2] == ["rm", "-f"] for argv in fake.argvs()) and box.pending() == []

def test_a_cancel_set_before_the_run_does_nothing_at_all(tmp_path, fake, src):
    event = threading.Event()
    event.set()
    refuse("cancelled", make(tmp_path, fake).run, "pytest", [], src, cancel=event)
    assert fake.calls() == []

def test_a_cancel_during_the_run_kills_and_removes_the_container(tmp_path, fake, src):
    fake.configure(start_mode="hang")
    event = threading.Event()
    threading.Timer(0.4, event.set).start()
    box = make(tmp_path, fake, timeout=30)
    started = time.monotonic()
    refuse("cancelled", box.run, "pytest", [], src, cancel=event)
    assert time.monotonic() - started < 10
    assert "kill" in fake.subcommands() and fake.containers() == [] and box.pending() == []

def test_a_cancelled_run_keeps_the_output_it_had_already_produced(tmp_path, fake, src):
    fake.configure(start_mode="hang", stdout_b64=b64(b"partial"))
    event = threading.Event()

    def cancel_after_output():
        # Đếm từ lúc `start` đã chạy, không từ lúc gọi `run`: các lệnh Docker giả trước đó có thể khởi động chậm.
        wait_for(fake, "start", limit=15)
        time.sleep(1)
        event.set()

    threading.Thread(target=cancel_after_output).start()
    error = refuse("cancelled", make(tmp_path, fake, timeout=30).run, "pytest", [], src, cancel=event)
    assert error.output == "partial"

def test_a_cancel_while_the_container_is_being_created_still_cleans_up(tmp_path, fake, src):
    fake.configure(create_sleep=0.8)
    event = threading.Event()
    threading.Timer(0.3, event.set).start()
    box = make(tmp_path, fake, timeout=30)
    refuse("cancelled", box.run, "pytest", [], src, cancel=event)
    assert "start" not in fake.subcommands()
    assert fake.containers() == [] and box.pending() == []

def test_a_cancel_object_that_is_not_an_event_is_a_bad_config(tmp_path, fake, src):
    refuse("bad_config", make(tmp_path, fake).run, "pytest", [], src, cancel=object())

# ---------- sổ container và dọn dẹp ----------

def ledger_lines(tmp_path):
    path = tmp_path / "state" / "sandbox-ledger.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()] if path.exists() else []

def test_the_ledger_names_the_container_before_create_is_called(tmp_path, fake, src):
    run_ok(tmp_path, fake, src)
    call = next(call for call in fake.calls() if call["argv"][0] == "create")
    assert container_name(fake) in call["ledger"]

def test_the_ledger_marks_the_container_removed_after_a_normal_run(tmp_path, fake, src):
    box, _ = run_ok(tmp_path, fake, src)
    assert [line["state"] for line in ledger_lines(tmp_path)] == ["creating", "removed"] and box.pending() == []

def test_the_ledger_file_is_private_and_never_holds_arguments_or_output(tmp_path, fake, src):
    fake.configure(stdout_b64=b64(b"MARKER"))
    run_ok(tmp_path, fake, src, args=["MARKER"])
    path = tmp_path / "state" / "sandbox-ledger.jsonl"
    assert path.stat().st_mode & 0o777 == 0o600 and "MARKER" not in path.read_text(encoding="utf-8")

def test_a_kill_that_fails_is_harmless_when_the_removal_is_confirmed(tmp_path, fake, src):
    fake.configure(start_mode="hang", kill_exit=1)
    box = make(tmp_path, fake, timeout=0.4)
    refuse("timeout", box.run, "pytest", [], src)
    assert box.pending() == [] and fake.containers() == []

def test_a_kill_that_hangs_does_not_block_the_removal(tmp_path, fake, src):
    fake.configure(start_mode="hang", kill_hang=True)
    started = time.monotonic()
    refuse("timeout", make(tmp_path, fake, timeout=0.4, admin_timeout=3).run, "pytest", [], src)
    assert time.monotonic() - started < 15 and "rm" in fake.subcommands()

def test_a_container_that_cannot_be_removed_is_cleanup_pending(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True)
    box = make(tmp_path, fake, timeout=0.4)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    assert box.pending() == [container_name(fake)]

def test_a_pending_container_blocks_the_next_run_without_calling_create(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True)
    box = make(tmp_path, fake, timeout=0.4)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    before = fake.subcommands().count("create")
    refuse("cleanup_pending", box.run, "pytest", [], src)
    assert fake.subcommands().count("create") == before

def test_a_new_sandbox_on_the_same_state_dir_still_sees_the_pending_container(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True)
    refuse("cleanup_pending", make(tmp_path, fake, timeout=0.4).run, "pytest", [], src)
    again = make(tmp_path, fake)
    assert again.pending() == [container_name(fake)]
    refuse("cleanup_pending", again.run, "pytest", [], src)

def test_recover_removes_only_the_containers_in_the_ledger(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True, extra_names=["harness-sbx-foreign"])
    box = make(tmp_path, fake, timeout=0.4)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    name = container_name(fake)
    fake.configure(rm_noop=False)
    assert box.recover() == [name]
    assert box.pending() == [] and fake.containers() == []
    assert not any(argv[:2] == ["rm", "-f"] and argv[-1] == "harness-sbx-foreign" for argv in fake.argvs())

def test_recover_leaves_the_entry_pending_when_removal_cannot_be_confirmed(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True)
    box = make(tmp_path, fake, timeout=0.4)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    assert box.recover() == [] and box.pending() == [container_name(fake)]

def test_recover_needs_a_working_docker(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True)
    box = make(tmp_path, fake, timeout=0.4)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    fake.configure(info_exit=1)
    refuse("sandbox_unavailable", make(tmp_path, fake).recover)
    assert len(make(tmp_path, fake).pending()) == 1

def test_a_run_works_again_after_recover(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True)
    box = make(tmp_path, fake, timeout=0.4)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    fake.configure(start_mode="ok", rm_noop=False)
    box.recover()
    assert box.run("pytest", [], src).exit_code == 0

def test_strays_lists_labelled_containers_that_are_not_in_the_ledger_and_removes_nothing(tmp_path, fake, src):
    fake.configure(extra_names=["harness-sbx-foreign"])
    box = make(tmp_path, fake)
    assert box.strays() == ["harness-sbx-foreign"]
    assert not any(argv[0] in ("rm", "kill") for argv in fake.argvs())

def test_strays_asks_docker_for_labelled_containers_only(tmp_path, fake):
    make(tmp_path, fake).strays()
    argv = next(argv for argv in fake.argvs() if argv[0] == "ps")
    assert "--filter=label=harness-sandbox=1" in argv and "-a" in argv

def test_strays_ignores_containers_that_are_in_the_ledger(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True, extra_names=["harness-sbx-foreign"])
    box = make(tmp_path, fake, timeout=0.4)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    assert box.strays() == ["harness-sbx-foreign"]

def test_strays_are_sorted(tmp_path, fake):
    fake.configure(extra_names=["harness-sbx-b", "harness-sbx-c", "harness-sbx-a"])
    assert make(tmp_path, fake).strays() == ["harness-sbx-a", "harness-sbx-b", "harness-sbx-c"]

def test_strays_without_a_working_docker_is_sandbox_unavailable(tmp_path):
    box = sb.DockerSandbox(IMAGE, PROGRAMS, tmp_path / "state", docker=str(tmp_path / "nowhere" / "docker"))
    refuse("sandbox_unavailable", box.strays)

def test_recover_with_an_empty_ledger_never_calls_docker(tmp_path, fake):
    fake.configure(info_exit=1)
    assert make(tmp_path, fake).recover() == []
    assert fake.calls() == []

def test_pending_is_empty_for_a_fresh_sandbox(tmp_path, fake):
    assert make(tmp_path, fake).pending() == []

def test_docker_failures_during_cleanup_never_echo_docker_output(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_exit=1, kill_exit=1)
    with pytest.raises(sb.SandboxError) as info:
        make(tmp_path, fake, timeout=0.4).run("pytest", [], src)
    assert "MARKER" not in str(info.value) and "MARKER" not in info.value.output

# ---------- khóa liên tiến trình, nhãn chủ sở hữu, lỗi inspect không rõ, create muộn (CX-037, CX-038) ----------

def run_in_thread(box, src, errors, **kwargs):
    def target():
        try:
            box.run("pytest", [], src, **kwargs)
        except sb.SandboxError as error:
            errors.append(error)
    thread = threading.Thread(target=target)
    thread.start()
    return thread

def wait_for(fake, subcommand, limit=5):
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline and subcommand not in fake.subcommands():
        time.sleep(0.02)

def test_a_second_sandbox_on_the_same_state_dir_is_busy_while_a_run_is_in_progress(tmp_path, fake, src):
    fake.configure(start_mode="hang")
    errors = []
    thread = run_in_thread(make(tmp_path, fake, timeout=1.5), src, errors)
    wait_for(fake, "start")
    before = len(fake.calls())
    refuse("busy", make(tmp_path, fake).run, "pytest", [], src)
    assert len(fake.calls()) == before
    thread.join()
    assert [error.code for error in errors] == ["timeout"]

def test_recover_is_busy_and_does_nothing_while_another_sandbox_is_running(tmp_path, fake, src):
    fake.configure(start_mode="hang")
    errors = []
    thread = run_in_thread(make(tmp_path, fake, timeout=1.5), src, errors)
    wait_for(fake, "start")
    before = len(fake.calls())
    refuse("busy", make(tmp_path, fake).recover)
    assert not any(argv[0] in ("kill", "rm") for argv in fake.argvs()[before:])
    thread.join()

def test_the_lock_is_released_after_a_normal_run(tmp_path, fake, src):
    run_ok(tmp_path, fake, src)
    assert make(tmp_path, fake).run("pytest", [], src).exit_code == 0

def test_the_lock_is_released_after_a_timeout(tmp_path, fake, src):
    fake.configure(start_mode="hang")
    refuse("timeout", make(tmp_path, fake, timeout=0.4).run, "pytest", [], src)
    fake.configure(start_mode="ok")
    assert make(tmp_path, fake).run("pytest", [], src).exit_code == 0

def test_a_new_sandbox_can_recover_after_another_left_a_container_pending(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True)
    refuse("cleanup_pending", make(tmp_path, fake, timeout=0.4).run, "pytest", [], src)
    name = container_name(fake)
    fake.configure(rm_noop=False)
    assert make(tmp_path, fake).recover() == [name]

def test_the_lock_file_is_private(tmp_path, fake, src):
    run_ok(tmp_path, fake, src)
    assert (tmp_path / "state" / "sandbox.lock").stat().st_mode & 0o777 == 0o600

def test_the_ledger_records_the_run_id_of_each_container(tmp_path, fake, src):
    box, _ = run_ok(tmp_path, fake, src)
    assert {line["run"] for line in ledger_lines(tmp_path)} == {box.run_id}

def test_recover_leaves_a_container_whose_run_label_differs_from_the_ledger(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True)
    box = make(tmp_path, fake, timeout=0.4)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    fake.configure(rm_noop=False, label_run="somebody-else")
    before = len(fake.calls())
    assert box.recover() == []
    assert not any(argv[0] in ("kill", "rm") for argv in fake.argvs()[before:])
    assert box.pending() == [container_name(fake)]

def test_recover_leaves_a_container_that_does_not_carry_the_harness_label(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True)
    box = make(tmp_path, fake, timeout=0.4)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    fake.configure(rm_noop=False, label_sandbox="0")
    before = len(fake.calls())
    assert box.recover() == []
    assert not any(argv[0] in ("kill", "rm") for argv in fake.argvs()[before:])

def test_recover_kills_a_container_before_it_removes_it(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True)
    box = make(tmp_path, fake, timeout=0.4)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    fake.configure(rm_noop=False)
    before = len(fake.calls())
    box.recover()
    later = fake.subcommands()[before:]
    assert later.index("kill") < later.index("rm")

def test_the_docker_config_dir_is_removed_even_when_docker_cannot_be_started(tmp_path, monkeypatch):
    (tmp_path / "docker").write_text("#!/bin/sh\n", encoding="utf-8")
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    box = sb.DockerSandbox(IMAGE, PROGRAMS, tmp_path / "state", docker=str(tmp_path / "docker"))
    refuse("sandbox_unavailable", box.check_backend)
    assert list(scratch.iterdir()) == []

def test_recover_inspects_the_labels_before_it_removes_anything(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True)
    box = make(tmp_path, fake, timeout=0.4)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    fake.configure(rm_noop=False)
    before = len(fake.calls())
    box.recover()
    later = fake.subcommands()[before:]
    assert later.index("inspect") < later.index("rm")

def test_recover_resolves_an_entry_whose_container_is_already_gone(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True)
    box = make(tmp_path, fake, timeout=0.4)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    name = container_name(fake)
    (fake.dir / "state.json").write_text(json.dumps({"containers": {}}), encoding="utf-8")
    assert box.recover() == [name] and box.pending() == []

def test_an_unclear_inspect_error_keeps_the_container_pending_instead_of_assuming_it_is_gone(tmp_path, fake, src):
    fake.configure(start_mode="hang", inspect_error=True)
    box = make(tmp_path, fake, timeout=0.4)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    assert box.pending() == [container_name(fake)]

def test_a_container_created_late_after_the_create_was_killed_is_still_removed(tmp_path, fake, src):
    fake.configure(create_late_register=0.6)
    box = make(tmp_path, fake, timeout=0.3)
    started = time.monotonic()
    refuse("timeout", box.run, "pytest", [], src)
    assert time.monotonic() - started < 15
    time.sleep(1.0)
    assert fake.containers() == [] and box.pending() == []

# ---------- sổ ghi dở, strays sau removed, giới hạn vô hạn, kiểm tra trước start ----------

def limited_write(tmp_path, per_call):
    real = os.write
    ledger = tmp_path / "state" / "sandbox-ledger.jsonl"

    def write(fd, data):
        try:
            same = os.fstat(fd).st_ino == ledger.stat().st_ino
        except OSError:
            same = False
        if not same:
            return real(fd, data)
        if per_call is None:
            raise OSError(28, "no space left")
        return real(fd, data[:per_call]) if per_call else 0

    return write

def ledger_lines_valid(tmp_path):
    path = tmp_path / "state" / "sandbox-ledger.jsonl"
    lines = []
    for text in path.read_text(encoding="utf-8").splitlines():
        try:
            lines.append(json.loads(text))
        except ValueError:
            continue
    return lines

def test_a_ledger_write_that_is_split_in_pieces_is_still_written_completely(tmp_path, fake, src, monkeypatch):
    monkeypatch.setattr(os, "write", limited_write(tmp_path, 8))
    box = make(tmp_path, fake)
    assert box.run("pytest", [], src).exit_code == 0
    assert [line["state"] for line in ledger_lines(tmp_path)] == ["creating", "removed"]

def test_a_ledger_write_that_makes_no_progress_stops_before_create(tmp_path, fake, src, monkeypatch):
    monkeypatch.setattr(os, "write", limited_write(tmp_path, 0))
    refuse("sandbox_unavailable", make(tmp_path, fake).run, "pytest", [], src)
    assert "create" not in fake.subcommands()

def test_a_ledger_write_that_fails_stops_before_create(tmp_path, fake, src, monkeypatch):
    monkeypatch.setattr(os, "write", limited_write(tmp_path, None))
    refuse("sandbox_unavailable", make(tmp_path, fake).run, "pytest", [], src)
    assert "create" not in fake.subcommands()

def test_strays_reports_a_container_that_reappears_after_it_was_recorded_as_removed(tmp_path, fake, src):
    box = make(tmp_path, fake)
    box.run("pytest", [], src)
    name = container_name(fake)
    fake.configure(extra_names=[name])
    assert box.strays() == [name]

@pytest.mark.parametrize("name", ["timeout", "admin_timeout", "cpus"])
@pytest.mark.parametrize("value", [math.inf, 10 ** 400])
def test_an_infinite_or_overflowing_limit_is_a_bad_config(tmp_path, fake, name, value):
    refuse("bad_config", sb.DockerSandbox, IMAGE, PROGRAMS, tmp_path / "state", docker=str(fake.path), **{name: value})

def spy_start(monkeypatch):
    calls = []
    real = sb.DockerSandbox._start

    def start(self, *args, **kwargs):
        calls.append(1)
        return real(self, *args, **kwargs)

    monkeypatch.setattr(sb.DockerSandbox, "_start", start)
    return calls

def test_a_cancel_that_arrives_while_the_container_is_created_stops_before_start(tmp_path, fake, src, monkeypatch):
    event = threading.Event()
    real = sb.DockerSandbox._create

    def create(self, *args, **kwargs):
        real(self, *args, **kwargs)
        event.set()

    monkeypatch.setattr(sb.DockerSandbox, "_create", create)
    started = spy_start(monkeypatch)
    refuse("cancelled", make(tmp_path, fake).run, "pytest", [], src, cancel=event)
    assert started == [] and fake.containers() == []

def test_a_deadline_that_passes_while_the_container_is_created_stops_before_start(tmp_path, fake, src, monkeypatch):
    real = sb.DockerSandbox._create

    def create(self, *args, **kwargs):
        real(self, *args, **kwargs)
        time.sleep(0.5)

    monkeypatch.setattr(sb.DockerSandbox, "_create", create)
    started = spy_start(monkeypatch)
    refuse("timeout", make(tmp_path, fake, timeout=0.3).run, "pytest", [], src)
    assert started == [] and fake.containers() == []

def test_the_ledger_is_flushed_to_disk_before_create_is_called(tmp_path, fake, src, monkeypatch):
    seen = []
    real = os.fsync

    def fsync(fd):
        seen.append(fake.subcommands().count("create"))
        return real(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    make(tmp_path, fake).run("pytest", [], src)
    assert seen and seen[0] == 0

def torn_ledger_write(tmp_path, fail_on_state):
    real = os.write
    ledger = tmp_path / "state" / "sandbox-ledger.jsonl"
    done = []

    def write(fd, data):
        try:
            same = os.fstat(fd).st_ino == ledger.stat().st_ino
        except OSError:
            same = False
        if same and fail_on_state.encode() in data and not done:
            done.append(1)
            real(fd, data[:8])
            raise OSError(28, "no space left")
        return real(fd, data)

    return write

def test_a_torn_creating_line_does_not_swallow_the_next_entry(tmp_path, fake, src, monkeypatch):
    box = make(tmp_path, fake)
    monkeypatch.setattr(os, "write", torn_ledger_write(tmp_path, "creating"))
    refuse("sandbox_unavailable", box.run, "pytest", [], src)
    assert box.run("pytest", [], src).exit_code == 0
    assert [line["state"] for line in ledger_lines_valid(tmp_path)] == ["creating", "removed"]

def test_a_torn_creating_line_never_hides_a_container_that_cannot_be_removed(tmp_path, fake, src, monkeypatch):
    fake.configure(start_mode="hang", rm_noop=True)
    box = make(tmp_path, fake, timeout=0.4)
    monkeypatch.setattr(os, "write", torn_ledger_write(tmp_path, "creating"))
    refuse("sandbox_unavailable", box.run, "pytest", [], src)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    assert box.pending() == [container_name(fake)]

def test_a_torn_removed_line_leaves_the_entry_pending_and_recover_resolves_it(tmp_path, fake, src, monkeypatch):
    box = make(tmp_path, fake)
    monkeypatch.setattr(os, "write", torn_ledger_write(tmp_path, "removed"))
    with pytest.raises(sb.SandboxError):
        box.run("pytest", [], src)
    name = container_name(fake)
    assert box.pending() == [name]
    assert box.recover() == [name] and box.pending() == []

@pytest.mark.parametrize("name", ["timeout", "admin_timeout"])
@pytest.mark.parametrize("value", [1e20, 86401, 10 ** 9])
def test_a_wait_longer_than_a_day_is_a_bad_config(tmp_path, fake, name, value):
    refuse("bad_config", sb.DockerSandbox, IMAGE, PROGRAMS, tmp_path / "state", docker=str(fake.path), **{name: value})

@pytest.mark.parametrize("name", ["timeout", "admin_timeout"])
def test_a_wait_of_exactly_a_day_is_accepted(tmp_path, fake, name):
    assert sb.DockerSandbox(IMAGE, PROGRAMS, tmp_path / "state", docker=str(fake.path), **{name: 86400})

def test_state_dir_is_the_directory_given_to_the_constructor(tmp_path, fake):
    assert make(tmp_path, fake).state_dir == tmp_path / "state"

def test_state_dir_cannot_be_reassigned(tmp_path, fake):
    box = make(tmp_path, fake)
    with pytest.raises(AttributeError):
        box.state_dir = tmp_path / "other"
    assert box.state_dir == tmp_path / "state"

# ---------- C3: `docker_host` và nhận biết "đã mất" theo Docker 29.8 ----------
# Docker thật (29.8) không tìm thấy socket khi CLI chạy không có HOME và báo thiếu đối tượng bằng `error: no such object: <tên>` (chữ thường).

HOST = "unix:///tmp/harness-c3/docker.sock"

def make_host(tmp_path, fake, host=HOST, **kwargs):
    fake.configure(require_host=HOST)
    return make(tmp_path, fake, docker_host=host, **kwargs)

@pytest.mark.parametrize("host", [
    HOST, "unix:///var/run/docker.sock", "unix:///Users/someone/.docker/run/docker.sock", "unix:///a", "unix:///a/b-c_d.e+f/s.sock",
    "unix:///.a/b./c..d/...",
])
def test_a_unix_socket_host_is_accepted(tmp_path, fake, host):
    assert sb.DockerSandbox(IMAGE, PROGRAMS, tmp_path / "state", docker=str(fake.path), docker_host=host)

@pytest.mark.parametrize("host", [
    5, b"unix:///a", [], "", "unix://", "unix:///", "/var/run/docker.sock", "tcp://127.0.0.1:2375", "ssh://user@host", "UNIX:///a",
    "unix://a", "unix://host/a", "unix:////a", "unix:///a//b", "unix:///a/", "unix:///a/..", "unix:///a/../b", "unix:///a/.", "unix:///./a", "unix:///a/./b", "unix:///a?x=1",
    "unix:///a#f", "unix:///a%2Fb", "unix:///a b", "unix:///a\n", "unix:///a\x00", " unix:///a", "unix:///a ", "unix:///é",
])
def test_a_docker_host_that_is_not_a_clean_absolute_unix_socket_is_a_bad_config(tmp_path, fake, host):
    refuse("bad_config", sb.DockerSandbox, IMAGE, PROGRAMS, tmp_path / "state", docker=str(fake.path), docker_host=host)

def test_a_docker_host_object_that_only_prints_like_a_socket_address_is_a_bad_config(tmp_path, fake):
    class Lookalike:
        def __str__(self):
            return HOST

    refuse("bad_config", sb.DockerSandbox, IMAGE, PROGRAMS, tmp_path / "state", docker=str(fake.path), docker_host=Lookalike())

def test_a_bad_docker_host_error_does_not_echo_the_value(tmp_path, fake):
    error = refuse("bad_config", sb.DockerSandbox, IMAGE, PROGRAMS, tmp_path / "state", docker=str(fake.path), docker_host="tcp://MARKER")
    assert "MARKER" not in str(error) and "MARKER" not in error.detail

def test_every_docker_cli_call_of_a_run_carries_the_configured_host(tmp_path, fake, src):
    box = make_host(tmp_path, fake)
    box.run("pytest", [], src)
    box.strays()
    assert len(fake.calls()) >= 7
    assert all(call["env"].get("DOCKER_HOST") == HOST for call in fake.calls())

def test_every_docker_cli_call_of_a_recover_carries_the_configured_host(tmp_path, fake, src):
    fake.configure(start_mode="hang", rm_noop=True)
    box = make_host(tmp_path, fake, timeout=0.4)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    fake.configure(rm_noop=False)
    before = len(fake.calls())
    assert box.recover() == [container_name(fake)]
    later = fake.calls()[before:]
    assert {"inspect", "kill", "rm"} <= {call["argv"][0] for call in later}
    assert all(call["env"].get("DOCKER_HOST") == HOST for call in later)

def test_the_docker_cli_environment_is_path_config_and_the_host_only(tmp_path, fake, src):
    make_host(tmp_path, fake).run("pytest", [], src)
    assert fake.calls()
    for call in fake.calls():
        assert set(call["env"]) - {"PWD", "SHLVL", "_", "LC_CTYPE", "__CF_USER_TEXT_ENCODING"} == {"PATH", "DOCKER_CONFIG", "DOCKER_HOST"}

def test_without_a_docker_host_the_cli_gets_none_even_if_the_parent_environment_has_one(tmp_path, fake, src, monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "unix:///MARKER/parent.sock")
    monkeypatch.setenv("DOCKER_CONTEXT", "MARKER")
    run_ok(tmp_path, fake, src)
    assert fake.calls()
    for call in fake.calls():
        assert "DOCKER_HOST" not in call["env"] and "DOCKER_CONTEXT" not in call["env"]

def test_a_run_completes_when_the_backend_needs_the_host_and_it_is_given(tmp_path, fake, src):
    box = make_host(tmp_path, fake)
    assert box.run("pytest", [], src).exit_code == 0
    assert box.pending() == [] and fake.containers() == []

def test_a_backend_that_needs_a_host_is_unavailable_without_one_and_nothing_runs(tmp_path, fake, src):
    fake.configure(require_host=HOST)
    box = make(tmp_path, fake)
    refuse("sandbox_unavailable", box.run, "pytest", [], src)
    assert "create" not in fake.subcommands() and fake.containers() == []

def test_a_backend_that_needs_a_host_is_unavailable_with_another_one(tmp_path, fake, src):
    box = make_host(tmp_path, fake, host="unix:///tmp/harness-c3/other.sock")
    refuse("sandbox_unavailable", box.run, "pytest", [], src)
    assert "create" not in fake.subcommands()

def test_strays_without_the_needed_host_is_unavailable(tmp_path, fake):
    fake.configure(require_host=HOST)
    refuse("sandbox_unavailable", make(tmp_path, fake).strays)

def test_the_host_is_not_passed_into_the_container(tmp_path, fake, src):
    make_host(tmp_path, fake).run("pytest", [], src)
    assert not any("docker.sock" in token or "DOCKER" in token for token in create_argv(fake))

# Docker 29.8: `docker inspect <tên không có>` in `[]` ra stdout, `error: no such object: <tên>` ra stderr, thoát mã 1.

@pytest.mark.parametrize("style", ["real", "legacy", "mixed_case", "crlf", "no_newline"])
def test_a_missing_object_in_the_docker_wording_is_recognised_as_gone(tmp_path, fake, src, style):
    fake.configure(missing_style=style)
    box, result = run_ok(tmp_path, fake, src)
    assert result.exit_code == 0 and box.pending() == [] and fake.containers() == []

@pytest.mark.parametrize("style", [
    "wrong_name", "name_upper", "name_prefix", "trailing_text", "daemon_phrase", "multiline", "extra_line_after", "exit_2", "stdout_junk",
    "stdout_vt", "lone_cr", "vt_end", "u2028_end", "double_newline",
])
def test_an_inspect_error_that_is_not_exactly_a_missing_object_keeps_the_container_pending(tmp_path, fake, src, style):
    fake.configure(missing_style=style)
    box = make(tmp_path, fake)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    assert box.pending() == [container_name(fake)]

def test_recover_keeps_an_entry_pending_while_the_inspect_wording_is_unclear(tmp_path, fake, src):
    fake.configure(missing_style="multiline")
    box = make(tmp_path, fake)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    assert box.recover() == [] and box.pending() == [container_name(fake)]

def test_recover_resolves_an_entry_once_docker_answers_clearly(tmp_path, fake, src):
    fake.configure(missing_style="daemon_phrase")
    box = make(tmp_path, fake)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    fake.configure(missing_style="real")
    assert box.recover() == [container_name(fake)] and box.pending() == []

def test_a_new_run_is_refused_while_an_entry_is_pending_because_of_unclear_wording(tmp_path, fake, src):
    fake.configure(missing_style="trailing_text")
    box = make(tmp_path, fake)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    refuse("cleanup_pending", box.run, "pytest", [], src)
    assert len([argv for argv in fake.argvs() if argv[0] == "create"]) == 1

def test_strays_does_not_list_a_container_without_the_harness_label(tmp_path, fake):
    (fake.dir / "state.json").write_text(json.dumps({"containers": {
        "harness-sbx-nolabel": {"started": False, "killed": False, "labels": {}},
        "harness-sbx-other": {"started": False, "killed": False, "labels": {"harness-sandbox": "0"}},
    }}), encoding="utf-8")
    assert make(tmp_path, fake).strays() == []

def test_strays_lists_a_labelled_container_that_the_ledger_does_not_know(tmp_path, fake):
    (fake.dir / "state.json").write_text(json.dumps({"containers": {
        "harness-sbx-known-to-docker": {"started": False, "killed": False, "labels": {"harness-sandbox": "1"}},
        "harness-sbx-nolabel": {"started": False, "killed": False, "labels": {}},
    }}), encoding="utf-8")
    assert make(tmp_path, fake).strays() == ["harness-sbx-known-to-docker"]

# ---------- sổ ghi endpoint Docker (`host`): `recover` không hỏi nhầm daemon ----------
# Container tạo ở daemon này mà hỏi daemon khác thì sẽ "không có", nên mục khác endpoint phải giữ pending và không được hỏi.

OTHER_HOST = "unix:///tmp/harness-c3/other.sock"
OTHER_ENDPOINT = "a container from an earlier run belongs to another or an unknown docker endpoint"
HOST_CHANGES = [(HOST, OTHER_HOST), (HOST, None), (None, HOST)]

def leave_pending(tmp_path, fake, src, host):
    fake.configure(start_mode="hang", rm_noop=True)
    refuse("cleanup_pending", make(tmp_path, fake, docker_host=host, timeout=0.4).run, "pytest", [], src)
    fake.configure(start_mode="ok", rm_noop=False)
    return container_name(fake)

def seed_pending(tmp_path, fake, entries):
    """Ghi thẳng sổ và trạng thái Docker giả: mỗi mục là (tên, phần thêm vào dòng sổ)."""
    state = tmp_path / "state"
    state.mkdir()
    lines = [json.dumps({"name": name, "run": "r1", "state": "creating", **extra}) + "\n" for name, extra in entries]
    (state / "sandbox-ledger.jsonl").write_text("".join(lines), encoding="utf-8")
    labels = {"harness-sandbox": "1", "harness-run": "r1"}
    containers = {name: {"started": True, "killed": False, "labels": labels} for name, _ in entries}
    (fake.dir / "state.json").write_text(json.dumps({"containers": containers}), encoding="utf-8")

@pytest.mark.parametrize("host", [HOST, None])
def test_every_ledger_line_records_the_docker_endpoint(tmp_path, fake, src, host):
    run_ok(tmp_path, fake, src, docker_host=host)
    assert [(line["state"], line["host"]) for line in ledger_lines(tmp_path)] == [("creating", host), ("removed", host)]

@pytest.mark.parametrize("old, new", HOST_CHANGES)
def test_recover_on_another_endpoint_touches_nothing_and_keeps_the_entry(tmp_path, fake, src, old, new):
    name = leave_pending(tmp_path, fake, src, old)
    before = len(fake.calls())
    box = make(tmp_path, fake, docker_host=new)
    assert box.recover() == [] and box.pending() == [name]
    assert len(fake.calls()) == before and fake.containers() == [name]

@pytest.mark.parametrize("old, new", HOST_CHANGES)
def test_a_container_unknown_to_another_endpoint_is_not_taken_as_gone(tmp_path, fake, src, old, new):
    name = leave_pending(tmp_path, fake, src, old)
    (fake.dir / "state.json").write_text(json.dumps({"containers": {}}), encoding="utf-8")
    box = make(tmp_path, fake, docker_host=new)
    assert box.recover() == [] and box.pending() == [name]

@pytest.mark.parametrize("host", [HOST, None])
def test_a_new_sandbox_on_the_same_endpoint_recovers_the_entry(tmp_path, fake, src, host):
    name = leave_pending(tmp_path, fake, src, host)
    box = make(tmp_path, fake, docker_host=host)
    assert box.recover() == [name] and box.pending() == [] and fake.containers() == []

def test_going_back_to_the_first_endpoint_recovers_the_entry(tmp_path, fake, src):
    name = leave_pending(tmp_path, fake, src, HOST)
    assert make(tmp_path, fake, docker_host=OTHER_HOST).recover() == []
    assert make(tmp_path, fake, docker_host=HOST).recover() == [name]

def test_recover_resolves_only_the_entries_of_its_own_endpoint(tmp_path, fake):
    seed_pending(tmp_path, fake, [("harness-sbx-a", {"host": OTHER_HOST}), ("harness-sbx-b", {"host": HOST}), ("harness-sbx-c", {"host": None})])
    box = make(tmp_path, fake, docker_host=HOST)
    assert box.recover() == ["harness-sbx-b"]
    assert box.pending() == ["harness-sbx-a", "harness-sbx-c"] and fake.containers() == ["harness-sbx-a", "harness-sbx-c"]

@pytest.mark.parametrize("host", [HOST, None])
def test_a_ledger_line_without_an_endpoint_is_never_guessed_and_stays_pending(tmp_path, fake, host):
    seed_pending(tmp_path, fake, [("harness-sbx-a", {})])
    box = make(tmp_path, fake, docker_host=host)
    assert box.recover() == [] and box.pending() == ["harness-sbx-a"]
    assert fake.calls() == [] and fake.containers() == ["harness-sbx-a"]

@pytest.mark.parametrize("host", [HOST, None])
def test_a_run_is_refused_while_an_entry_without_an_endpoint_is_pending(tmp_path, fake, src, host):
    seed_pending(tmp_path, fake, [("harness-sbx-a", {})])
    error = refuse("cleanup_pending", make(tmp_path, fake, docker_host=host).run, "pytest", [], src)
    assert error.detail == OTHER_ENDPOINT and fake.calls() == []

@pytest.mark.parametrize("value", [5, False, "", [], {}])
def test_a_ledger_line_with_a_malformed_endpoint_stays_pending(tmp_path, fake, value):
    seed_pending(tmp_path, fake, [("harness-sbx-a", {"host": value})])
    box = make(tmp_path, fake)
    assert box.recover() == [] and box.pending() == ["harness-sbx-a"]

@pytest.mark.parametrize("old, new", HOST_CHANGES)
def test_a_run_is_refused_while_an_entry_of_another_endpoint_is_pending_and_says_why(tmp_path, fake, src, old, new):
    leave_pending(tmp_path, fake, src, old)
    before = len(fake.calls())
    error = refuse("cleanup_pending", make(tmp_path, fake, docker_host=new).run, "pytest", [], src)
    assert error.detail == OTHER_ENDPOINT
    assert len(fake.calls()) == before

def test_a_run_refused_for_an_entry_of_the_same_endpoint_keeps_the_usual_reason(tmp_path, fake, src):
    leave_pending(tmp_path, fake, src, HOST)
    error = refuse("cleanup_pending", make(tmp_path, fake, docker_host=HOST).run, "pytest", [], src)
    assert error.detail == "a container from an earlier run is not confirmed removed"

def test_recover_leaves_entries_that_are_already_removed_alone(tmp_path, fake, src):
    box, _ = run_ok(tmp_path, fake, src, docker_host=HOST)
    before = len(fake.calls())
    assert [line["state"] for line in ledger_lines(tmp_path)] == ["creating", "removed"]
    assert box.recover() == [] and len(fake.calls()) == before

def test_one_entry_of_another_endpoint_among_others_is_enough_for_the_endpoint_reason(tmp_path, fake, src):
    seed_pending(tmp_path, fake, [("harness-sbx-a", {"host": HOST}), ("harness-sbx-b", {"host": OTHER_HOST})])
    error = refuse("cleanup_pending", make(tmp_path, fake, docker_host=HOST).run, "pytest", [], src)
    assert error.detail == OTHER_ENDPOINT

# ---------- `pending_by_endpoint` và `recover` cho lệnh của chủ dự án ----------

def hold_lock(tmp_path):
    """Giữ khóa như một lần chạy đang sống ở tiến trình khác; đóng tệp trả về để nhả."""
    handle = open(tmp_path / "state" / "sandbox.lock", "w", encoding="utf-8")
    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return handle

MIXED = [("harness-sbx-d", {}), ("harness-sbx-c", {"host": 5}), ("harness-sbx-b", {"host": HOST}), ("harness-sbx-a", {"host": HOST}),
         ("harness-sbx-f", {"host": OTHER_HOST}), ("harness-sbx-e", {"host": None})]

def groups(box):
    entries = box.pending_by_endpoint()
    return entries.same, entries.other, entries.unknown

def test_pending_entries_are_grouped_by_endpoint_and_sorted(tmp_path, fake):
    seed_pending(tmp_path, fake, MIXED)
    assert groups(make(tmp_path, fake, docker_host=HOST)) == (
        ("harness-sbx-a", "harness-sbx-b"), ("harness-sbx-e", "harness-sbx-f"), ("harness-sbx-c", "harness-sbx-d"))

def test_without_a_host_the_null_entries_are_the_same_endpoint(tmp_path, fake):
    seed_pending(tmp_path, fake, MIXED)
    assert groups(make(tmp_path, fake)) == (
        ("harness-sbx-e",), ("harness-sbx-a", "harness-sbx-b", "harness-sbx-f"), ("harness-sbx-c", "harness-sbx-d"))

def test_grouping_never_calls_docker_and_works_while_a_run_holds_the_lock(tmp_path, fake):
    seed_pending(tmp_path, fake, MIXED)
    box = make(tmp_path, fake, docker_host=HOST)
    with hold_lock(tmp_path):
        assert len(box.pending_by_endpoint().same) == 2
    assert fake.calls() == []

def test_removed_entries_are_in_no_group(tmp_path, fake, src):
    box, _ = run_ok(tmp_path, fake, src)
    assert groups(box) == ((), (), ())

def test_the_groups_of_a_new_ledger_are_empty(tmp_path, fake):
    assert groups(make(tmp_path, fake)) == ((), (), ())

def test_recover_while_a_run_holds_the_lock_is_busy_and_touches_nothing(tmp_path, fake):
    seed_pending(tmp_path, fake, [("harness-sbx-a", {"host": None})])
    box = make(tmp_path, fake)
    with hold_lock(tmp_path):
        refuse("busy", box.recover)
        refuse("busy", box.recover, include_unknown=True)
    assert fake.calls() == [] and box.pending() == ["harness-sbx-a"]

def test_recover_works_without_the_sandbox_image(tmp_path, fake):
    seed_pending(tmp_path, fake, [("harness-sbx-a", {"host": None})])
    fake.configure(image_missing=True)
    assert make(tmp_path, fake).recover() == ["harness-sbx-a"]

def test_a_recover_without_the_image_does_not_make_the_next_run_skip_the_image_check(tmp_path, fake, src):
    seed_pending(tmp_path, fake, [("harness-sbx-a", {"host": None})])
    fake.configure(image_missing=True)
    box = make(tmp_path, fake)
    assert box.recover() == ["harness-sbx-a"]
    refuse("sandbox_unavailable", box.run, "pytest", [], src)
    assert "create" not in fake.subcommands()

def test_recover_without_a_daemon_is_unavailable_and_keeps_the_entry(tmp_path, fake):
    seed_pending(tmp_path, fake, [("harness-sbx-a", {"host": None})])
    fake.configure(info_exit=1)
    box = make(tmp_path, fake)
    refuse("sandbox_unavailable", box.recover)
    assert fake.subcommands() == ["info"] and box.pending() == ["harness-sbx-a"]

@pytest.mark.parametrize("extra", [{}, {"host": 5}, {"host": False}, {"host": []}])
def test_recover_takes_unknown_entries_only_when_asked(tmp_path, fake, extra):
    seed_pending(tmp_path, fake, [("harness-sbx-a", extra)])
    box = make(tmp_path, fake, docker_host=HOST)
    assert box.recover() == [] and box.pending() == ["harness-sbx-a"]
    assert box.recover(include_unknown=True) == ["harness-sbx-a"]
    assert box.pending() == [] and fake.containers() == []

def test_including_unknown_entries_still_leaves_the_other_endpoints_alone(tmp_path, fake):
    seed_pending(tmp_path, fake, MIXED)
    box = make(tmp_path, fake, docker_host=HOST)
    assert sorted(box.recover(include_unknown=True)) == ["harness-sbx-a", "harness-sbx-b", "harness-sbx-c", "harness-sbx-d"]
    assert groups(box) == ((), ("harness-sbx-e", "harness-sbx-f"), ())
    assert fake.containers() == ["harness-sbx-e", "harness-sbx-f"]

@pytest.mark.parametrize("label", [{"label_run": "r2"}, {"label_sandbox": "0"}])
def test_including_unknown_entries_still_requires_the_owner_labels(tmp_path, fake, label):
    seed_pending(tmp_path, fake, [("harness-sbx-a", {})])
    fake.configure(**label)
    box = make(tmp_path, fake)
    assert box.recover(include_unknown=True) == [] and box.pending() == ["harness-sbx-a"]
    assert fake.containers() == ["harness-sbx-a"] and "rm" not in fake.subcommands()

def test_include_unknown_must_be_given_by_name(tmp_path, fake):
    seed_pending(tmp_path, fake, [("harness-sbx-a", {})])
    with pytest.raises(TypeError):
        make(tmp_path, fake).recover(True)
    assert fake.calls() == []
