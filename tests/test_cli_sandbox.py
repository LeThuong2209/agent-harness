import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
import pytest
from fake_docker import FakeDocker
from harness import sandbox_config
from harness.__main__ import USAGE, _parse_run, main
from harness.sandbox import SandboxError

# Bước D3: cờ `run --sandbox` (không giá trị) dựng `DockerSandbox` từ file `sandbox.yaml` nằm **cạnh file policy**, do chủ dự án
# viết (quyền 0600). Thư mục chứa nó phải ngoài tầm với của agent: ngoài workspace, hoặc trong vùng `forbidden_paths` của policy
# (như `policy/`). Tắt mặc định; thiếu hoặc sai thì thoát mã 2, không bao giờ chạy lệnh trực tiếp trên máy.

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy" / "default.yaml"
MARKER = "SECRET-MARKER-123"
# Id mà `docker` giả trả về cho `image inspect`: image ghim phải khớp.
IMAGE = "sha256:" + "c" * 64
COMMAND = "[pytest, -q, workspace/tests/test_a.py]"

SCENARIO = f"""
version: 1
agents:
  - id: coder_1
    role: coder
    kind: mock
    script:
      - - {{kind: action, action: shell.run, args: {{command: {COMMAND}}}}}
  - id: lead_1
    role: lead
    kind: mock
tasks:
  - to: coder_1
    task_id: task_1
    body: {MARKER}
"""

@pytest.fixture
def env(tmp_path, monkeypatch):
    workspace = tmp_path / "ws"
    (workspace / "workspace" / "tests").mkdir(parents=True)
    (workspace / "workspace" / "tests" / "test_a.py").write_text("def test_a():\n    pass\n", encoding="utf-8")
    scenario = tmp_path / "scenario.yaml"
    scenario.write_text(SCENARIO, encoding="utf-8")
    scenario.chmod(0o600)
    fake = FakeDocker(tmp_path / "bin")
    monkeypatch.setenv("PATH", f"{fake.dir}{os.pathsep}{os.environ['PATH']}")
    policy_dir = tmp_path / "policy"
    policy_dir.mkdir()
    (policy_dir / "default.yaml").write_text(POLICY.read_text(encoding="utf-8"), encoding="utf-8")
    return {"workspace": workspace, "scenario": scenario, "log": tmp_path / "run.log", "tmp": tmp_path, "docker": fake,
            "policy_dir": policy_dir, "policy": policy_dir / "default.yaml"}

def config_text(env, **override):
    values = {"image": IMAGE, "programs": "{pytest: /usr/local/bin/pytest}", "docker": env["docker"].path}
    values.update(override)
    return "".join(f"{key}: {value}\n" for key, value in values.items() if value is not None)

def write_config(env, text=None, *, name="sandbox.yaml", mode=0o600):
    path = env["policy_dir"] / name
    path.write_text(config_text(env) if text is None else text, encoding="utf-8")
    path.chmod(mode)
    return path

def move_policy(env, where):
    """Đặt file policy (và nhờ đó `sandbox.yaml`) vào thư mục `where`; trả về thư mục đó."""
    where.mkdir(parents=True, exist_ok=True)
    (where / "default.yaml").write_text(POLICY.read_text(encoding="utf-8"), encoding="utf-8")
    env["policy"] = where / "default.yaml"
    env["policy_dir"] = where
    return where

def run_args(env, *extra):
    return ["run", env["policy"], "--scenario", env["scenario"], "--log", env["log"], "--workspace", env["workspace"], *extra]

def run_cli(*args, stdin=""):
    return subprocess.run([sys.executable, "-m", "harness", *map(str, args)], cwd=ROOT, input=stdin,
                          capture_output=True, text=True, timeout=60, env={**os.environ})

def log_events(env, type_):
    if not env["log"].exists():
        return []
    lines = [json.loads(line) for line in env["log"].read_text(encoding="utf-8").splitlines()]
    return [line["data"] for line in lines if line["type"] == type_]

def sandbox_dir(env):
    return env["workspace"] / ".harness" / "sandbox"

def ran_in_container(env):
    return [e for e in log_events(env, "executed") if "exit_code" in e]

# ---------- dòng lệnh ----------

def test_the_usage_mentions_the_sandbox_flag():
    assert "--sandbox" in USAGE

def test_the_sandbox_flag_takes_no_value():
    parsed = _parse_run(["policy.yaml", "--scenario", "s.yaml", "--sandbox"])
    assert parsed is not None
    assert parsed[1]["--sandbox"] is True

def test_the_sandbox_flag_is_off_by_default():
    parsed = _parse_run(["policy.yaml", "--scenario", "s.yaml"])
    assert "--sandbox" not in parsed[1]

@pytest.mark.parametrize("extra", [
    ["--sandbox", "--sandbox"], ["--sandbox", "sb.yaml"], ["--sandbox=sb.yaml"], ["--sandbox", "--log-content", "--sandbox"],
])
def test_a_malformed_sandbox_flag_is_not_parsed(extra):
    assert _parse_run(["policy.yaml", "--scenario", "s.yaml", *extra]) is None

def test_the_sandbox_flag_can_come_with_the_other_flags():
    parsed = _parse_run(["policy.yaml", "--sandbox", "--scenario", "s.yaml", "--log-content"])
    assert parsed is not None and parsed[1]["--sandbox"] is True and parsed[1]["--log-content"] is True

def test_a_malformed_sandbox_flag_exits_2_with_usage(env):
    result = run_cli(*run_args(env, "--sandbox", "--sandbox"))
    assert result.returncode == 2
    assert "usage:" in result.stderr

# ---------- thành công ----------

def test_without_the_flag_no_sandbox_directory_is_made_and_shell_stays_a_stub(env):
    write_config(env)
    result = run_cli(*run_args(env))
    assert result.returncode == 0
    assert not sandbox_dir(env).exists()
    assert env["docker"].calls() == []
    assert ran_in_container(env) == []

def test_with_the_flag_a_shell_run_goes_through_the_container_backend(env):
    write_config(env)
    result = run_cli(*run_args(env, "--sandbox"))
    assert result.returncode == 0, result.stderr
    assert "create" in env["docker"].subcommands()
    (executed,) = ran_in_container(env)
    assert executed["exit_code"] == 0

def test_with_the_flag_the_state_directory_is_private_and_inside_the_workspace(env):
    write_config(env)
    run_cli(*run_args(env, "--sandbox"))
    state = sandbox_dir(env) / "state"
    assert state.is_dir()
    assert state.stat().st_mode & 0o777 == 0o700

def test_a_later_run_without_the_flag_does_not_use_the_sandbox(env):
    write_config(env)
    run_cli(*run_args(env, "--sandbox"))
    calls = len(env["docker"].calls())
    env["log"].unlink()
    run_cli(*run_args(env))
    assert len(env["docker"].calls()) == calls

def test_no_output_or_log_line_carries_the_image(env):
    write_config(env)
    result = run_cli(*run_args(env, "--sandbox"))
    assert IMAGE not in result.stdout + result.stderr
    assert IMAGE not in env["log"].read_text(encoding="utf-8")

# ---------- cấu hình sai: thoát mã 2, không dựng sandbox, không chạy gì ----------

def refused(env):
    result = run_cli(*run_args(env, "--sandbox"))
    assert result.returncode == 2
    assert "bad_config" in result.stderr
    assert env["docker"].calls() == []
    assert not (sandbox_dir(env) / "state").exists()
    assert ran_in_container(env) == []
    assert MARKER not in result.stdout + result.stderr
    return result

def test_a_missing_config_file_is_refused(env):
    refused(env)

def test_a_directory_instead_of_a_config_file_is_refused(env):
    (env["policy_dir"] / "sandbox.yaml").mkdir()
    refused(env)

def test_a_symlink_as_the_config_file_is_refused(env):
    real = write_config(env, name="real.yaml")
    (env["policy_dir"] / "sandbox.yaml").symlink_to(real)
    refused(env)

@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660, 0o666, 0o777, 0o602, 0o700, 0o500])
def test_a_config_file_that_others_can_read_or_write_is_refused(env, mode):
    write_config(env, mode=mode)
    refused(env)

@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_a_config_file_private_to_the_owner_is_accepted(env, mode):
    write_config(env, mode=mode)
    result = run_cli(*run_args(env, "--sandbox"))
    assert result.returncode == 0, result.stderr

# Vị trí: ngoài workspace thì được; trong workspace chỉ được khi thư mục nằm trong vùng `forbidden_paths` của policy.

@pytest.mark.parametrize("where", ["policy", ".harness/cfg", "secrets", "audit/x", "Policy"])
def test_a_config_inside_the_workspace_is_accepted_only_in_a_forbidden_zone(env, where):
    move_policy(env, env["workspace"] / where)
    write_config(env)
    result = run_cli(*run_args(env, "--sandbox"))
    assert result.returncode == 0, result.stderr
    assert len(ran_in_container(env)) == 1

@pytest.mark.parametrize("where", [".", "workspace", "workspace/tests", "docs", "snapshots", "reports", "policy2"])
def test_a_config_inside_the_workspace_outside_a_forbidden_zone_is_refused(env, where):
    move_policy(env, env["workspace"] / where)
    write_config(env)
    refused(env)

def test_a_config_reached_through_a_symlink_into_a_writable_zone_is_refused(env):
    real = move_policy(env, env["workspace"] / "workspace" / "cfg")
    write_config(env)
    alias = env["tmp"] / "alias"
    alias.symlink_to(real)
    env["policy"] = alias / "default.yaml"
    env["policy_dir"] = alias
    refused(env)

def test_a_config_reached_through_a_symlink_that_looks_forbidden_but_is_writable_is_refused(env):
    real = env["workspace"] / "workspace" / "cfg"
    real.mkdir(parents=True)
    (env["workspace"] / "policy").symlink_to(real)
    move_policy(env, real)
    write_config(env)
    env["policy"] = env["workspace"] / "policy" / "default.yaml"
    env["policy_dir"] = env["workspace"] / "policy"
    refused(env)

def set_forbidden(env, *patterns):
    """Đổi `forbidden_paths` của bản sao policy trong `env`."""
    text = env["policy"].read_text(encoding="utf-8")
    start = text.index("forbidden_paths:")
    end = text.index("\n\n", start)
    lines = "".join(f'\n  - "{pattern}"' for pattern in patterns)
    env["policy"].write_text(text[:start] + "forbidden_paths:" + lines + text[end:], encoding="utf-8")

# Cả hai file (policy và sandbox.yaml) phải nằm trong vùng cấm, theo đúng quy tắc của Gateway: cấm thư mục là cấm mọi thứ bên trong (3.87).

@pytest.mark.parametrize("patterns", [
    ["policy/**"], ["policy/*.yaml"], ["POLICY/**"], ["policy/default.yaml", "policy/sandbox.yaml"], ["**/sandbox.yaml", "**/default.yaml"],
    ["policy"], ["policy/"], ["policy/*/**"],
])
def test_both_files_covered_by_a_custom_forbidden_pattern_are_accepted(env, patterns):
    move_policy(env, env["workspace"] / "policy")
    set_forbidden(env, *patterns)
    write_config(env)
    result = run_cli(*run_args(env, "--sandbox"))
    assert result.returncode == 0, result.stderr

@pytest.mark.parametrize("patterns", [
    ["polic"], ["policy/other.yaml"], ["policy/sandbox.yaml"], ["policy/default.yaml"], ["policy/a*/**"],
    ["audit/**"], ["policy/sandbox.yml"], ["policy/s*.json"],
])
def test_a_custom_forbidden_pattern_that_misses_one_of_the_two_files_is_refused(env, patterns):
    move_policy(env, env["workspace"] / "policy")
    set_forbidden(env, *patterns)
    write_config(env)
    refused(env)

# Mở một lần rồi kiểm tra trên chính descriptor đó: tệp thường, một liên kết, không FIFO.

def test_a_config_file_with_a_second_hard_link_is_refused(env):
    real = write_config(env, name="real.yaml")
    os.link(real, env["policy_dir"] / "sandbox.yaml")
    refused(env)

def test_a_fifo_as_the_config_file_is_refused_without_hanging(env):
    os.mkfifo(env["policy_dir"] / "sandbox.yaml", 0o600)
    refused(env)

@pytest.mark.parametrize("where", ["workspace", "workspace/tests", "docs", "."])
def test_a_docker_program_inside_a_zone_the_agents_can_write_is_refused(env, where):
    fake = env["docker"]
    target = env["workspace"] / where / "docker"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(Path(fake.path).read_bytes())
    target.chmod(0o755)
    write_config(env, config_text(env, docker=target))
    refused(env)

@pytest.mark.parametrize("text", [
    "",
    "- just\n- a list\n",
    "plain text\n",
    "image: [unclosed\n",
    "image: sha256:" + "a" * 64 + "\nprograms: {pytest: /usr/local/bin/pytest}\nextra: 1\n",
    "programs: {pytest: /usr/local/bin/pytest}\n",
    "image: " + IMAGE + "\n",
])
def test_a_config_that_is_not_the_expected_shape_is_refused(env, text):
    write_config(env, text)
    refused(env)

@pytest.mark.parametrize("image", ["python:3.13-slim", "python@sha256:abc", "latest", "5", "null", "[a, b]", "sha256:" + "A" * 64,
                                   "sha256:" + "a" * 63, "''"])
def test_an_image_that_is_not_pinned_by_digest_or_id_is_refused(env, image):
    write_config(env, config_text(env, image=image))
    refused(env)

@pytest.mark.parametrize("programs", ["{}", "[pytest]", "pytest", "{pytest: pytest}", "{pytest: ../bin/pytest}",
                                      "{pytest: /usr/../bin/pytest}", "{'bad name': /usr/bin/x}", "{pytest: 5}",
                                      "{pytest: 'bin/pytest'}", "null"])
def test_programs_that_are_not_absolute_paths_by_name_are_refused(env, programs):
    write_config(env, config_text(env, programs=programs))
    refused(env)

@pytest.mark.parametrize("docker", ["docker", "./docker", "''", "5", "null"])
def test_a_docker_path_that_is_not_absolute_is_refused(env, docker):
    write_config(env, config_text(env, docker=docker))
    refused(env)

def test_an_oversized_config_file_is_refused(env):
    write_config(env, config_text(env) + "# " + "x" * 70_000 + "\n")
    refused(env)

def test_a_config_file_that_is_not_utf8_is_refused(env):
    path = env["policy_dir"] / "sandbox.yaml"
    path.write_bytes(b"image: \xff\xfe\n")
    path.chmod(0o600)
    refused(env)

def test_the_error_does_not_echo_the_config_content(env):
    write_config(env, f"image: {MARKER}\nprograms: {{pytest: /usr/local/bin/pytest}}\n")
    assert MARKER not in refused(env).stderr

def test_the_scenario_cannot_turn_the_sandbox_on(env):
    write_config(env)
    env["scenario"].write_text(env["scenario"].read_text(encoding="utf-8") + "sandbox: true\n", encoding="utf-8")
    result = run_cli(*run_args(env))
    assert result.returncode == 2
    assert not sandbox_dir(env).exists()
    assert env["docker"].calls() == []

def test_a_config_placed_elsewhere_than_next_to_the_policy_is_not_read(env):
    (env["tmp"] / "sandbox.yaml").write_text(config_text(env), encoding="utf-8")
    (env["tmp"] / "sandbox.yaml").chmod(0o600)
    refused(env)

def test_a_broken_backend_does_not_fall_back_to_the_host(env):
    env["docker"].configure(info_exit=1)
    write_config(env)
    result = run_cli(*run_args(env, "--sandbox"))
    assert result.returncode == 0
    assert ran_in_container(env) == []
    assert log_events(env, "failed") != []

# Policy là symlink: kiểm tra đích thật, không chỉ tên trong thư mục.

def test_a_policy_that_is_a_symlink_into_a_writable_zone_is_refused(env):
    real = env["workspace"] / "workspace" / "elsewhere" / "default.yaml"
    real.parent.mkdir(parents=True)
    real.write_text(env["policy"].read_text(encoding="utf-8"), encoding="utf-8")
    env["policy"].unlink()
    env["policy"].symlink_to(real)
    write_config(env)
    refused(env)

def test_a_policy_that_is_a_symlink_to_a_file_out_of_reach_is_accepted(env):
    real = env["tmp"] / "real_default.yaml"
    real.write_text(env["policy"].read_text(encoding="utf-8"), encoding="utf-8")
    env["policy"].unlink()
    env["policy"].symlink_to(real)
    write_config(env)
    result = run_cli(*run_args(env, "--sandbox"))
    assert result.returncode == 0, result.stderr

# macOS không phân biệt hoa thường: workspace viết khác hoa thường vẫn là cùng thư mục, nên không được coi là "ngoài".

@pytest.mark.skipif(not os.path.exists(str(Path("/Users")).upper()), reason="the file system is case sensitive")
def test_a_workspace_spelled_with_other_letter_case_still_counts_as_the_same_directory(env):
    move_policy(env, env["workspace"] / "workspace" / "cfg")
    write_config(env)
    env["workspace"] = Path(str(env["workspace"]).upper())
    assert env["workspace"].exists()
    refused(env)

# Lỗi lạ khi nạp cấu hình đều thành `bad_config` với mã thoát 2, không bao giờ là traceback.

@pytest.mark.parametrize("text", [
    "image: " + IMAGE + "\nprograms: 2001-13-45\n",
    "image: 2001-13-45\nprograms: {pytest: /usr/local/bin/pytest}\n",
    "image: " + IMAGE + "\nprograms: {pytest: /usr/local/bin/pytest}\ndocker: \"/usr/bin/do\\0cker\"\n",
    "image: " + IMAGE + "\nprograms: {pytest: \"/usr/local/bin/py\\0test\"}\n",
    "image: !!python/object:os.system x\nprograms: {pytest: /usr/local/bin/pytest}\n",
    "image: " + IMAGE + "\nprograms: {pytest: /usr/local/bin/pytest, pytest: /usr/bin/x}\n",
])
def test_an_odd_config_is_refused_with_bad_config_and_not_a_crash(env, text):
    write_config(env, text)
    result = refused(env)
    assert "Traceback" not in result.stderr

def test_an_io_error_while_comparing_directories_is_refused_not_ignored(env, monkeypatch):
    def broken(a, b):
        raise PermissionError("denied")

    monkeypatch.setattr(sandbox_config.os.path, "samefile", broken)
    write_config(env)
    with pytest.raises(SandboxError) as info:
        sandbox_config.load_sandbox(env["policy"], env["workspace"], ("policy/**",))
    assert info.value.code == "bad_config"

def test_a_missing_path_while_comparing_directories_is_not_an_error(env):
    missing = env["policy_dir"] / "nope" / "deeper"
    assert sandbox_config._relative_to(str(missing), str(env["policy_dir"])) == "nope/deeper"
    assert sandbox_config._relative_to(str(missing), str(env["workspace"])) is None

# ---------- bổ sung sau lượt phá cố ý sandbox_config.py ----------

FORBIDDEN = ("policy/**",)

def load(env):
    return sandbox_config.load_sandbox(env["policy"], env["workspace"], FORBIDDEN)

def padded(env, size):
    text = config_text(env)
    return text + "#" * (size - len(text.encode("utf-8")) - 1) + "\n"

def test_a_config_of_exactly_the_size_limit_is_accepted(env):
    write_config(env, padded(env, sandbox_config.MAX_CONFIG_BYTES))
    assert load(env) is not None

def test_a_config_one_byte_over_the_size_limit_is_refused_as_too_large(env):
    write_config(env, padded(env, sandbox_config.MAX_CONFIG_BYTES + 1))
    result = refused(env)
    assert "too large" in result.stderr

def test_a_fifo_in_place_of_the_config_is_refused_as_not_a_regular_file(env):
    path = env["policy_dir"] / "sandbox.yaml"
    os.mkfifo(path, 0o600)
    result = refused(env)
    assert "regular file" in result.stderr

def test_a_config_that_is_not_utf8_is_refused_as_such(env):
    path = write_config(env)
    path.write_bytes(b"image: \xff\xfe\n")
    result = refused(env)
    assert "UTF-8" in result.stderr

def test_loading_does_not_leak_file_descriptors(env):
    write_config(env)
    before = len(os.listdir("/dev/fd"))
    for _ in range(20):
        load(env)
    assert len(os.listdir("/dev/fd")) <= before + 1

def test_a_workspace_that_is_not_a_directory_is_refused(env):
    write_config(env)
    with pytest.raises(SandboxError) as info:
        sandbox_config.load_sandbox(env["policy"], env["tmp"] / "no-such-dir", FORBIDDEN)
    assert info.value.code == "bad_config"

def test_a_policy_directory_reached_through_a_link_inside_the_workspace_is_judged_by_its_real_place(env):
    write_config(env)
    link = env["workspace"] / "link"
    link.symlink_to(env["policy_dir"])
    assert sandbox_config.load_sandbox(link / "default.yaml", env["workspace"], FORBIDDEN) is not None

def test_without_a_docker_key_the_default_docker_path_is_used(env):
    write_config(env, config_text(env, docker=None))
    assert load(env)._docker == sandbox_config.DEFAULT_DOCKER

@pytest.mark.parametrize("docker", ["docker", "bin/docker", "./docker"])
def test_a_relative_docker_path_is_refused(env, docker):
    write_config(env, config_text(env, docker=docker))
    refused(env)
    with pytest.raises(SandboxError) as info:
        load(env)
    assert info.value.code == "bad_config"

def test_a_docker_path_that_is_a_link_into_the_workspace_is_refused(env):
    target = env["workspace"] / "workspace" / "evil"
    target.write_text("#!/bin/sh\n", encoding="utf-8")
    link = env["tmp"] / "dk"
    link.symlink_to(target)
    write_config(env, config_text(env, docker=link))
    refused(env)

@pytest.mark.parametrize("error", [OSError("x"), RecursionError("x"), ValueError("x")])
def test_an_odd_error_while_building_the_sandbox_is_bad_config(env, monkeypatch, error):
    write_config(env)

    def broken(*args, **kwargs):
        raise error

    monkeypatch.setattr(sandbox_config, "DockerSandbox", broken)
    with pytest.raises(SandboxError) as info:
        load(env)
    assert info.value.code == "bad_config"

def test_a_config_file_owned_by_someone_else_is_refused(env, monkeypatch):
    path = write_config(env)
    monkeypatch.setattr(sandbox_config.os, "geteuid", lambda: os.stat(path).st_uid + 1)
    with pytest.raises(SandboxError) as info:
        sandbox_config._read_config(str(path))
    assert info.value.code == "bad_config"

# C3: chỉ chạy Docker giả. Socket Unix cục bộ dùng để kiểm tra loại tệp và chủ sở hữu.

@pytest.fixture
def local_socket():
    with tempfile.TemporaryDirectory(dir="/tmp") as directory, socket.socket(socket.AF_UNIX) as sock:
        path = Path(directory) / "docker.sock"
        sock.bind(str(path))
        yield path

def host_config(env, value):
    write_config(env, config_text(env, docker_host=json.dumps(value)) + f"# {MARKER}\n")

def check_host_run(env, path):
    host = f"unix://{path}"
    host_config(env, host)
    fake = env["docker"]
    fake.configure(require_host=host)
    result = run_cli(*run_args(env, "--sandbox"))
    assert result.returncode == 0, result.stderr
    (executed,) = ran_in_container(env)
    assert executed["exit_code"] == 0
    assert {"info", "image inspect", "create", "start", "inspect", "rm"} <= set(fake.subcommands())
    for call in fake.calls():
        assert call["env"]["DOCKER_HOST"] == host
        assert host not in " ".join(call["argv"])
    assert host not in result.stdout + result.stderr + env["log"].read_text(encoding="utf-8")

def test_c3_configured_socket_overrides_the_parent_for_every_command(env, local_socket, monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "unix:///ignored.sock")
    check_host_run(env, local_socket)

def test_c3_a_missing_socket_is_allowed_before_the_daemon_starts(env):
    path = env["tmp"] / "A_b-9+.sock"
    assert not path.exists()
    check_host_run(env, path)

def test_c3_socket_path_in_a_forbidden_zone_is_allowed(env):
    check_host_run(env, env["workspace"] / "policy" / "docker.sock")

@pytest.mark.parametrize("value", [
    None, False, True, 42, [], {}, "", "unix://", "unix:///", "unix:/a", "unix://host/a", "unix:////a",
    "unix:///a//b", "unix:///a/../b", "unix:///..", "unix:///a/", "UNIX:///a", "tcp://localhost:2375",
    "unix:///a/.", "unix:///./a", "unix:///a/./b",
    "ssh://host", "/tmp/docker.sock", "unix:///a b", "unix:///a?b", "unix:///a#b", "unix:///a%2Fb",
    "unix:///é", "unix:///a\n", "unix:///a\x00b", "unix:///a\\b", "unix:///a:b",
])
def test_c3_invalid_docker_host_is_refused_without_echoing_config(env, value):
    host_config(env, value)
    result = refused(env)
    if isinstance(value, str) and len(value) >= 5:
        assert value not in result.stdout + result.stderr

@pytest.mark.parametrize("link", ["direct", "socket", "parent"])
def test_c3_socket_under_a_writable_directory_is_refused_even_through_a_link(env, link):
    directory = env["workspace"] / "workspace" / "tests"
    path = directory / "docker.sock"
    if link == "socket":
        alias = env["tmp"] / "alias"
        alias.symlink_to(path)
        path = alias
    elif link == "parent":
        alias = env["tmp"] / "alias"
        alias.symlink_to(directory)
        path = alias / path.name
    host_config(env, f"unix://{path}")
    refused(env)

@pytest.mark.parametrize("kind", ["file", "directory", "fifo"])
def test_c3_existing_non_socket_is_refused(env, kind):
    path = env["tmp"] / "docker.sock"
    if kind == "file":
        path.touch()
    elif kind == "directory":
        path.mkdir()
    else:
        os.mkfifo(path)
    host_config(env, f"unix://{path}")
    refused(env)

def test_c3_socket_owned_by_another_user_is_refused(env, local_socket, monkeypatch):
    host_config(env, f"unix://{local_socket}")
    original = os.stat
    target = local_socket.resolve()

    def other_owner(path, *args, **kwargs):
        result = original(path, *args, **kwargs)
        if (result.st_dev, result.st_ino) == identity:
            fields = list(result)
            fields[4] = result.st_uid + 1
            return os.stat_result(fields)
        return result

    actual = original(target)
    identity = actual.st_dev, actual.st_ino
    monkeypatch.setattr(os, "stat", other_owner)
    with pytest.raises(SandboxError) as info:
        load(env)
    assert info.value.code == "bad_config"

@pytest.mark.parametrize("inherited", [False, True])
def test_c3_missing_host_neither_inherits_the_parent_nor_falls_back_to_local_execution(env, monkeypatch, inherited):
    host = "unix:///parent.sock"
    local_pytest = env["tmp"] / "pytest"
    local_pytest.write_text('#!/bin/sh\n: > "$0.ran"\n', encoding="utf-8")
    local_pytest.chmod(0o700)
    monkeypatch.setenv("PATH", str(env["tmp"]) + os.pathsep + os.environ["PATH"])
    if inherited:
        monkeypatch.setenv("DOCKER_HOST", host)
    else:
        monkeypatch.delenv("DOCKER_HOST", raising=False)
    fake = env["docker"]
    fake.configure(require_host=host)
    write_config(env)
    result = run_cli(*run_args(env, "--sandbox"))
    assert result.returncode == 0, result.stderr
    assert fake.subcommands() == ["info"]
    assert "DOCKER_HOST" not in fake.calls()[0]["env"]
    assert not local_pytest.with_suffix(".ran").exists()
    assert ran_in_container(env) == []
    (failure,) = log_events(env, "failed")
    assert failure["error"] == "sandbox_unavailable"

def test_c3_socket_stat_permission_error_stops_the_cli(env, monkeypatch, capsys):
    path = str(env["tmp"].resolve() / "docker.sock")
    host_config(env, f"unix://{path}")
    denied = []

    def deny_socket_stat(target, *args, **kwargs):
        if target == path:
            denied.append(target)
            raise PermissionError(MARKER)
        return os.stat(target, *args, **kwargs)

    # Chỉ thay stat gọi trực tiếp trong sandbox_config, giữ nguyên os.path.samefile.
    local_os = SimpleNamespace(**vars(os))
    local_os.stat = deny_socket_stat
    monkeypatch.setattr(sandbox_config, "os", local_os)
    monkeypatch.setattr("harness.__main__.start_reader", lambda *args: pytest.fail("unexpected console start"))
    assert main(list(map(str, run_args(env, "--sandbox")))) == 2
    output = capsys.readouterr()
    assert denied
    assert "bad_config" in output.err
    assert MARKER not in output.out + output.err
    assert env["docker"].calls() == []
    assert not env["log"].exists()
    assert not (sandbox_dir(env) / "state").exists()

def test_c3_socket_under_a_regular_file_is_not_a_missing_socket(env):
    parent = env["tmp"] / "file"
    parent.touch()
    host_config(env, f"unix://{parent}/docker.sock")
    refused(env)

# ---------- chỉ chạy `docker` của máy (3.107) ----------

def other_docker(folder, ran):
    """Một chương trình để lại dấu khi được chạy."""
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "docker"
    path.write_text(f"#!/bin/sh\ntouch '{ran}'\n", encoding="utf-8")
    path.chmod(0o755)
    return path

@pytest.mark.parametrize("where", ["ws/policy", "elsewhere"])
def test_a_docker_program_that_is_not_the_one_of_the_computer_is_never_run(env, where):
    ran = env["tmp"] / "ran"
    write_config(env, config_text(env, docker=other_docker(env["tmp"] / where, ran)))
    with pytest.raises(SandboxError) as info:
        load(env)
    result = run_cli(*run_args(env, "--sandbox"))
    assert info.value.code == "bad_config" and "not the one of this computer" in info.value.detail and result.returncode == 2 and not ran.exists()

def test_another_name_of_the_same_program_is_accepted_but_the_one_of_the_computer_runs(env):
    link = env["tmp"] / "dk"
    link.symlink_to(env["docker"].path)
    write_config(env, config_text(env, docker=link))
    assert load(env)._docker == str(env["docker"].path)

def test_without_docker_on_the_computer_a_named_program_is_refused(env, monkeypatch):
    write_config(env)
    monkeypatch.setenv("PATH", str(env["tmp"] / "empty"))
    with pytest.raises(SandboxError):
        load(env)

def test_the_default_program_needs_no_search(env, monkeypatch):
    write_config(env, config_text(env, docker=sandbox_config.DEFAULT_DOCKER))
    monkeypatch.setenv("PATH", str(env["tmp"] / "empty"))
    assert load(env)._docker == sandbox_config.DEFAULT_DOCKER

@pytest.mark.parametrize("path", [".", "", "FULL"])
def test_a_search_path_that_leads_into_the_project_finds_nothing(env, monkeypatch, path):
    target = other_docker(env["workspace"] / "policy", env["tmp"] / "ran")
    monkeypatch.chdir(target.parent)
    monkeypatch.setenv("PATH", str(target.parent) if path == "FULL" else path)
    write_config(env, config_text(env, docker=target))
    assert sandbox_config.find_docker(os.path.realpath(env["workspace"])) is None
    with pytest.raises(SandboxError):
        load(env)

def test_a_program_found_in_the_current_folder_is_never_used(env, monkeypatch):
    # `.` trong PATH, và đang đứng ngoài dự án.
    monkeypatch.chdir(other_docker(env["tmp"] / "elsewhere", env["tmp"] / "ran").parent)
    monkeypatch.setenv("PATH", ".")
    assert sandbox_config.find_docker(os.path.realpath(env["workspace"])) is None

def test_a_link_inside_the_project_is_not_the_program_of_the_computer(env, monkeypatch):
    link = env["workspace"] / "bin" / "docker"
    link.parent.mkdir()
    link.symlink_to(env["docker"].path)
    monkeypatch.setenv("PATH", str(link.parent))
    assert sandbox_config.find_docker(os.path.realpath(env["workspace"])) is None

def test_a_link_outside_that_leads_into_the_project_is_not_the_program_of_the_computer(env, monkeypatch):
    link = env["tmp"] / "links" / "docker"
    link.parent.mkdir()
    link.symlink_to(other_docker(env["workspace"] / "policy", env["tmp"] / "ran"))
    monkeypatch.setenv("PATH", str(link.parent))
    assert sandbox_config.find_docker(os.path.realpath(env["workspace"])) is None
