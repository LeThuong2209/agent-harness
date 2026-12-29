import os
import runpy
import shutil
import stat
import subprocess
import sys
import tomllib
from types import ModuleType
import pytest
from harness import launch
from harness.console import ScenarioError
from harness.review import is_test
from test_cli_run import ROOT
from test_project import CONFIG, FILE, save

# 3.77a: lệnh `harness` chạy từ thư mục của một dự án bất kỳ.

@pytest.fixture
def home(tmp_path, monkeypatch):
    made = tmp_path / "home"
    made.mkdir()
    monkeypatch.setenv("HOME", str(made))
    return made

@pytest.fixture
def site(home):
    made = home / "code" / "site"
    (made / FILE).parent.mkdir(parents=True)
    (made / FILE).write_text("original", encoding="utf-8")
    save(made, CONFIG)
    return made

@pytest.fixture
def command(tmp_path):
    """Bản cài giả: tệp lệnh thật, mã harness thật, `venv/bin/python` trỏ tới Python đang chạy test."""
    repo = tmp_path / "repo"
    (repo / "bin").mkdir(parents=True)
    (repo / "venv" / "bin").mkdir(parents=True)
    shutil.copy2(ROOT / "bin" / "harness", repo / "bin" / "harness")
    shutil.copytree(ROOT / "harness", repo / "harness", ignore=shutil.ignore_patterns("__pycache__"))
    python = repo / "venv" / "bin" / "python"
    python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
    python.chmod(0o755)
    return repo / "bin" / "harness"

def call(command, cwd, *args, stdin="", env=None):
    return subprocess.run([str(command), *args], cwd=cwd, input=stdin, capture_output=True, text=True, timeout=60, env={**os.environ, **(env or {})})

def code(function, *args):
    with pytest.raises(ScenarioError) as caught:
        function(*args)
    return caught.value.code

# ---------- tìm dự án ----------

def test_the_project_is_found_from_a_folder_below_it(site):
    assert launch.find_project(site / "workspace" / "src") == launch.find_project(site) == site.resolve()

def test_the_search_stops_at_the_root_of_a_git_repository(site):
    inner = site / "vendor" / "lib"
    (inner / ".git").mkdir(parents=True)
    (inner / "src").mkdir()
    assert launch.find_project(inner / "src") is None

def test_a_configuration_at_the_git_root_itself_is_found(site):
    (site / ".git").mkdir()
    assert launch.find_project(site / "workspace") == site.resolve()

def test_the_search_never_reaches_the_home_folder(home):
    save(home, CONFIG)
    (home / "x").mkdir()
    assert launch.find_project(home / "x") is None and launch.find_project(home) is None

# ---------- thư mục bị từ chối ----------

def test_the_home_folder_and_everything_above_it_are_refused(home):
    assert [code(launch.check_folder, path) for path in (home, home.parent, "/")] == ["folder_refused"] * 3

def test_the_harness_folder_and_the_folders_around_it_are_refused(home):
    assert [code(launch.check_folder, path) for path in (ROOT, ROOT.parent)] == ["folder_refused"] * 2

def test_an_ordinary_folder_is_accepted(site):
    assert launch.check_folder(site) is None

# ---------- nơi lưu log ----------

def test_the_state_folder_is_private_and_ignored_by_git(site):
    log = launch.prepare_state(site)
    assert log == str(site / ".harness" / "audit" / "work.log")
    assert (site / ".harness" / ".gitignore").read_text(encoding="utf-8") == "*\n"
    assert [stat.S_IMODE((site / name).stat().st_mode) for name in (".harness", ".harness/audit")] == [0o700, 0o700]

def test_preparing_twice_keeps_an_ignore_file_the_owner_changed(site):
    launch.prepare_state(site)
    (site / ".harness" / ".gitignore").write_text("mine\n", encoding="utf-8")
    launch.prepare_state(site)
    assert (site / ".harness" / ".gitignore").read_text(encoding="utf-8") == "mine\n"

def test_a_project_that_already_has_a_log_goes_on_with_it(site):
    old = site / "audit" / "work.log"
    old.parent.mkdir()
    old.write_text("", encoding="utf-8")
    assert launch.prepare_state(site) == str(old)

def test_the_own_log_wins_over_a_file_that_appears_later(site):
    own = launch.prepare_state(site)
    (site / ".harness" / "audit" / "work.log").write_text("", encoding="utf-8")
    (site / "audit").mkdir()
    (site / "audit" / "work.log").write_text("", encoding="utf-8")
    assert launch.prepare_state(site) == own

@pytest.mark.parametrize("name", [".harness", ".harness/audit"])
def test_a_state_folder_that_is_a_symlink_is_refused(site, tmp_path, name):
    target = tmp_path / "elsewhere"
    target.mkdir()
    (site / name).parent.mkdir(exist_ok=True)
    (site / name).symlink_to(target)
    assert code(launch.prepare_state, site) == "state_unusable" and list(target.iterdir()) == []

# ---------- lệnh ----------

def test_the_command_opens_the_project_from_a_folder_below_it(command, site):
    result = call(command, site / "workspace" / "src", "--no-tui", stdin="quit\n")
    assert result.returncode == 0, result.stderr
    assert (site / ".harness" / "audit" / "work.log").exists() and not (site / "audit").exists()

def test_the_command_works_through_a_symlink(command, site, tmp_path):
    (tmp_path / "links").mkdir()
    link = tmp_path / "links" / "harness"
    link.symlink_to(os.path.relpath(command, link.parent))
    result = call(link, site, "--no-tui", stdin="quit\n")
    assert result.returncode == 0, result.stderr

@pytest.mark.parametrize("name", ["yaml.py", "json.py", "harness.py", "sitecustomize.py", "curses.py"])
def test_code_in_the_project_is_never_loaded(command, site, tmp_path, name):
    proof = tmp_path / "ran"
    (site / name).write_text(f"open({str(proof)!r}, 'w').close()\n", encoding="utf-8")
    result = call(command, site, "--no-tui", stdin="quit\n", env={"PYTHONPATH": str(site)})
    assert result.returncode == 0 and not proof.exists(), result.stderr

def test_the_command_passes_the_other_commands_on(command, site):
    call(command, site, "--no-tui", stdin="quit\n")
    result = call(command, site, "verify", ".harness/audit/work.log")
    assert result.returncode == 0 and "chain intact" in result.stdout

def test_a_log_named_by_the_owner_is_used(command, site, tmp_path):
    result = call(command, site, "--no-tui", "--log", str(tmp_path / "mine.log"), stdin="quit\n")
    assert result.returncode == 0 and (tmp_path / "mine.log").exists() and not (site / ".harness" / "audit" / "work.log").exists()

@pytest.mark.parametrize("args", [["--bogus"], ["bogus"], ["--no-tui", "--no-tui"], ["init", "--bogus"], ["init", "x"]])
def test_a_wrong_use_shows_the_usage_and_leaves_nothing(command, site, args):
    result = call(command, site, *args)
    assert result.returncode == 2 and "usage:" in result.stderr and not (site / ".harness").exists()

def test_help_is_not_an_error(command, site):
    result = call(command, site, "--help")
    assert result.returncode == 0 and "harness init" in result.stdout

def test_a_missing_python_is_explained(command, site):
    (command.parent.parent / "venv" / "bin" / "python").unlink()
    result = call(command, site)
    assert result.returncode == 2 and "venv" in result.stderr

def test_a_configuration_inside_the_home_folder_itself_is_not_opened(command, home):
    save(home, CONFIG)
    result = call(command, home, "--no-tui", stdin="quit\n")
    assert result.returncode == 2 and "folder_refused" in result.stderr and not (home / ".harness").exists()

def test_a_configuration_in_the_harness_folder_is_not_opened(command, home):
    repo = command.parent.parent
    save(repo, CONFIG)
    result = call(command, repo, "--no-tui", stdin="quit\n")
    assert result.returncode == 2 and "folder_refused" in result.stderr and not (repo / ".harness").exists()

# ---------- cài bằng `uv tool install` ----------

@pytest.fixture
def installed(tmp_path):
    """Bố cục mà `uv tool install` tạo ra: tệp lệnh nằm cạnh `python` trong một môi trường ảo, mã nằm ngoài thư mục đó."""
    root = tmp_path / "tools" / "agent-harness"
    (root / "bin").mkdir(parents=True)
    (root / "pyvenv.cfg").write_text("", encoding="utf-8")
    shutil.copy2(ROOT / "bin" / "harness", root / "bin" / "harness")
    python = root / "bin" / "python"
    python.write_text(f'#!/bin/sh\necho "$0"\nexec "{sys.executable}" -c "import sys; print(sys.argv)" "$@"\n', encoding="utf-8")
    python.chmod(0o755)
    (tmp_path / "links").mkdir()
    (tmp_path / "links" / "harness").symlink_to(root / "bin" / "harness")
    return tmp_path / "links" / "harness", python

def test_the_installed_command_uses_the_python_next_to_it(installed, site):
    link, python = installed
    result = call(link, site, "init")
    first, args = result.stdout.splitlines()
    assert result.returncode == 0 and os.path.samefile(first, python) and "'-I'" in args and args.endswith("'init']")

def test_the_package_ships_the_command_and_the_tested_library():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    pinned = [line for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines() if line.lower().startswith("pyyaml")]
    assert [name.lower() for name in data["project"]["dependencies"]] == [name.lower() for name in pinned]
    assert data["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"] == {"bin/harness": "harness/docker/harness"}

@pytest.mark.parametrize("system, entry, scripts", [("win32", {"harness": "harness.windows:main"}, {}), ("darwin", {}, {"bin/harness": "harness"}), ("linux", {}, {"bin/harness": "harness"})])
def test_each_system_gets_its_own_command_from_the_same_package(monkeypatch, system, entry, scripts):
    # `hatchling` chỉ có lúc đóng gói: thay bằng lớp rỗng để thử riêng phần chọn lệnh.
    for name in ("hatchling", "hatchling.builders", "hatchling.builders.hooks", "hatchling.builders.hooks.plugin", "hatchling.metadata", "hatchling.metadata.plugin"):
        monkeypatch.setitem(sys.modules, name, ModuleType(name))
    for name, plugin in (("hatchling.builders.hooks.plugin.interface", "BuildHookInterface"), ("hatchling.metadata.plugin.interface", "MetadataHookInterface")):
        module = ModuleType(name)
        setattr(module, plugin, object)
        monkeypatch.setitem(sys.modules, name, module)
    hooks = runpy.run_path(str(ROOT / "hatch_build.py"))
    monkeypatch.setattr(sys, "platform", system)
    metadata, build = {}, {"shared_scripts": {}}
    hooks["CommandHook"]().update(metadata)
    hooks["ScriptHook"]().initialize("standard", build)
    assert metadata["scripts"] == entry and build["shared_scripts"] == scripts

def test_the_help_shows_commands_an_installed_user_can_type(command, site):
    shown = call(command, site, "--help").stdout
    assert "python -m" not in shown and "harness rollback" in shown

# ---------- cảnh báo tệp test ----------

@pytest.mark.parametrize("path", ["workspace/tests/a.py", "tests/a.py", "TESTS/a.py", "pkg/tests/data/x.json", "test/a.js", "src/__tests__/a.js", "spec/a_spec.rb",
                                  "src/test_a.py", "src/a_test.go", "src/a_test.py", "src/a.test.tsx", "src/a.spec.ts", "conftest.py", "src/conftest.py"])
def test_a_test_file_is_recognised_in_any_project(path):
    assert is_test(path)

@pytest.mark.parametrize("path", ["src/a.py", "src/latest.py", "src/contest.py", "src/testing.py", "docs/inspect.md", "src/attest/a.py", "tests"])
def test_an_ordinary_file_is_not_called_a_test(path):
    assert not is_test(path)
