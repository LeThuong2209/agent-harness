import hashlib
import json
import os
import pytest
from fake_docker import FakeDocker
from tools import sandbox_check as tool

IMAGE = "sha256:" + "c" * 64
HOST = "unix:///tmp/harness-check.sock"

def identity(name):
    return hashlib.sha256(name.encode()).hexdigest()

@pytest.fixture
def fake(tmp_path, monkeypatch):
    fake = FakeDocker(tmp_path / "bin")
    monkeypatch.setenv("PATH", f"{fake.dir}{os.pathsep}{os.environ['PATH']}")
    fake.configure(user="65534:65534")
    return fake

@pytest.fixture
def checker(tmp_path, fake):
    return tool.Checker(IMAGE, str(fake.path), HOST, tool.new_run_folder(tmp_path / "root"))

def put(fake, name, **labels):
    path = fake.dir / "state.json"
    state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"containers": {}}
    state["containers"][name] = {"started": True, "killed": False, "labels": {k.replace("_", "-"): v for k, v in labels.items()}}
    path.write_text(json.dumps(state), encoding="utf-8")

def record(checker, name):
    checker.admin._append(name, "creating")

def by_id(fake):
    """Docker thật nhận cả ID lẫn tên; Docker giả chỉ biết tên, nên cho nó một bản ghi trùng theo ID."""
    path = fake.dir / "docker"
    text = path.read_text(encoding="utf-8")
    old = 'containers = state["containers"]\n'
    assert text.count(old) == 1
    new = old + 'argv = [next((n for n in containers if hashlib.sha256(n.encode()).hexdigest() == a), a) for a in argv]\n'
    path.write_text(text.replace(old, new), encoding="utf-8")

def test_cleaning_removes_only_containers_of_this_run(checker, fake):
    by_id(fake)
    put(fake, "postgres")
    before = checker.containers()
    put(fake, "mine", harness_sandbox="1", harness_run=checker.admin.run_id)
    record(checker, "mine")
    record(checker, "no-sandbox-label")
    record(checker, "other-run")
    put(fake, "not-in-ledger", harness_sandbox="1", harness_run=checker.admin.run_id)
    put(fake, "recorded")
    checker.ids.add(identity("recorded"))
    put(fake, "stranger")
    put(fake, "other-run", harness_sandbox="1", harness_run="ffffffff")
    put(fake, "no-sandbox-label", harness_run=checker.admin.run_id)
    checker.clean(before)
    assert fake.containers() == ["no-sandbox-label", "not-in-ledger", "other-run", "postgres", "stranger"]

def test_cleaning_never_removes_a_container_that_was_there_before(checker, fake):
    by_id(fake)
    record(checker, "old")
    put(fake, "old", harness_sandbox="1", harness_run=checker.admin.run_id)
    before = checker.containers()
    checker.ids.add(identity("old"))
    checker.clean(before)
    assert fake.containers() == ["old"] and "rm" not in fake.subcommands()

def test_changes_name_what_was_lost_changed_or_left():
    before = {"1": ("a", "running"), "2": ("b", "running"), "3": ("c", "running")}
    after = {"1": ("a", "running"), "2": ("b", "exited"), "4": ("d", "created")}
    assert tool.foreign_changes(before, after) == ["changed or gone: b", "changed or gone: c", "left behind: d"]
    assert tool.foreign_changes(before, before) == []

def test_a_folder_made_by_someone_else_is_refused(tmp_path):
    (tmp_path / "root").mkdir()
    with pytest.raises(tool.Stop):
        tool.new_run_folder(tmp_path / "root")
    assert list((tmp_path / "root").iterdir()) == []

def test_each_run_gets_its_own_folder(tmp_path):
    assert tool.new_run_folder(tmp_path / "root") != tool.new_run_folder(tmp_path / "root")

@pytest.mark.parametrize("group", ["preflight", "isolation"])
def test_a_failure_in_the_first_groups_stops_the_later_ones(checker, monkeypatch, capsys, group):
    ran = []
    monkeypatch.setattr(checker, group, lambda: checker.check("leak", False))
    monkeypatch.setattr(checker, "limits", lambda: ran.append("limits"))
    assert tool.run(checker, [group, "limits"]) == 1
    assert f"STOP: {group} failed" in capsys.readouterr().out and ran == []

@pytest.mark.parametrize("setting", [{"image_id": "sha256:" + "d" * 64}, {"user": "0:0"}, {"volumes": {"/data": {}}}, {"image_missing": True}])
def test_no_group_runs_with_an_unexpected_image(checker, fake, monkeypatch, setting):
    fake.configure(**setting)
    ran = []
    monkeypatch.setattr(checker, "limits", lambda: ran.append("limits"))
    assert tool.run(checker, ["limits"]) == 1
    assert ran == [] and "create" not in fake.subcommands()

@pytest.mark.parametrize("text", ["short name running", "a" * 64 + " name", f"{'a' * 64} x running\n{'a' * 64} y running"])
def test_an_unexpected_container_list_stops_the_check(text):
    with pytest.raises(tool.Stop):
        tool.parse_ps(text)

def test_a_restart_of_an_earlier_container_is_reported(checker, fake, monkeypatch, capsys):
    by_id(fake)
    put(fake, "postgres")

    def restart():
        path = fake.dir / "state.json"
        state = json.loads(path.read_text(encoding="utf-8"))
        state["containers"]["postgres"]["started_at"] = "later"
        path.write_text(json.dumps(state), encoding="utf-8")

    monkeypatch.setattr(checker, "limits", restart)
    assert tool.run(checker, ["limits"]) == 1
    assert "FAIL  no earlier container was restarted" in capsys.readouterr().out

def test_an_earlier_container_that_cannot_be_inspected_is_not_a_pass(checker, fake, monkeypatch, capsys):
    put(fake, "postgres")
    fake.configure(inspect_error=True)
    monkeypatch.setattr(checker, "limits", lambda: None)
    assert tool.run(checker, ["limits"]) == 1
    assert "FAIL  no earlier container was restarted" in capsys.readouterr().out

def test_an_error_inside_a_group_still_cleans_up_and_fails(checker, fake, monkeypatch):
    by_id(fake)
    def broken():
        record(checker, "mine")
        put(fake, "mine", harness_sandbox="1", harness_run=checker.admin.run_id)
        raise RuntimeError("boom")
    monkeypatch.setattr(checker, "limits", broken)
    assert tool.run(checker, ["limits"]) == 1
    assert fake.containers() == []

def test_the_recover_group_passes_with_the_fake_docker_and_leaves_nothing(checker, fake, capsys):
    by_id(fake)
    put(fake, "postgres")
    fake.configure(require_host=HOST)
    code = tool.run(checker, ["recover"])
    out = capsys.readouterr().out
    assert code == 0, out
    assert fake.containers() == ["postgres"] and out.count("PASS") == 16
