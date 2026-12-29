import json
import os
import stat
import pytest
from harness import init, launch, trust
from harness.policy import PolicyError, load_policy
from harness.project import load_project
from test_init import BOTH, fill
from test_launch import code, home

# 3.80a: ổ đĩa không giữ quyền tệp (ổ C: gắn vào container hay WSL): hỏi chủ dự án thay vì từ chối.

@pytest.fixture
def site(home):
    made = home / "code" / "app"
    fill(made, "src/a.py")
    init.create(init.propose(made, BOTH))
    return made

@pytest.fixture
def shared(site, monkeypatch):
    """Ổ đĩa giả: hai tệp cấu hình ai cũng ghi được và đổi quyền không có tác dụng."""
    for name in ("harness.yaml", "harness.policy.yaml"):
        (site / name).chmod(0o666)
    monkeypatch.setattr(trust, "keeps_permissions", lambda folder: False)
    monkeypatch.chdir(site)
    return site

@pytest.fixture
def opened(monkeypatch):
    calls = []
    monkeypatch.setattr(launch, "_work", lambda argv, allowed=None, prepare=None: calls.append(allowed) or 0)
    return calls

def never():
    pytest.fail("asked")

# ---------- nhận ra ổ đĩa ----------

def test_an_ordinary_folder_keeps_permissions_and_nothing_stays_behind(site):
    before = sorted(os.listdir(site))
    assert trust.keeps_permissions(site) and sorted(os.listdir(site)) == before

def test_the_trial_does_not_depend_on_the_umask(site):
    old = os.umask(0)
    try:
        assert trust.keeps_permissions(site)
    finally:
        os.umask(old)

def test_a_drive_that_shows_every_file_as_open_is_noticed(site, monkeypatch):
    real = os.fstat
    def opened_to_all(fd):
        fields = list(real(fd))
        fields[0] |= 0o777
        return os.stat_result(fields)
    monkeypatch.setattr(trust.os, "fstat", opened_to_all)
    before = sorted(os.listdir(site))
    assert not trust.keeps_permissions(site) and sorted(os.listdir(site)) == before

def test_a_folder_that_cannot_be_tried_counts_as_ordinary(site):
    assert trust.keeps_permissions(site / "missing")

# ---------- câu hỏi ----------

def test_once_opens_now_and_asks_again_next_time(shared, opened):
    asked = []
    for _ in range(2):
        assert launch.main([], choose=lambda: asked.append(1) or "once") == 0
    assert len(asked) == 2 and opened == ["once", "once"]

def test_always_is_remembered_for_this_folder(shared, opened):
    launch.main([], choose=lambda: "always")
    assert launch.main([], choose=never) == 0 and opened == ["always", "always"]

def test_always_does_not_cover_another_folder(shared, opened, monkeypatch, home):
    launch.main([], choose=lambda: "always")
    other = home / "code" / "other"
    fill(other, "src/a.py")
    init.create(init.propose(other, BOTH))
    (other / "harness.yaml").chmod(0o666)
    monkeypatch.chdir(other)
    assert launch.main([], choose=lambda: None) == 1 and opened == ["always"]

def test_a_no_opens_nothing_and_leaves_nothing(shared, opened):
    assert launch.main([], choose=lambda: None) == 1
    assert opened == [] and not (shared / ".harness").exists() and not trust.is_trusted(shared)

def test_an_open_file_on_an_ordinary_drive_is_still_refused(site, monkeypatch, capsys):
    (site / "harness.yaml").chmod(0o666)
    monkeypatch.chdir(site)
    assert launch.main(["--no-tui"], choose=never) == 2 and "project_unsafe" in capsys.readouterr().err

def test_an_open_policy_alone_is_still_refused(site, monkeypatch, capsys):
    (site / "harness.policy.yaml").chmod(0o666)
    monkeypatch.chdir(site)
    assert launch.main(["--no-tui"], choose=never) == 2 and "policy_unsafe" in capsys.readouterr().err

def test_nothing_is_asked_when_the_files_are_private(site, opened, monkeypatch):
    monkeypatch.setattr(trust, "keeps_permissions", lambda folder: False)
    monkeypatch.chdir(site)
    assert launch.main([], choose=never) == 0 and opened == [None]

def test_without_a_terminal_the_answer_is_no(shared, opened, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", open(os.devnull))
    assert launch.main([]) == 2 and opened == [] and "needs a terminal" in capsys.readouterr().err

@pytest.mark.parametrize("typed, wanted", [("1", "once"), (" 2 ", "always"), ("", None), ("n", None), ("y", None), ("12", None)])
def test_only_a_clear_answer_allows(monkeypatch, typed, wanted):
    monkeypatch.setattr("builtins.input", lambda prompt: typed)
    assert launch._choose() == wanted

def test_the_question_says_what_may_happen(shared, opened, capsys):
    launch.main([], choose=lambda: None)
    shown = capsys.readouterr().out
    assert "does not keep file permissions" in shown and "harness.policy.yaml" in shown

# ---------- nơi nhớ ----------

def test_the_memory_is_private_and_outside_the_project(site, home):
    trust.remember(site)
    path = home / ".config" / "harness" / "trusted.json"
    assert json.loads(path.read_text(encoding="utf-8")) == [str(site.resolve())]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

def test_remembering_keeps_the_others(site, home):
    trust.remember(site)
    trust.remember(home / "code")
    trust.remember(site)
    assert trust.is_trusted(site) and trust.is_trusted(home / "code") and not trust.is_trusted(site / "src")

@pytest.mark.parametrize("change", [lambda path: path.chmod(0o666), lambda path: path.write_text("{", encoding="utf-8"), lambda path: path.write_text("5", encoding="utf-8"),
                                    lambda path: (path.rename(path.with_suffix(".x")), path.symlink_to(path.with_suffix(".x")))])
def test_a_memory_that_others_could_have_written_is_ignored(site, home, change):
    trust.remember(site)
    change(home / ".config" / "harness" / "trusted.json")
    assert not trust.is_trusted(site)

# ---------- nạp cấu hình ----------

def test_the_files_load_only_with_the_permission(shared):
    assert code(load_project, shared) == "project_unsafe"
    project = load_project(shared, allowed="once")
    with pytest.raises(PolicyError) as caught:
        load_policy(project.policy)
    assert caught.value.code == "policy_unsafe" and load_policy(project.policy, shared=True).roles

def test_a_policy_outside_the_project_stays_strict(shared, tmp_path, capsys):
    outside = tmp_path / "policy.yaml"
    outside.write_bytes((shared / "harness.policy.yaml").read_bytes())
    outside.chmod(0o666)
    path = shared / "harness.yaml"
    path.write_text(path.read_text(encoding="utf-8").replace("policy: harness.policy.yaml", f"policy: {outside}"), encoding="utf-8")
    assert launch.main(["--no-tui"], choose=lambda: "once") == 2 and "policy_unsafe" in capsys.readouterr().err

@pytest.mark.parametrize("answer", ["once", "always"])
def test_the_answer_is_written_to_the_log(shared, monkeypatch, answer):
    data = (shared / "harness.yaml").read_text(encoding="utf-8").replace("kind: codex-cli", "kind: mock").replace("kind: claude-cli", "kind: mock")
    lines = [line for line in data.splitlines() if not line.startswith(("  options", "    model", "    effort", "    max_calls", "    timeout_s"))]
    (shared / "harness.yaml").write_text("\n".join(line + "\n  script: [[]]" if line.strip() == "kind: mock" else line for line in lines), encoding="utf-8")
    monkeypatch.setattr("sys.stdin", open(os.devnull))
    assert launch.main(["--no-tui"], choose=lambda: answer) == 0
    entries = [json.loads(line) for line in open(shared / ".harness" / "audit" / "work.log", encoding="utf-8")]
    assert [entry["data"] for entry in entries if entry["data"].get("command") == "allow_shared_folder"] == [{"command": "allow_shared_folder", "answer": answer, "by": "human"}]
