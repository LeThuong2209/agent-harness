import hashlib
import sys
import pytest
import yaml
from harness import init, launch, setup_tests, trust, update_rules
from harness.project import load_project
from test_init import BOTH, fill, folder
from test_launch import home
from test_setup_tests import backups, docker

# 3.94: `harness update-rules` thay lời hướng dẫn do harness sinh ra bằng bản mới; không đụng tới lời của chủ dự án.

MARKER = "Only the owner wrote this."

def digest(text):
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()

def change(folder, **new):
    path = folder / "harness.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["new_task"].update(new)
    path.write_text(yaml.safe_dump(data), encoding="utf-8")

@pytest.fixture
def old(monkeypatch):
    """Một bản cũ mà harness từng sinh ra."""
    text = "Old rules.\nlead_1: do the work. If a test fails, ask again.\n"
    monkeypatch.setattr(init, "KNOWN_RULES", init.KNOWN_RULES | {digest(text)})
    return text

@pytest.fixture
def app(folder, old, monkeypatch):
    fill(folder, "src/a.py", "tests/test_a.py")
    init.create(init.propose(folder, BOTH))
    change(folder, rules=old, max_tokens=70_000)
    monkeypatch.chdir(folder)
    return folder

def update(answer=True):
    return launch.main(["update-rules"], ask=lambda: answer)

def never():
    pytest.fail("asked")

# ---------- nhận ra lời hướng dẫn của harness ----------

@pytest.mark.parametrize("text", [init._RULES, init.test_rules("python"), init.test_rules("node")])
def test_every_text_that_the_harness_writes_is_known(text):
    # Đỏ nghĩa là lời hướng dẫn vừa đổi: thêm mã băm mới vào KNOWN_RULES và giữ mọi mã cũ, để dự án cũ còn được nhận ra.
    assert digest(text) in init.KNOWN_RULES

def test_texts_of_earlier_versions_stay_known():
    assert {"857f6ea3d611deec", "3e2f6215224cd5fe"} <= {item[:16] for item in init.KNOWN_RULES}

# ---------- thay ----------

def test_old_rules_are_replaced_and_everything_else_is_kept(app, old):
    before = yaml.safe_load((app / "harness.yaml").read_text(encoding="utf-8"))
    raw = (app / "harness.yaml").read_bytes()
    policy = (app / "harness.policy.yaml").read_bytes()
    assert update() == 0
    after = yaml.safe_load((app / "harness.yaml").read_text(encoding="utf-8"))
    assert after["new_task"].pop("rules") == init.test_rules("python") and before["new_task"].pop("rules") == old
    assert after == before and (app / "harness.policy.yaml").read_bytes() == policy
    assert backups(app) == ["harness.yaml"] and next((app / ".harness" / "backup").iterdir()).read_bytes() == raw

def test_the_owner_sees_what_changes_before_the_question(app, capsys):
    assert update(False) == 1
    text = capsys.readouterr().out
    assert "- If a test fails, ask again." in text and "+ Anything else that verifier_1 notices" in text and ".harness/backup" in text and "nothing was changed" in text

def test_a_no_changes_nothing(app):
    before = (app / "harness.yaml").read_bytes()
    assert update(False) == 1 and (app / "harness.yaml").read_bytes() == before and not (app / ".harness" / "backup").exists()

def test_only_the_sentences_that_differ_are_shown(app, monkeypatch, capsys):
    text = init.test_rules("python").replace("Match the style of the existing files.", "Use any style.")
    monkeypatch.setattr(init, "KNOWN_RULES", init.KNOWN_RULES | {digest(text)})
    change(app, rules=text)
    update(False)
    shown = [line for line in capsys.readouterr().out.splitlines() if line.startswith(("+ ", "- "))]
    assert shown == ["- Use any style.", "+ Match the style of the existing files."]

def test_yes_does_not_ask(app):
    assert launch.main(["update-rules", "--yes"], ask=never) == 0 and load_project(app).rules == init.test_rules("python").strip()

def test_without_a_terminal_nothing_is_changed(app, monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    before = (app / "harness.yaml").read_bytes()
    assert launch.main(["update-rules"]) == 2 and "update-rules --yes" in capsys.readouterr().err and (app / "harness.yaml").read_bytes() == before

def test_it_works_from_a_folder_inside_the_project(app, monkeypatch):
    monkeypatch.chdir(app / "src")
    assert update() == 0 and load_project(app).rules == init.test_rules("python").strip()

# ---------- đúng bản cho đúng dự án ----------

def test_a_javascript_project_gets_its_own_text(folder, old, monkeypatch):
    fill(folder, "src/a.js")
    init.create(init.propose(folder, BOTH))
    change(folder, rules=old)
    monkeypatch.chdir(folder)
    assert update() == 0 and load_project(folder).rules == init.test_rules("node").strip()

def test_a_project_without_a_tester_gets_the_text_for_two(folder, old, monkeypatch):
    fill(folder, "src/a.go")
    init.create(init.propose(folder, BOTH))
    change(folder, rules=old)
    monkeypatch.chdir(folder)
    assert update() == 0 and load_project(folder).rules == init._RULES.strip()

def test_a_verifier_that_may_not_run_tests_is_not_told_to(app, old):
    path = app / "harness.policy.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["roles"]["verifier"].update(actions=["msg.send", "fs.read"], shell_allow=[])
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert update() == 0 and load_project(app).rules == init._RULES.strip()

def test_a_team_without_the_verifier_gets_the_text_for_two(app):
    path = app / "harness.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["agents"] = [agent for agent in data["agents"] if agent["role"] != "verifier"]
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert update() == 0 and load_project(app).rules == init._RULES.strip()

# ---------- không có gì để đổi, hoặc không phải của harness ----------

def test_current_rules_need_nothing(app, capsys):
    update()
    before = (app / "harness.yaml").read_bytes()
    assert launch.main(["update-rules"], ask=never) == 0
    assert "already" in capsys.readouterr().out and (app / "harness.yaml").read_bytes() == before and len(backups(app)) == 1

@pytest.mark.parametrize("args", [["update-rules"], ["update-rules", "--yes"]])
def test_rules_of_the_owner_are_never_touched(app, old, capsys, args):
    change(app, rules=old + MARKER)
    before = (app / "harness.yaml").read_bytes()
    assert launch.main(args, ask=never) == 0
    text = capsys.readouterr().out
    assert (app / "harness.yaml").read_bytes() == before and init.test_rules("python") in text and MARKER not in text and "your own" in text

def test_spaces_around_the_text_do_not_make_it_the_owners(app, old):
    change(app, rules=f"\n{old}\n\n")
    assert update() == 0

# ---------- lỗi ----------

def test_a_folder_without_a_project_is_told_what_to_do(folder, monkeypatch, capsys):
    monkeypatch.chdir(folder)
    assert update() == 2 and "no_project" in capsys.readouterr().err

def test_the_folder_of_the_harness_is_refused(app, monkeypatch, capsys):
    monkeypatch.setattr(launch, "_HOME_OF_HARNESS", app)
    assert update() == 2 and "folder_refused" in capsys.readouterr().err

@pytest.mark.parametrize("args", [["update-rules", "x"], ["update-rules", "--yes", "--yes"], ["--yes", "update-rules"]])
def test_wrong_options_print_the_help(app, capsys, args):
    assert launch.main(args, ask=never) == 2 and "update-rules" in capsys.readouterr().err

def test_a_file_that_cannot_be_loaded_again_is_put_back(app, monkeypatch):
    before = (app / "harness.yaml").read_bytes()
    monkeypatch.setattr(init, "test_rules", lambda language: "x" * 5000)
    assert update() == 2 and (app / "harness.yaml").read_bytes() == before

def test_a_drive_that_the_owner_does_not_allow_is_left_alone(app, monkeypatch):
    # Như ổ C: của Windows: ai cũng ghi được và đổi quyền không có tác dụng.
    (app / "harness.yaml").chmod(0o666)
    monkeypatch.setattr(trust, "keeps_permissions", lambda folder: False)
    before = (app / "harness.yaml").read_bytes()
    assert launch.main(["update-rules"], ask=never, choose=lambda: None) == 1 and (app / "harness.yaml").read_bytes() == before
    (app / "harness.policy.yaml").chmod(0o666)
    assert launch.main(["update-rules"], ask=lambda: True, choose=lambda: "once") == 0 and (app / "harness.yaml").read_bytes() != before

def test_a_new_file_on_such_a_drive_is_accepted_too(app, monkeypatch):
    # Trên ổ như vậy, tệp vừa ghi cũng mở cho mọi tài khoản.
    write = init.write_new
    def open_to_all(path, text):
        made = write(path, text)
        path.chmod(0o666)
        return made
    monkeypatch.setattr(init, "write_new", open_to_all)
    monkeypatch.setattr(trust, "keeps_permissions", lambda folder: False)
    (app / "harness.yaml").chmod(0o666)
    assert launch.main(["update-rules"], ask=lambda: True, choose=lambda: "once") == 0
    assert load_project(app, "once").rules == init.test_rules("python").strip()

# ---------- lời nhắc lúc mở dự án ----------

def notes(folder):
    return " ".join(update_rules.for_session(load_project(folder), {}).notes)

def test_old_rules_are_mentioned_when_the_project_opens(app, docker):
    assert "harness update-rules" in notes(app) and "harness setup-tests" in notes(app)
    update()
    assert "update-rules" not in notes(app) and "harness setup-tests" in notes(app)

def test_rules_of_the_owner_are_not_mentioned(app, docker):
    change(app, rules=MARKER)
    assert "update-rules" not in notes(app)

def test_opening_the_project_uses_the_reminder(app, monkeypatch):
    seen = []
    monkeypatch.setattr(launch, "_work", lambda argv, allowed=None, prepare=None: seen.append(prepare) or 0)
    launch.main([])
    assert seen == [update_rules.for_session]

# ---------- tệp đổi trong lúc hỏi (3.108) ----------

def test_a_change_of_the_owner_during_the_question_is_kept(app, capsys):
    path = app / "harness.yaml"
    def ask():
        change(app, rules="MINE", max_calls=7)
        path.chmod(0o600)
        return True
    assert launch.main(["update-rules"], ask=ask) == 2
    kept = yaml.safe_load(path.read_text(encoding="utf-8"))["new_task"]
    error = capsys.readouterr().err
    assert (kept["rules"], kept["max_calls"]) == ("MINE", 7) and "config_changed" in error and "harness.yaml" in error and "again" in error

def test_a_policy_that_changes_during_the_question_is_kept(app, capsys):
    path = app / "harness.policy.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["roles"]["coder"]["actions"].remove("fs.edit")
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    answers = []
    def ask():
        answers.append(1)
        if len(answers) == 2:
            path.write_text(path.read_text(encoding="utf-8") + "# mine\n", encoding="utf-8")
        return True
    assert launch.main(["update-rules"], ask=ask) == 2 and len(answers) == 2
    assert path.read_text(encoding="utf-8").endswith("# mine\n") and "config_changed" in capsys.readouterr().err

@pytest.mark.parametrize("text", ["[]", "new_task: 5", "{", "\xff", pytest.param("#" * 1_000_001, id="huge")])
def test_a_file_that_is_broken_during_the_question_is_a_change_too(app, capsys, text):
    path = app / "harness.yaml"
    def ask():
        path.write_text(text, encoding="latin-1")
        return True
    assert launch.main(["update-rules"], ask=ask) == 2 and "config_changed" in capsys.readouterr().err and path.read_text(encoding="latin-1") == text
