import dataclasses
import io
import pytest
from harness import sandbox as sb
from harness.console import Console
from harness.console import test_words as words_of
from harness.gateway import _MAX_RUNS, Applied, GatewayError, Run, Status
from harness.policy import load_policy, parse_policy
from harness.review import MAX_LINE_CHARS
from harness.roles import Role
from test_apply import T, worked
from test_console import FakeBus, FakeGateway, FakeLog
from test_draft import A
from test_gateway import ShellProbe, c2_command, ctx, delete, make, outside, policy_data, write, ws
from test_review import HASH, Bus, change, reviewed, typed
from test_team_policy import POLICY, TEAM

# Bước 4C: chủ dự án thấy ai đã chạy test, test nào bị sửa, và Verifier đã đạt trên đúng bản này chưa.

TESTS_CHANGED = "warning: {} test file(s) changed; read them before trusting a passing run"
NOT_VERIFIED = "warning: the verifier has not passed this version"
BAD = sb.SandboxResult(1, "failed", False, 0.25)
GOOD = sb.SandboxResult(0, "ok", False, 0.25)

def rules(verifier_reads=("workspace/**",)):
    data = policy_data(approval=())
    data["roles"]["verifier"]["fs_read"] = list(verifier_reads)
    data["roles"]["verifier"]["shell_allow"] = [{"program": "pytest", "rest": ["-q"]}]
    return parse_policy(data)

@pytest.fixture
def boxed(make, ws):
    probe = ShellProbe(ws)
    gw = make(policy=rules(), drafts=True, sandbox=probe)
    worked(gw)
    return gw, probe

def run(boxed, role, result=GOOD):
    gw, probe = boxed
    probe.result = result
    assert gw.execute(ctx(role), c2_command("-q")).status is Status.EXECUTED

def verified(gw):
    """Giá trị ở `changes` và ở `apply_changes` ngay sau đó."""
    review = gw.changes("task_1")
    return review.verified, gw.apply_changes("task_1", review.digest, "human").verified

# ---------- Gateway: ai đã chạy, Verifier đã đạt chưa ----------

def test_every_run_names_the_role_that_ran_it(boxed):
    run(boxed, Role.CODER)
    run(boxed, Role.VERIFIER, BAD)
    assert [(r.role, r.exit_code) for r in boxed[0].changes("task_1").runs] == [(Role.CODER, 0), (Role.VERIFIER, 1)]

def test_a_run_that_did_not_finish_names_its_role(boxed):
    gw, probe = boxed
    probe.failure = sb.SandboxError("timeout", "x")
    gw.execute(ctx(Role.VERIFIER), c2_command("-q"))
    assert [(r.role, r.error) for r in gw.changes("task_1").runs] == [(Role.VERIFIER, "timeout")]
    assert verified(gw) == (False, False)

def test_a_passing_verifier_run_counts(boxed):
    run(boxed, Role.VERIFIER)
    assert verified(boxed[0]) == (True, True)

def test_nothing_ran_is_not_verified(boxed):
    assert verified(boxed[0]) == (False, False)

def test_a_passing_coder_run_does_not_count_as_verified(boxed):
    run(boxed, Role.CODER)
    review = boxed[0].changes("task_1")
    done = boxed[0].apply_changes("task_1", review.digest, "human")
    assert (review.verified, done.verified, done.passed) == (False, False, True)

@pytest.mark.parametrize("results, expected", [((GOOD, BAD), False), ((BAD, GOOD), True)])
def test_the_last_verifier_run_decides(boxed, results, expected):
    for result in results:
        run(boxed, Role.VERIFIER, result)
    assert verified(boxed[0]) == (expected, expected)

@pytest.mark.parametrize("verifier, coder, expected", [(BAD, GOOD, False), (GOOD, BAD, True)])
def test_a_later_coder_run_never_changes_what_the_verifier_found(boxed, verifier, coder, expected):
    run(boxed, Role.VERIFIER, verifier)
    run(boxed, Role.CODER, coder)
    assert verified(boxed[0]) == (expected, expected)

@pytest.mark.parametrize("action", [write(A, "later"), write(T, "assert True"), delete(T)])
def test_an_edit_after_the_verifier_ran_removes_the_verdict(boxed, action):
    run(boxed, Role.VERIFIER)
    assert boxed[0].execute(ctx(), action).status is Status.EXECUTED
    assert verified(boxed[0]) == (False, False)

def test_a_verifier_that_cannot_see_every_change_does_not_count(make, ws):
    probe = ShellProbe(ws)
    gw = make(policy=rules(["workspace/tests/**"]), drafts=True, sandbox=probe)
    worked(gw)
    run((gw, probe), Role.VERIFIER)
    assert verified(gw) == (False, False)

def test_apply_reports_the_verdict_at_that_moment_not_at_the_review(boxed):
    run(boxed, Role.CODER)
    digest = boxed[0].changes("task_1").digest
    run(boxed, Role.VERIFIER)
    assert boxed[0].apply_changes("task_1", digest, "human").verified is True

def test_a_verifier_failure_after_the_review_is_not_hidden_by_a_later_coder_pass(boxed):
    run(boxed, Role.VERIFIER)
    review = boxed[0].changes("task_1")
    run(boxed, Role.VERIFIER, BAD)
    run(boxed, Role.CODER)
    done = boxed[0].apply_changes("task_1", review.digest, "human")
    assert (review.verified, done.verified, done.passed) == (True, False, True)

def test_an_unfinished_verifier_run_replaces_an_earlier_pass(boxed):
    gw, probe = boxed
    run(boxed, Role.VERIFIER)
    probe.failure = sb.SandboxError("timeout", "x")
    gw.execute(ctx(Role.VERIFIER), c2_command("-q"))
    assert verified(gw) == (False, False)

def test_a_verifier_run_pushed_out_of_the_memory_no_longer_counts(boxed):
    run(boxed, Role.VERIFIER)
    for _ in range(_MAX_RUNS):
        run(boxed, Role.CODER)
    assert verified(boxed[0]) == (False, False)

def test_what_a_run_saw_cannot_be_edited_through_a_review(boxed):
    run(boxed, Role.VERIFIER)
    run(boxed, Role.VERIFIER, BAD)
    seen = boxed[0].changes("task_1").runs[-1].files
    assert seen[A] and seen[T]
    with pytest.raises(TypeError):
        seen[A] = seen[T]
    with pytest.raises(AttributeError):
        seen.clear()
    assert verified(boxed[0]) == (False, False)

def test_without_a_verifier_in_the_policy_there_is_no_verdict(make, ws):
    probe = ShellProbe(ws)
    gw = make(policy=load_policy(POLICY / "dev-review.yaml"), drafts=True, sandbox=probe)
    assert gw.execute(ctx(), write(A)).status is Status.EXECUTED
    run((gw, probe), Role.CODER)
    assert verified(gw) == (None, None)

def test_the_team_policy_gives_a_verdict(make, ws):
    probe = ShellProbe(ws)
    gw = make(policy=load_policy(TEAM), drafts=True, sandbox=probe)
    assert gw.execute(ctx(), write(A)).status is Status.EXECUTED
    run((gw, probe), Role.VERIFIER)
    assert verified(gw) == (True, True)

# ---------- console: `changes` ----------

OPINION = "note: the verifier's exit=0 is the result of its command, not its opinion; read its report before you apply"

@pytest.mark.parametrize("verdict, noted", [(True, True), (False, False), (None, False)])
def test_a_passing_verifier_command_is_not_presented_as_its_opinion(verdict, noted):
    lines = shown(verdict=verdict)
    assert (OPINION in lines) is noted and lines[-1] == f"to apply: apply task_1 {HASH}"

def item(path, old=b"x\n", new=b"y\n"):
    return change(old, new, path=path), old, new

def shown(paths=("workspace/src/a.py",), runs=(), verdict=None):
    review = reviewed(files=[item(path) for path in paths], runs=runs)
    object.__setattr__(review, "verified", verdict)
    return typed("changes task_1", review=review)[1]

def titles(lines):
    return [line.split("path=")[1] for line in lines if line.startswith("modified ")]

def test_changed_tests_come_first_with_a_warning_above_them():
    lines = shown(["workspace/src/a.py", "workspace/src/z.py", "workspace/tests/b.py", "workspace/tests/c.py"])
    assert titles(lines) == ["workspace/tests/b.py", "workspace/tests/c.py", "workspace/src/a.py", "workspace/src/z.py"]
    assert lines[0] == TESTS_CHANGED.format(2)

@pytest.mark.parametrize("old, new", [(None, b"y\n"), (b"x\n", None)])
def test_a_created_or_deleted_test_is_warned_about(old, new):
    lines = typed("changes task_1", review=reviewed(files=[item("workspace/tests/t.py", old, new)]))[1]
    assert lines[0] == TESTS_CHANGED.format(1)

@pytest.mark.parametrize("new", [b"\xff\xfe", b"y" * (MAX_LINE_CHARS + 1)])
def test_a_test_file_that_cannot_be_shown_is_still_counted_and_first(new):
    lines = typed("changes task_1", review=reviewed(files=[item("workspace/src/a.py"), item("workspace/tests/t.py", b"x\n", new)]))[1]
    assert lines[0] == TESTS_CHANGED.format(1) and titles(lines)[0] == "workspace/tests/t.py"

@pytest.mark.parametrize("path", ["workspace/src/a.py", "workspace/tests_old/a.py"])
def test_files_that_are_not_tests_do_not_warn(path):
    lines = shown([path])
    assert titles(lines) == [path] and not any("test file(s) changed" in line for line in lines)

@pytest.mark.parametrize("path", ["workspace/src/tests/a.py", "workspace/src/test_a.py", "tests/a.py"])
def test_tests_outside_the_usual_folder_warn_too(path):
    # 3.77: harness chạy trong dự án bất kỳ, nên test được nhận ra theo tên chứ không theo `workspace/tests/`.
    assert shown([path])[0] == TESTS_CHANGED.format(1)

@pytest.mark.parametrize("path", ["workspace/Tests/a.py", "WORKSPACE/TESTS/a.py"])
def test_the_test_folder_is_found_in_any_letter_case(path):
    assert shown([path])[0] == TESTS_CHANGED.format(1)

@pytest.mark.parametrize("role", [Role.CODER, Role.VERIFIER])
def test_a_run_line_starts_with_its_role(role):
    lines = shown(runs=[Run(("pytest", "-q"), 0, (), {}, None, role), Run(("pytest",), None, (), {}, "timeout", role)])
    assert f"{role.value} run on this version: exit=0 pytest -q" in lines
    assert f"{role.value} run on this version: failed=timeout pytest" in lines

@pytest.mark.parametrize("verdict, warned", [(False, True), (True, False), (None, False)])
def test_changes_warns_only_when_the_verifier_has_not_passed(verdict, warned):
    lines = shown(runs=[Run(("pytest",), 0, (), {}, None, Role.CODER)], verdict=verdict)
    assert (NOT_VERIFIED in lines) is warned and lines[-1] == f"to apply: apply task_1 {HASH}"

# ---------- console: `apply` cảnh báo, không chặn ----------

@pytest.mark.parametrize("verdict, warned", [(False, True), (True, False), (None, False)])
def test_apply_warns_but_still_applies(verdict, warned):
    bus = Bus()
    bus.result = Applied("cp_0001", 1, True, True, verdict)
    _, lines = typed(f"apply task_1 {HASH}", bus)
    assert lines == ["ok apply task_1 checkpoint=cp_0001 files=1", *([NOT_VERIFIED] if warned else [])]

# ---------- kết quả test bằng lời (3.92) ----------

def result(code):
    return sb.SandboxResult(code, "", False, 0.1)

@pytest.mark.parametrize("code, words", [(0, "tests passed"), (1, "tests FAILED"), (2, "tests FAILED"), (5, "no tests were found")])
def test_the_result_of_the_tester_in_words(boxed, code, words):
    run(boxed, Role.VERIFIER, result(code))
    assert words_of(boxed[0].last_check("task_1")) == words

@pytest.mark.parametrize("codes, words", [((0, 1), "tests FAILED"), ((1, 0), "tests passed")])
def test_the_words_are_about_the_last_run(boxed, codes, words):
    for code in codes:
        run(boxed, Role.VERIFIER, result(code))
    assert words_of(boxed[0].last_check("task_1")) == words

def test_a_run_that_did_not_finish_and_no_run_are_different(boxed):
    gw, probe = boxed
    assert words_of(gw.last_check("task_1")) == "tests have not run"
    run(boxed, Role.CODER)
    assert words_of(gw.last_check("task_1")) == "tests have not run"
    probe.failure = sb.SandboxError("timeout", "x")
    gw.execute(ctx(Role.VERIFIER), c2_command("-q"))
    assert words_of(gw.last_check("task_1")) == "tests could not run"

def test_a_result_for_an_older_version_does_not_count(boxed):
    run(boxed, Role.VERIFIER)
    boxed[0].execute(ctx(), write(A, "later"))
    assert words_of(boxed[0].last_check("task_1")) == "tests have not run"

def test_looking_at_the_result_is_not_looking_at_the_changes(boxed):
    run(boxed, Role.VERIFIER)
    boxed[0].last_check("task_1")
    with pytest.raises(GatewayError) as caught:
        boxed[0].apply_changes("task_1", "a" * 64, "human")
    assert caught.value.code == "not_reviewed"

def test_without_a_tester_in_the_policy_there_is_nothing_to_say(make, ws):
    data = policy_data(approval=())
    del data["roles"]["verifier"]
    gw = make(policy=parse_policy(data), drafts=True, sandbox=ShellProbe(ws))
    worked(gw)
    assert words_of(gw.last_check("task_1")) is None

@pytest.mark.parametrize("code, line", [(0, "tests passed on this version"), (1, "warning: tests FAILED on this version"), (5, "warning: no tests were found on this version")])
def test_changes_say_how_the_tests_went(code, line):
    ran = Run(("pytest", "-q"), code, (), {}, None, Role.VERIFIER)
    _, lines = typed("changes task_1", review=dataclasses.replace(reviewed(runs=[ran]), verified=code == 0))
    assert line in lines

def test_changes_of_a_pair_say_nothing_about_a_tester():
    _, lines = typed("changes task_1", review=reviewed())
    assert not any("tests " in line for line in lines)

@pytest.mark.parametrize("found, line", [((Run((), 0, (), {}, None, Role.VERIFIER),), "tests passed on this version"), ((), "warning: tests have not run on this version")])
def test_a_finished_task_says_how_the_tests_went(found, line):
    out, gateway = io.StringIO(), FakeGateway()
    gateway.unapplied, gateway.last_check = lambda: [("task_1", "d")], lambda task: found
    Console(FakeBus(), gateway, FakeLog(), out)._report("task_1", "lead_1", "done", 0)
    assert line in out.getvalue().splitlines()

def test_a_result_that_cannot_be_read_does_not_hide_the_report():
    out, gateway = io.StringIO(), FakeGateway()
    def broken(task):
        raise GatewayError("source_changed", "x")
    gateway.unapplied, gateway.last_check = lambda: [("task_1", "d")], broken
    Console(FakeBus(), gateway, FakeLog(), out)._report("task_1", "lead_1", "done", 0)
    assert "next: changes task_1" in out.getvalue() and "tests" not in out.getvalue()

# ---------- chỉ chạy một phần test (3.108) ----------

def outcome(make, ws, command, rest=("-q", "workspace/tests", "workspace/tests/**"), args=()):
    data = policy_data(approval=())
    data["roles"]["verifier"].update(fs_read=["workspace/**"], shell_allow=[{"program": "pytest", "args": list(args), "rest": list(rest)}])
    gw = make(policy=parse_policy(data), drafts=True, sandbox=ShellProbe(ws))
    worked(gw)
    gw._sandbox.result = GOOD
    assert gw.execute(ctx(Role.VERIFIER), c2_command(*command)).status is Status.EXECUTED
    return words_of(gw.last_check("task_1"))

@pytest.mark.parametrize("command", [(), ("-q",)])
def test_a_run_of_every_test_is_just_passed(make, ws, command):
    assert outcome(make, ws, command) == "tests passed"

@pytest.mark.parametrize("command, shown", [
    # `pytest` không đối số còn tìm cả test nằm cạnh mã, nên chạy cả thư mục test vẫn là một phần.
    (("-q", "workspace/tests"), "workspace/tests"),
    (("-q", "workspace/tests/t.py"), "workspace/tests/t.py"),
    (("workspace/tests/t.py::test_a",), "workspace/tests/t.py::test_a"),
    (("workspace/tests/a.py", "-q", "workspace/tests/b.py", "workspace/tests/c.py"), "workspace/tests/a.py and 2 more"),
])
def test_a_run_of_some_tests_says_which(make, ws, command, shown):
    assert outcome(make, ws, command) == f"tests passed (only {shown})"

def test_the_fixed_words_of_a_command_choose_nothing(make, ws):
    assert outcome(make, ws, ("test",), (), ("test",)) == "tests passed"

def test_a_part_that_passed_is_a_warning_and_its_name_is_cleaned():
    ran = Run(("pytest", "x"), 0, (), {}, None, Role.VERIFIER, ("tests/\x1b[2J" + "x" * 500,))
    _, lines = typed("changes task_1", review=dataclasses.replace(reviewed(runs=[ran]), verified=True))
    line, = [line for line in lines if line.startswith("warning: tests passed (only tests/")]
    assert line.endswith(" on this version") and "\x1b" not in line and len(line) < 200

@pytest.mark.parametrize("code, words", [(1, "tests FAILED"), (5, "no tests were found")])
def test_other_results_need_no_part(code, words):
    assert words_of([Run(("pytest", "x"), code, (), {}, None, Role.VERIFIER, ("x",))]) == words
