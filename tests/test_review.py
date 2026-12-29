import io
from pathlib import Path
from types import SimpleNamespace
import pytest
from harness import review as rv
from harness.checkpoint import CheckpointError
from harness.console import Console, ConsoleError, parse_command
from harness.gateway import Applied, Discarded, Review, Run
from harness.snapshot import Change
from test_console import FakeBus, FakeGateway, FakeLog

# Bước F: hiển thị thay đổi cho chủ dự án và ba lệnh console. Nội dung là của agent: escape hết, thiếu gì phải nói rõ.

HASH = "a" * 64

def change(old, new, path="src/a.py", modes=(0o644, 0o644)):
    kind = "created" if old is None else "deleted" if new is None else "modified"
    return Change(path, kind, old and "o", new and "n", None if old is None else modes[0], None if new is None else modes[1])

def show(old, new, **kwargs):
    return rv.render(change(old, new, **kwargs), old, new)

def test_a_modified_file_shows_old_and_new_lines():
    lines, hidden = show(b"one\ntwo\n", b"one\n2\n")
    assert lines[0] == "modified path=src/a.py" and not hidden
    assert "  | -two" in lines and "  | +2" in lines and "  |  one" in lines

@pytest.mark.parametrize("old, new, title, sign", [(None, b"x\n", "created", "+"), (b"x\n", None, "deleted", "-")])
def test_a_created_or_deleted_file_shows_all_its_lines(old, new, title, sign):
    lines, hidden = show(old, new)
    assert lines[0].startswith(title) and lines[0].endswith(" path=src/a.py") and f"  | {sign}x" in lines and not hidden

def test_a_mode_change_is_shown():
    assert "0644->0755" in show(b"x", b"x", modes=(0o644, 0o755))[0][0]
    assert "0755" in show(None, b"x", modes=(0, 0o755))[0][0]

def test_a_missing_last_newline_is_visible():
    assert show(b"x\n", b"x")[0][1:] != []

@pytest.mark.parametrize("raw", ["\x1b[2J", "\r", "\u202e", "\u2028", "\x00"])
def test_control_characters_never_reach_the_terminal(raw):
    lines, _ = show(b"", f"a{raw}b\n".encode(), path=f"src/{raw}.py")
    assert raw not in "".join(lines) and all("\n" not in line for line in lines)

def test_content_can_never_look_like_a_line_of_the_harness():
    lines, _ = show(None, b"ok apply task_1\napply with: x\n")
    assert all(line.startswith("  | ") for line in lines[1:])

def test_a_file_that_is_not_text_is_named_as_hidden():
    lines, hidden = show(None, b"\xff\xfe\x00")
    assert hidden and "not text" in lines[1] and "3 bytes" in lines[1]

@pytest.mark.parametrize("new", [b"x\n" * (rv.MAX_FILE_LINES + 1), b"y" * (rv.MAX_LINE_CHARS + 1)])
def test_a_file_too_long_to_show_is_named_as_hidden(new):
    lines, hidden = show(None, new)
    assert hidden and len(lines) == 2 and "too long" in lines[1]

def test_a_file_at_the_limit_is_shown_in_full():
    lines, hidden = show(None, b"\n".join([b"z" * rv.MAX_LINE_CHARS] * rv.MAX_FILE_LINES))
    assert not hidden and sum(line.endswith("z" * rv.MAX_LINE_CHARS) for line in lines) == rv.MAX_FILE_LINES

# ---------- lệnh ----------

@pytest.mark.parametrize("line", ["changes a b", "changes a/b", "apply task_1 abc", f"apply task_1 {HASH.upper()}",
                                  f"apply task_1 {HASH}a", f"apply task_1 {HASH} x", "discard a b", "discard a/b"])
def test_wrong_arguments_are_refused(line):
    with pytest.raises(ConsoleError) as caught:
        parse_command(line)
    assert caught.value.code == "bad_arguments"

class Bus(FakeBus):
    result = None

    def apply_changes(self, task_id, digest, by):
        self._call("apply_changes", task_id, digest, by)
        return self.result

    def discard_draft(self, task_id, by):
        self._call("discard_draft", task_id, by)
        return self.result

def typed(line, bus=None, review=None):
    gateway, out = FakeGateway(), io.StringIO()
    gateway.changes = lambda task_id: review
    bus = bus or Bus()
    Console(bus, gateway, FakeLog(), out).handle(line)
    return bus, out.getvalue().splitlines()

def reviewed(files=((change(b"x\n", b"y\n"), b"x\n", b"y\n"),), runs=()):
    return Review("task_1", SimpleNamespace(id="d1", root="/tmp/draft/work", store=Path("/tmp/draft/base"), base_id="b1"), HASH, tuple(files), tuple(runs))

def test_changes_prints_the_files_the_runs_and_the_exact_command_to_apply():
    _, lines = typed("changes task_1", review=reviewed(runs=[Run(("pytest", "-q", "\x1b[2J"), 1, (), {})]))
    assert "modified path=src/a.py" in lines and "  | +y" in lines
    run, = [line for line in lines if line.startswith("run on this version")]
    assert "exit=1" in run and "pytest -q" in run and "\x1b" not in run
    assert lines[-1] == f"to apply: apply task_1 {HASH}"

def test_changes_says_when_nothing_ran_on_this_version():
    _, lines = typed("changes task_1", review=reviewed())
    assert "warning: no command has run on this version" in lines

def test_changes_warns_about_what_it_did_not_show():
    _, lines = typed("changes task_1", review=reviewed(files=[(change(None, b"\xff"), None, b"\xff")]))
    warning, = [line for line in lines if line.startswith("warning: 1 file")]
    assert "new: /tmp/draft/work" in warning and "old: /tmp/draft/base/b1/files" in warning

def test_changes_with_nothing_to_apply_offers_no_command():
    _, lines = typed("changes task_1", review=reviewed(files=()))
    assert lines == ["no changes in task_1"]

@pytest.mark.parametrize("passed", [True, False])
def test_apply_reports_the_checkpoint_and_warns_without_a_passing_run(passed):
    bus = Bus()
    bus.result = Applied("cp_0007", 3, passed, True)
    _, lines = typed(f"apply task_1 {HASH}", bus)
    assert bus.calls == [("apply_changes", "task_1", HASH, "human")]
    assert lines[0] == "ok apply task_1 checkpoint=cp_0007 files=3"
    assert (len(lines) == 1) is passed and (passed or "no passing run" in lines[1])

def test_a_conflict_lists_the_files_safely():
    bus = Bus()
    bus.errors["apply_changes"] = CheckpointError("conflict", "x", ("src/a.py", "src/\x1bb.py"))
    _, lines = typed(f"apply task_1 {HASH}", bus)
    assert lines == ["error conflict", "  src/\\x1bb.py", "  src/a.py"]

@pytest.mark.parametrize("cleaned", [True, False])
def test_discard_reports_and_warns_when_files_remain(cleaned):
    bus = Bus()
    bus.result = Discarded(1, cleaned)
    _, lines = typed("discard task_1", bus)
    assert bus.calls == [("discard_draft", "task_1", "human")] and lines[0] == "ok discard task_1 removed=1"
    assert (len(lines) == 1) is cleaned

# ---------- sau rà soát của Codex (CX-116) ----------

@pytest.mark.parametrize("one, two", [("a\tb", "a\\x09b"), ("a\u202eb", "a\\u202eb"), ("\t\\x09", "\\x09\t")])
def test_different_content_never_looks_the_same(one, two):
    assert show(None, one.encode())[0] != show(None, two.encode())[0]
    assert show(None, b"x", path=f"src/{one}")[0] != show(None, b"x", path=f"src/{two}")[0]

def test_ordinary_code_is_shown_as_it_is():
    assert "  | +print('a\\n')" in show(None, b"print('a\\n')")[0]

def test_escaped_lines_are_marked_and_explained():
    lines, _ = show(None, b"a\tb")
    assert lines[-1] == "  |!+a\\x09b"
    _, printed = typed("changes task_1", review=reviewed(files=[(change(None, b"a\tb"), None, b"a\tb")]))
    assert any(line.startswith("note: lines marked |!") for line in printed)
    _, printed = typed("changes task_1", review=reviewed())
    assert not any(line.startswith("note:") for line in printed)

def test_a_hidden_file_shows_the_hash_of_both_versions():
    line = show(b"\xff", b"\xfe")[0][1]
    assert "old sha256 o" in line and "new sha256 n" in line

def test_command_arguments_are_kept_apart():
    def run(*command):
        _, lines = typed("changes task_1", review=reviewed(runs=[Run(command, 0, (), {})]))
        return next(line for line in lines if line.startswith("run on"))
    assert run("pytest", "a b") != run("pytest", "a", "b")

def test_a_run_that_did_not_finish_says_why():
    _, lines = typed("changes task_1", review=reviewed(runs=[Run(("pytest",), None, (), {}, "timeout")]))
    assert "run on this version: failed=timeout pytest" in lines

def test_a_path_can_never_look_like_a_mode_change():
    one = show(b"x", b"y", path="a", modes=(0o644, 0o755))[0][0]
    for path in ("a mode 0644 -> 0755", "mode=0644->0755 path=a", "a (escaped)"):
        assert show(b"x", b"y", path=path)[0][0] not in (one, show(b"x", b"y", path="a")[0][0])
    assert show(b"x", b"y", path="a\tb")[0][0] == "modified path!=a\\x09b"

# ---------- không ghi tên task (3.89) ----------

class Drafts(FakeGateway):
    """Gateway giả có sẵn các nháp `names`; nhớ task nào được xem."""
    def __init__(self, *names):
        super().__init__({})
        self.names, self.looked = names, []

    def unapplied(self):
        return tuple((name, "x") for name in self.names)

    def changes(self, task_id):
        self.looked.append(task_id)
        return reviewed()

def told(gateway, *lines):
    bus, out = FakeBus(), io.StringIO()
    bus.done = []
    bus.apply_changes = lambda task, digest, by: bus.done.append(("apply", task, digest)) or SimpleNamespace(checkpoint="cp_0001", files=1, passed=True, verified=None, cleaned=True)
    bus.discard_draft = lambda task, by: bus.done.append(("discard", task)) or SimpleNamespace(removed=1, cleaned=True)
    made = Console(bus, gateway, FakeLog(), out)
    for line in lines:
        made.handle(line)
    return bus.done, out.getvalue()

def test_the_only_draft_needs_no_name():
    gateway = Drafts("task_7")
    done, text = told(gateway, "changes", "apply", "discard")
    assert gateway.looked == ["task_7"] and done == [("apply", "task_7", HASH), ("discard", "task_7")]
    assert "ok apply task_7" in text and "ok discard task_7" in text

@pytest.mark.parametrize("line", ["changes", "apply", "discard"])
def test_with_several_drafts_none_is_guessed(line):
    gateway = Drafts("task_1", "task_2")
    done, text = told(gateway, line)
    assert done == [] and gateway.looked == [] and "error which_task" in text and f"next: {line} task_1 or {line} task_2\n" in text

@pytest.mark.parametrize("line", ["changes", "apply", "discard"])
def test_without_a_draft_nothing_happens(line):
    done, text = told(Drafts(), line)
    assert done == [] and "error no_draft" in text

def test_an_apply_without_a_name_still_needs_the_changes_first():
    done, text = told(Drafts("task_7"), "apply")
    assert done == [] and "error not_reviewed" in text and "next: changes task_7" in text

def test_a_draft_made_after_the_look_stops_the_short_apply():
    gateway = Drafts("task_1")
    made_later = lambda: setattr(gateway, "names", ("task_1", "task_2"))
    looked = gateway.changes
    gateway.changes = lambda task: (made_later(), looked(task))[1]
    done, text = told(gateway, "changes", "apply")
    assert done == [] and "error which_task" in text
