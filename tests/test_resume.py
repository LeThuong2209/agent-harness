import json
import os
import re
import shutil
import time
from dataclasses import replace
import pytest
import yaml
from harness import draft as draft_module
from harness import gateway as gateway_module
from harness import snapshot as snap
from harness.__main__ import USAGE, _parse_run
from harness.auditlog import AuditLogError
from harness.bus import Bus, BusError
from harness.gateway import GatewayError, Status
from harness.mock import MockAgent
from harness.normalize import path_matches
from harness.roles import Role
from test_apply import B, code_of, data, worked
from test_cli_draft import FILE, SCENARIO, env, types, wait_for_changes
from test_cli_run import POLICY, Session, args_for, run_cli
from test_draft import A, NEW, content, policy
from test_gateway import FlakyLog, ctx, delete, make, outside, read, write, ws

# 3.71: `--resume` nhận lại bản nháp của phiên đã kết thúc. Không gửi lại đề bài; agent không nhớ gì.

DEEP = "workspace/src/new/deep/x.py"

def left(make, task="task_1", actions=None):
    """Bản nháp do một phiên đã kết thúc để lại."""
    old = make(policy=policy(), drafts=True)
    if actions is None:
        worked(old, task)
    for action in actions or ():
        assert old.execute(ctx(task=task), action).status is Status.EXECUTED
    draft = old.draft(task)
    old.close()
    return draft

@pytest.fixture
def new(make):
    return make(policy=policy(), drafts=True)

# ---------- Gateway: nhận lại ----------

def test_a_resumed_draft_shows_the_same_changes_and_can_be_applied(make, ws):
    old = make(policy=policy(), drafts=True)
    worked(old)
    digest = old.changes("task_1").digest
    old.close()
    gw = make(policy=policy(), drafts=True)
    gw.resume_draft("task_1", None, "human")
    review = gw.changes("task_1")
    assert review.digest == digest and [c.path for c, _, _ in review.files] == [A, B, NEW]
    done = gw.apply_changes("task_1", digest, "human")
    now = content(ws)
    assert (done.files, done.cleaned) == (3, True) and now[A][0] == b"new" and B not in now
    assert not old.draft("task_1").root.exists()

def test_the_agent_goes_on_in_the_same_draft(make, new, ws):
    draft = left(make)
    before = content(ws)
    new.resume_draft("task_1", None, "human")
    assert "new" in str(new.execute(ctx(), read(A)).data)
    assert new.execute(ctx(), write(A, "newer")).status is Status.EXECUTED
    assert (draft.root / A).read_text() == "newer" and content(ws) == before and new.draft("task_1").id == draft.id

def test_looking_is_needed_again_before_applying(make):
    old = make(policy=policy(), drafts=True)
    worked(old)
    digest = old.changes("task_1").digest
    old.close()
    gw = make(policy=policy(), drafts=True)
    gw.resume_draft("task_1", None, "human")
    assert code_of(gw.apply_changes, "task_1", digest, "human") == "not_reviewed"

def test_new_folders_of_the_earlier_session_are_shown_and_made(make, new, ws):
    left(make, actions=[write(DEEP)])
    new.resume_draft("task_1", None, "human")
    review = new.changes("task_1")
    assert review.folders == ("workspace/src/new", "workspace/src/new/deep")
    new.apply_changes("task_1", review.digest, "human")
    assert (ws / DEEP).read_text() == "new"

def test_a_folder_of_the_original_files_is_not_called_new(make, new, ws):
    left(make)
    shutil.rmtree(ws / "workspace/src")
    new.resume_draft("task_1", None, "human")
    review = new.changes("task_1")
    assert review.folders == ()
    assert code_of(new.apply_changes, "task_1", review.digest, "human") != "ok" and not (ws / "workspace/src").exists()

def test_a_file_changed_since_then_is_not_overwritten(make, new, ws):
    left(make)
    (ws / A).write_text("the owner's own edit")
    new.resume_draft("task_1", None, "human")
    with pytest.raises(ValueError):
        new.apply_changes("task_1", new.changes("task_1").digest, "human")
    assert (ws / A).read_text() == "the owner's own edit"

def test_a_resumed_draft_with_changes_counts_as_not_applied(make, new):
    left(make)
    new.resume_draft("task_1", None, "human")
    assert [name for name, _ in new.unapplied()] == ["task_1"]

def test_a_resumed_draft_without_changes_does_not(make, new):
    left(make, actions=[read(A)])
    new.resume_draft("task_1", None, "human")
    assert new.unapplied() == ()

def test_a_resumed_draft_can_be_discarded(make, new):
    draft = left(make)
    new.resume_draft("task_1", None, "human")
    assert new.discard("task_1", "human").removed == 1 and not draft.root.exists()

def test_the_log_says_what_was_resumed(make, new, events):
    draft = left(make)
    new.resume_draft("task_1", None, "human")
    assert data(events, "draft_resumed") == [{"task_id": "task_1", "draft": draft.id, "base": draft.base_id, "files": 3, "by": "human"}]

def test_nothing_is_resumed_when_it_cannot_be_logged(make, log):
    left(make)
    flaky = FlakyLog(log)
    flaky.fail_types.add("draft_resumed")
    gw = make(policy=policy(), drafts=True, audit=flaky)
    with pytest.raises((AuditLogError, GatewayError, OSError)):
        gw.resume_draft("task_1", None, "human")
    assert gw.draft("task_1") is None
    make(policy=policy(), drafts=True).resume_draft("task_1", None, "human")

# ---------- Gateway: khóa ----------

def test_two_sessions_cannot_hold_the_same_draft(make, new):
    left(make)
    new.resume_draft("task_1", None, "human")
    other = make(policy=policy(), drafts=True)
    assert code_of(other.resume_draft, "task_1", None, "human") == "draft_busy"
    assert other.leftovers().drafts == ()
    new.close()
    other.resume_draft("task_1", None, "human")

def test_the_draft_of_a_running_session_is_refused(make, new):
    running = make(policy=policy(), drafts=True)
    worked(running)
    assert code_of(new.resume_draft, "task_1", None, "human") == "draft_busy" and new.draft("task_1") is None

def test_a_refused_draft_is_free_again(make, new):
    draft = left(make)
    shutil.rmtree(draft.root)
    assert code_of(new.resume_draft, "task_1", None, "human") == "draft_broken"
    assert new.leftovers().drafts == ("task_1",) and new.discard("task_1", "human").removed == 1

def test_another_task_of_a_running_session_is_not_in_the_way(make, new):
    running = make(policy=policy(), drafts=True)
    worked(running, "task_2")
    assert code_of(new.resume_draft, "task_1", None, "human") == "no_draft"

def test_asking_for_a_missing_draft_locks_nothing(make, new):
    left(make)
    assert code_of(new.resume_draft, "task_9", None, "human") == "no_draft"
    new.resume_draft("task_1", None, "human")

def test_one_session_resumes_one_draft(make, new):
    left(make)
    left(make, "task_2")
    new.resume_draft("task_1", None, "human")
    assert code_of(new.resume_draft, "task_2", None, "human") == "bad_state" and new.draft("task_2") is None

# ---------- Gateway: chọn bản nháp ----------

def test_no_draft_of_that_name(make, new):
    left(make)
    assert code_of(new.resume_draft, "task_9", None, "human") == "no_draft"

def test_several_drafts_are_never_guessed(make, new):
    first, second = left(make), left(make, actions=[write(NEW)])
    assert code_of(new.resume_draft, "task_1", None, "human") == "many_drafts" and new.draft("task_1") is None
    found = {item.id: item for item in new.old_drafts("task_1")}
    assert {name: item.files for name, item in found.items()} == {first.id: 3, second.id: 1}
    assert all(abs(item.started - time.time()) < 60 for item in found.values())
    new.resume_draft("task_1", second.id, "human")
    assert new.draft("task_1").id == second.id and new.leftovers().drafts == ("task_1",)

def empty(make):
    return left(make, actions=[read(A)])

@pytest.mark.parametrize("order", [(0, 1, 0), (1, 0), (0, 1)])
def test_the_only_draft_with_changes_is_taken_and_the_empty_ones_are_counted(make, new, order):
    drafts = [left(make) if changed else empty(make) for changed in order]
    done = new.resume_draft("task_1", None, "human")
    assert new.draft("task_1").id == drafts[order.index(1)].id and (done.files, done.skipped) == (3, len(order) - 1)
    assert all(draft.root.exists() for draft in drafts)

def test_two_drafts_with_changes_are_a_choice_even_next_to_empty_ones(make, new):
    for one in (left, empty, left):
        one(make)
    assert code_of(new.resume_draft, "task_1", None, "human") == "many_drafts"

def test_a_draft_that_cannot_be_read_is_never_skipped(make, new):
    left(make)
    shutil.rmtree(left(make).root)
    assert code_of(new.resume_draft, "task_1", None, "human") == "many_drafts"

def test_only_empty_drafts_are_a_choice(make, new):
    empty(make)
    empty(make)
    assert code_of(new.resume_draft, "task_1", None, "human") == "many_drafts"

def test_an_empty_draft_can_still_be_named(make, new):
    left(make)
    draft = empty(make)
    done = new.resume_draft("task_1", draft.id, "human")
    assert new.draft("task_1").id == draft.id and (done.files, done.skipped) == (0, 0)

def test_the_chosen_draft_must_belong_to_the_task(make, new):
    left(make)
    other = left(make, "task_2")
    assert code_of(new.resume_draft, "task_1", other.id, "human") == "no_draft"

def test_a_broken_draft_is_listed_without_a_count(make, new):
    draft = left(make)
    shutil.rmtree(draft.root)
    item, = new.old_drafts("task_1")
    assert (item.id, item.files) == (draft.id, None)

def test_drafts_are_listed_from_old_to_new(make, new):
    drafts = sorted((left(make) for _ in range(4)), key=lambda draft: draft.id, reverse=True)
    for age, draft in enumerate(drafts):
        os.utime(draft.root.parent / "task", (1000 + age, 1000 + age))
    assert [(item.id, item.started) for item in new.old_drafts("task_1")] == [(draft.id, 1000 + age) for age, draft in enumerate(drafts)]

def test_listing_takes_nothing(make, new):
    left(make)
    new.old_drafts("task_1")
    new.resume_draft("task_1", None, "human")

# ---------- Gateway: từ chối ----------

def test_a_changed_original_is_refused(make, new):
    draft = left(make)
    stored = draft.store / draft.base_id / "files" / A
    os.chmod(stored.parent, 0o700)
    os.chmod(stored, 0o600)
    stored.write_text("planted")
    assert code_of(new.resume_draft, "task_1", None, "human") == "draft_broken" and new.draft("task_1") is None

def test_a_change_outside_the_write_zones_is_refused(make, new):
    draft = left(make)
    (draft.root / "workspace/other.txt").write_text("planted")
    assert code_of(new.resume_draft, "task_1", None, "human") == "unsafe_path" and new.draft("task_1") is None

def test_a_link_instead_of_the_work_folder_is_refused(make, new, outside):
    draft = left(make)
    shutil.rmtree(draft.root)
    draft.root.symlink_to(outside)
    assert code_of(new.resume_draft, "task_1", None, "human") in ("no_draft", "draft_broken")

def test_a_draft_swapped_after_it_was_listed_is_refused(make, new, monkeypatch):
    draft = left(make)
    real = draft_module.list_old
    def swapped(root_fd):
        found = real(root_fd)
        folder = draft.root.parent
        folder.rename(folder.with_name("0" * 16))
        shutil.copytree(folder.with_name("0" * 16), folder, symlinks=True)
        return found
    monkeypatch.setattr("harness.gateway.list_old", swapped)
    assert code_of(new.resume_draft, "task_1", None, "human") == "draft_broken"

def test_a_draft_renamed_to_another_task_after_it_was_listed_is_refused(make, new, monkeypatch):
    draft = left(make)
    real = draft_module.list_old
    def renamed(root_fd):
        found = real(root_fd)
        (draft.root.parent / "task").write_text("task_2")
        return found
    monkeypatch.setattr("harness.gateway.list_old", renamed)
    assert code_of(new.resume_draft, "task_1", None, "human") == "draft_broken"

def changed_policy(zone=None, forbidden=None):
    """Policy của phiên mới: Coder có thêm vùng `zone`, hoặc danh sách cấm khác."""
    base = policy()
    coder = base.roles[Role.CODER]
    if zone is not None:
        base = replace(base, roles={**base.roles, Role.CODER: replace(coder, fs_read=(*coder.fs_read, zone), fs_write=(*coder.fs_write, zone))})
    return base if forbidden is None else replace(base, forbidden_paths=forbidden(base.forbidden_paths))

@pytest.mark.parametrize("wider", [{"zone": "extra/**"}, {"forbidden": lambda paths: paths[1:]}])
def test_a_draft_older_than_a_wider_policy_is_refused(make, new, wider):
    left(make)
    gw = make(policy=changed_policy(**wider), drafts=True)
    assert code_of(gw.resume_draft, "task_1", None, "human") == "draft_scope" and gw.draft("task_1") is None
    # Khóa đã nhả: đổi lại policy cũ thì mở được, không mất gì.
    assert new.resume_draft("task_1", None, "human").files == 3

def test_a_refusal_for_the_scope_is_not_logged_as_resumed(make, events):
    left(make)
    code_of(make(policy=changed_policy("extra/**"), drafts=True).resume_draft, "task_1", None, "human")
    assert data(events, "draft_resumed") == []

def test_a_draft_older_than_a_stricter_policy_is_still_taken(make):
    left(make)
    gw = make(policy=changed_policy(forbidden=lambda paths: (*paths, "extra/**")), drafts=True)
    assert gw.resume_draft("task_1", None, "human").files == 3

PRIVATE = "workspace/src/private/a.py"

def rule_before_3_86(patterns, path):
    return path_matches(path, patterns, case_sensitive=False) or path_matches(path + "/_", patterns, case_sensitive=False)

@pytest.fixture
def left_by_an_older_version(make, ws, monkeypatch):
    """Bản nháp do bản harness trước 3.86 để lại, khi `private/` chưa chặn gì. Trả về Gateway của phiên mới, cùng policy."""
    def build(*actions, original=True, zone="workspace/src/private/"):
        (ws / PRIVATE).parent.mkdir()
        if original:
            (ws / PRIVATE).write_text("original")
        same = changed_policy(forbidden=lambda paths: (*paths, zone))
        with monkeypatch.context() as patch:
            for module in (draft_module, gateway_module, snap):
                patch.setattr(module, "in_zone", rule_before_3_86)
            patch.setattr("harness.policy_engine.in_zone", rule_before_3_86)
            old = make(policy=same, drafts=True)
            for action in (write(A, "new"), *actions):
                assert old.execute(ctx(), action).status is Status.EXECUTED
            old.close()
        return make(policy=same, drafts=True)
    return build

@pytest.mark.parametrize("actions, original", [
    ((), True), ((write(PRIVATE, "changed"),), True), ((delete(PRIVATE),), True), ((write(PRIVATE, "added"),), False),
])
def test_an_older_draft_with_files_in_a_forbidden_folder_is_refused(left_by_an_older_version, ws, actions, original):
    gw = left_by_an_older_version(*actions, original=original)
    assert code_of(gw.resume_draft, "task_1", None, "human") == "draft_scope" and gw.draft("task_1") is None
    # Không xóa gì của ai: bản nháp và tệp gốc còn nguyên.
    assert len(gw.old_drafts("task_1")) == 1 and (ws / PRIVATE).exists() is original

def test_an_older_draft_without_such_files_is_still_taken(left_by_an_older_version):
    gw = left_by_an_older_version(original=False)
    assert gw.resume_draft("task_1", None, "human").files == 1

def test_an_older_draft_that_left_the_folder_out_is_still_taken(left_by_an_older_version):
    gw = left_by_an_older_version(zone="workspace/src/private")
    assert gw.resume_draft("task_1", None, "human").files == 1

def test_an_older_draft_that_cannot_be_taken_over_is_never_called_empty(left_by_an_older_version, make):
    # Đếm theo diff thì bản này là 0 tệp: nó bị bỏ qua như bản trống, và chủ dự án có thể xóa nhầm.
    new = left_by_an_older_version(write(PRIVATE, "only here"), delete(A), write(A, "original a"), original=False)
    other = make(policy=changed_policy(forbidden=lambda paths: (*paths, "workspace/src/private/")), drafts=True)
    other.execute(ctx(), write(A, "new"))
    other.close()
    assert sorted((item.files is None, item.files) for item in new.old_drafts("task_1")) == [(False, 1), (True, None)]
    assert code_of(new.resume_draft, "task_1", None, "human") == "many_drafts"

def test_a_draft_older_than_a_wider_policy_has_no_count(make):
    left(make)
    assert [item.files for item in make(policy=changed_policy("extra/**"), drafts=True).old_drafts("task_1")] == [None]

def test_a_draft_folder_that_cannot_be_looked_through_is_broken(make, new, monkeypatch):
    left(make)
    def walk(top, onerror=None, **kwargs):
        onerror(PermissionError(13, "denied"))
        return iter(())
    monkeypatch.setattr(gateway_module.os, "walk", walk)
    assert code_of(new.resume_draft, "task_1", None, "human") == "draft_broken"

def test_draft_mode_is_needed(make):
    left(make)
    assert code_of(make(policy=policy()).resume_draft, "task_1", None, "human") == "bad_state"

def test_a_task_that_already_has_a_draft_is_refused(make, new):
    left(make)
    worked(new)
    assert code_of(new.resume_draft, "task_1", None, "human") == "bad_state"

@pytest.mark.parametrize("by", ["", None, 5])
def test_someone_must_be_named(make, new, by):
    left(make)
    assert code_of(new.resume_draft, "task_1", None, by) == code_of(new.discard, "task_1", by)

# ---------- Bus ----------

@pytest.fixture
def bus(make, log, new):
    left(make)
    made = Bus(log, gateway=new)
    made.register("coder_1", Role.CODER, MockAgent([]))
    return made

def test_a_resumed_task_waits_for_the_owner_and_calls_nobody(bus):
    bus.resume_draft("task_1", None, "human")
    assert bus.task_state("task_1") == "awaiting_merge" and bus.pending == 0 and bus.step() == 0 and bus.history == ()
    assert bus.task_calls() == [("task_1", 0, None)]

def test_a_resumed_task_is_always_tainted(bus, alerts):
    bus.resume_draft("task_1", None, "human")
    assert bus._engine_context("coder_1", "task_1").tainted is True and "task_tainted" in [alert["reason"] for alert in alerts()]

def test_a_word_of_the_owner_opens_it_again(bus):
    bus.resume_draft("task_1", None, "human")
    bus.post_human("coder_1", "go on", "task_1")
    assert bus.task_state("task_1") == "running" and bus._engine_context("coder_1", "task_1").tainted is True

def test_applying_closes_the_task(bus, new):
    bus.resume_draft("task_1", None, "human")
    bus.apply_changes("task_1", new.changes("task_1").digest, "human")
    assert bus.task_state("task_1") == "done"

def test_a_refused_resume_leaves_the_bus_as_it_was(bus):
    assert code_of(bus.resume_draft, "task_9", None, "human") == "no_draft"
    with pytest.raises(BusError):
        bus.task_state("task_9")

def test_a_task_that_is_already_known_is_refused(bus):
    bus.post_human("coder_1", "go", "task_1")
    assert code_of(bus.resume_draft, "task_1", None, "human") == "bad_state"

# ---------- dòng lệnh ----------

BASE = ["policy.yaml", "--scenario", "s.yaml"]

@pytest.mark.parametrize("value", ["task_1", "task_1@0123456789abcdef"])
def test_the_flag_takes_a_task_and_maybe_a_draft(value):
    assert _parse_run([*BASE, "--resume", value])[1]["--resume"] == value and "[--resume <task>[@<draft>]]" in USAGE

@pytest.mark.parametrize("extra", [["--resume"], ["--resume", ""], ["--resume", "a b"], ["--resume", "task_1@"], ["--resume", "task_1@xyz"], ["--resume", "@0123456789abcdef"],
                                   ["--resume", "../x"], ["--resume", "x" * 65], ["--resume", "--tui"], ["--resume", "a", "--resume", "b"], ["--resume", "a", "--no-draft"]])
def test_a_wrong_use_shows_the_usage(extra):
    assert _parse_run([*BASE, *extra]) is None

LIMITED = SCENARIO.replace("body: go}", "body: go, max_calls: 5, max_tokens: 700}")
HINT = "note: 1 draft(s) not applied; to go on later, run the same command with --resume <task>"

def first(env):
    """Phiên đầu: agent sửa tệp, chủ dự án thoát mà chưa áp dụng."""
    env["scenario"].write_text(LIMITED, encoding="utf-8")
    run = Session(args_for(env))
    wait_for_changes(run)
    run.send("quit")
    lines = []
    while (line := run.read()) is not None:
        lines.append(line)
    assert run.close() == 0
    return lines

def test_quit_says_how_to_go_on(env):
    assert HINT in first(env)

def test_a_later_session_resumes_and_applies_without_calling_an_agent(env):
    first(env)
    env["log"] = env["tmp"] / "second.log"
    run = Session([*args_for(env), "--resume", "task_1"])
    run.send("usage")
    assert run.wait_for(lambda line: line.startswith("task task_1 calls=")) == "task task_1 calls=0/5"
    assert run.wait_for(lambda line: line.startswith("task task_1 tokens=")) == "task task_1 tokens=0/700"
    digest = wait_for_changes(run)
    run.send(f"apply task_1 {digest}")
    assert run.wait_for(lambda line: line.startswith(("ok apply", "error "))) == "ok apply task_1 checkpoint=cp_0001 files=1"
    run.send("quit")
    run.proc.stdin.close()
    stderr = run.proc.stderr.read()
    assert run.proc.wait(timeout=20) == 0 and (env["workspace"] / FILE).read_text() == "changed"
    assert "note: resumed task_1, 1 file(s) changed; no agent was called" in stderr and "next: changes task_1, or say <agent> task_1 <text>" in stderr
    assert "drafts of earlier sessions" not in stderr
    assert "message" not in types(env) and types(env).count("draft_resumed") == 1

def test_the_start_tells_that_old_drafts_can_go_on(env):
    first(env)
    result = run_cli(*args_for(env), stdin="quit\n")
    assert "note: drafts of earlier sessions: task_1 (1); go on with --resume <task>, or remove with discard <task>" in result.stderr

def test_several_drafts_are_listed_with_what_to_type(env):
    first(env)
    first(env)
    result = run_cli(*args_for(env), "--resume", "task_1", stdin="quit\n")
    found = re.findall(r"^  --resume task_1@([0-9a-f]{16})  \d{4}-\d\d-\d\d \d\d:\d\d  1 file\(s\) changed$", result.stderr, re.M)
    assert result.returncode == 2 and len(set(found)) == 2 and "many_drafts" in result.stderr
    result = run_cli(*args_for(env), "--resume", f"task_1@{found[0]}", stdin="quit\n")
    assert result.returncode == 0 and "note: resumed task_1" in result.stderr

def test_a_wider_policy_is_refused_with_a_way_out(env):
    first(env)
    data = yaml.safe_load(POLICY.read_text(encoding="utf-8"))
    data["roles"]["coder"]["fs_write"].append("extra/**")
    wider = env["tmp"] / "wider.yaml"
    wider.write_text(yaml.safe_dump(data), encoding="utf-8")
    wider.chmod(0o600)
    result = run_cli(*args_for(env, policy=wider), "--resume", "task_1", stdin="quit\n")
    assert result.returncode == 2 and "draft_scope" in result.stderr and "discard task_1" in result.stderr and "copy what you need" in result.stderr
    assert "deletes every earlier draft of task_1" in result.stderr
    assert "note: resumed task_1" in run_cli(*args_for(env), "--resume", "task_1", stdin="quit\n").stderr

def add_empty(env):
    """Thêm một bản nháp trống: agent chỉ đọc."""
    env["scenario"].write_text(LIMITED.replace("action: fs.write", "action: fs.read").replace(", content: changed", ""), encoding="utf-8")
    count = len(list(env["workspace"].glob(".harness/drafts/*/*/work")))
    run = Session(args_for(env))
    deadline = time.monotonic() + 20
    while len(list(env["workspace"].glob(".harness/drafts/*/*/work"))) == count and time.monotonic() < deadline:
        time.sleep(0.05)
    run.send("state task_1")
    run.wait_for(lambda line: line.startswith("ok state"))
    run.send("quit")
    assert run.close() == 0

def test_empty_drafts_are_skipped_and_said(env):
    first(env)
    add_empty(env)
    result = run_cli(*args_for(env), "--resume", "task_1", stdin="quit\n")
    assert result.returncode == 0 and "note: resumed task_1, 1 file(s) changed" in result.stderr
    assert "note: skipped 1 earlier draft(s) of task_1 without changes" in result.stderr

def test_nothing_is_said_when_nothing_was_skipped(env):
    first(env)
    assert "skipped" not in run_cli(*args_for(env), "--resume", "task_1", stdin="quit\n").stderr

def test_empty_drafts_are_not_offered_next_to_real_ones(env):
    first(env)
    add_empty(env)
    first(env)
    result = run_cli(*args_for(env), "--resume", "task_1", stdin="quit\n")
    assert result.returncode == 2 and result.stderr.count("--resume task_1@") == 2 and "0 file(s)" not in result.stderr

def test_a_draft_that_cannot_be_read_is_offered_too(env):
    first(env)
    first(env)
    shutil.rmtree(next(env["workspace"].glob(".harness/drafts/*/*/work")))
    result = run_cli(*args_for(env), "--resume", "task_1", stdin="quit\n")
    assert result.returncode == 2 and result.stderr.count("  1 file(s) changed") == 1 and result.stderr.count("  unreadable") == 1

def test_only_empty_drafts_are_all_offered(env):
    add_empty(env)
    add_empty(env)
    result = run_cli(*args_for(env), "--resume", "task_1", stdin="quit\n")
    assert result.returncode == 2 and result.stderr.count("  0 file(s) changed") == 2

def test_a_missing_draft_stops_the_start(env):
    result = run_cli(*args_for(env), "--resume", "task_1", stdin="quit\n")
    assert result.returncode == 2 and "no_draft" in result.stderr and "Traceback" not in result.stderr
    assert (env["workspace"] / FILE).read_text() == "original"

def test_the_other_tasks_of_the_scenario_are_not_started(env):
    first(env)
    with env["scenario"].open("a", encoding="utf-8") as file:
        file.write("  - {to: coder_1, task_id: task_2, body: go, max_calls: 3}\n")
    result = run_cli(*args_for(env), "--resume", "task_1", stdin="usage\nquit\n")
    assert result.returncode == 0 and "task task_1 calls=0/5" in result.stdout and "task_2" not in result.stdout

def test_a_task_outside_the_scenario_can_be_resumed_without_limits(env):
    first(env)
    env["scenario"].write_text(SCENARIO.split("tasks:")[0] + "tasks: []\n", encoding="utf-8")
    result = run_cli(*args_for(env), "--resume", "task_1", stdin="usage\nquit\n")
    assert result.returncode == 0 and "task task_1 calls=0/-" in result.stdout
