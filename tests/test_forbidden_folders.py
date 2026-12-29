from dataclasses import replace
import pytest
from harness import init, snapshot
from harness.gateway import GatewayError, Status
from harness.normalize import in_zone
from harness.policy_engine import Rule, Verdict, decide
from harness.roles import Role
from harness.schema import AgentAction
from test_apply import code_of
from test_draft import A, policy
from test_gateway import ctx, delete, make, outside, read, write, ws

# 3.86: cấm một thư mục là cấm mọi thứ bên trong, viết kiểu nào cũng vậy; đọc, ghi, chụp bản nháp và diff dùng chung một quy tắc.

FOLDER = "workspace/src/private"
INSIDE = f"{FOLDER}/deep/a.py"
SPELLINGS = [FOLDER, f"{FOLDER}/", f"{FOLDER}/**", f"{FOLDER}/*", f"./{FOLDER}", "workspace//src/private", "workspace/./src/private/", FOLDER.upper(), "**/private", "workspace/*/priv*"]

# ---------- quy tắc ----------

@pytest.mark.parametrize("pattern", SPELLINGS)
@pytest.mark.parametrize("path", [FOLDER, f"{FOLDER}/a.py", INSIDE])
def test_a_forbidden_folder_covers_everything_in_it(pattern, path):
    assert in_zone([pattern], path)

@pytest.mark.parametrize("pattern", SPELLINGS)
@pytest.mark.parametrize("path", ["workspace", "workspace/src", "workspace/src/a.py", "workspace/src/public/a.py", "workspace/src/a/b.py"])
def test_what_is_next_to_it_stays_free(pattern, path):
    assert not in_zone([pattern], path)

@pytest.mark.parametrize("pattern, path, inside", [
    ("**/*.key", "a/b.key", True), ("**/*.key", "a/b.key/c", True), ("**/*.key", "a/keys", False), ("policy/**", "policy", True), ("policy/**", "x/policy", False),
    (".", "a", True), ("./", "a/b", True), ("a/?", "a", True), ("a/?", "a/long.py", True), ("a", "ab", False), ("a/b", "a", False),
])
def test_other_patterns(pattern, path, inside):
    assert in_zone([pattern], path) is inside

def test_any_pattern_is_enough_and_none_is_not():
    assert in_zone(("x", "a"), "a/b") and not in_zone((), "a") and not in_zone([], "a")

# ---------- Policy Engine ----------

def forbid(*patterns):
    base = policy()
    return replace(base, forbidden_paths=(*base.forbidden_paths, *patterns))

@pytest.fixture
def private(ws):
    path = ws / INSIDE
    path.parent.mkdir(parents=True)
    path.write_text("original")
    return path

@pytest.mark.parametrize("pattern", SPELLINGS)
@pytest.mark.parametrize("name, extra", [("fs.read", {}), ("fs.write", {"content": "x"}), ("fs.delete", {})])
def test_the_engine_denies_what_is_inside(ws, private, pattern, name, extra):
    decision = decide(forbid(pattern), ws, ctx(), AgentAction(action=name, args={"path": INSIDE, **extra}))
    assert (decision.verdict, decision.rule) == (Verdict.DENY, Rule.FORBIDDEN_ZONE)

# ---------- Gateway ----------

@pytest.mark.parametrize("drafts", [True, False])
@pytest.mark.parametrize("pattern", SPELLINGS)
def test_nothing_inside_can_be_touched(make, ws, private, pattern, drafts):
    gw = make(policy=forbid(pattern), drafts=drafts)
    for action in (read(INSIDE), write(INSIDE), write(f"{FOLDER}/new.py"), delete(INSIDE)):
        assert gw.execute(ctx(), action).status is Status.DENIED
    assert private.read_text() == "original" and not (ws / FOLDER / "new.py").exists()

@pytest.mark.parametrize("drafts", [True, False])
def test_the_gateway_checks_again_when_the_engine_let_it_pass(make, private, drafts, monkeypatch):
    # Hai lớp độc lập: bỏ kiểm tra của Policy Engine thì Gateway vẫn từ chối lúc thực thi.
    monkeypatch.setattr("harness.policy_engine._touches_forbidden_zone", lambda *args: False)
    result = make(policy=forbid(FOLDER), drafts=drafts).execute(ctx(), read(INSIDE))
    assert (result.status, result.error) == (Status.FAILED, "unsafe_path")

@pytest.mark.parametrize("drafts", [True, False])
@pytest.mark.parametrize("path", ["workspace/src/.git", "workspace/src/.GIT", "workspace/src/.git/config"])
def test_git_files_are_never_read_or_written(make, ws, path, drafts):
    if path.endswith("config"):
        (ws / path).parent.mkdir()
        (ws / path).write_text("original")
    gw = make(policy=policy(), drafts=drafts)
    for action in (write(path), read(path)):
        result = gw.execute(ctx(), action)
        assert (result.status, result.error) == (Status.FAILED, "unsafe_path")
    assert not (ws / path).exists() or (ws / path).read_text() == "original"

def test_every_file_written_in_a_draft_is_in_its_changes(make, private):
    gw = make(policy=forbid(FOLDER, "workspace/src/x?"), drafts=True)
    done = [path for path in (A, INSIDE, "workspace/src/.git", "workspace/src/.gitignore", "workspace/src/xy/b.py", "workspace/src/new/c.py")
            if gw.execute(ctx(), write(path)).status is Status.EXECUTED]
    assert done == [A, "workspace/src/.gitignore", "workspace/src/new/c.py"]
    assert sorted(change.path for change, _, _ in gw.changes("task_1").files) == sorted(done)

def test_names_inside_are_not_listed_for_the_agents(make, private):
    gw = make(policy=forbid(f"{FOLDER}/"), drafts=True)
    names, _ = gw.visible_files((Role.CODER,))
    assert A in names and INSIDE not in names

def test_a_snapshot_leaves_the_folder_out(ws, private, tmp_path):
    taken = snapshot.take_snapshot(ws, tmp_path / "store", [f"{FOLDER}/"], include=("workspace/**",), min_free_bytes=1)
    paths = [file.path for file in taken.files]
    assert A in paths and INSIDE not in paths

def test_setup_uses_the_same_rule():
    assert init._forbidden("src/.env/deep/a.py") and not init._forbidden("src/environment.py")
