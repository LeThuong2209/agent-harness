import os
import stat
import pytest
from harness.gateway import Status
from test_draft import A, NEW, dgw
from test_gateway import ctx, make, write, ws

@pytest.fixture
def mask(request):
    previous = os.umask(request.param)
    try:
        yield request.param
    finally:
        os.umask(previous)

def mode(path):
    return stat.S_IMODE(path.stat().st_mode)

def stage(gw, path):
    assert gw.execute(ctx(), write(path)).status is Status.EXECUTED
    return gw.draft("task_1").root / path

def apply(gw):
    digest = gw.changes("task_1").digest
    return gw.apply_changes("task_1", digest, "human").checkpoint

@pytest.mark.parametrize("mask", [0o022, 0o027, 0o077], indirect=True)
def test_new_file_respects_umask_from_draft_to_workspace(dgw, ws, mask):
    draft = stage(dgw, NEW)
    expected = 0o644 & ~mask
    assert mode(draft) == expected and not (ws / NEW).exists()
    checkpoint = apply(dgw)
    assert mode(ws / NEW) == expected and (ws / NEW).read_text() == "new"
    assert dgw.rollback(checkpoint, "human") == 1
    assert not (ws / NEW).exists()

@pytest.mark.parametrize("mask", [0o077], indirect=True)
@pytest.mark.parametrize("original", [0o640, 0o755])
def test_existing_file_keeps_mode_even_under_restrictive_umask(dgw, ws, mask, original):
    path = ws / A
    path.chmod(original)
    assert mode(stage(dgw, A)) == original
    checkpoint = apply(dgw)
    assert mode(path) == original and path.read_text() == "new"
    assert dgw.rollback(checkpoint, "human") == 1
    assert mode(path) == original and path.read_text() == "old"

@pytest.mark.parametrize("mask", [0o000], indirect=True)
@pytest.mark.parametrize("store", ["undo", "checkpoints"])
def test_internal_files_stay_private_under_permissive_umask(dgw, ws, mask, store):
    (ws / A).chmod(0o755)
    stage(dgw, A)
    checkpoint = apply(dgw)
    root = ws / ".harness" / store
    files = [path for path in root.rglob("*") if path.is_file()]
    assert any(path.read_bytes() == b"old" for path in files)
    for path in files:
        assert mode(path) == 0o600, path
    assert dgw.rollback(checkpoint, "human") == 1
