import hashlib
import json
import os
import re
import shutil
import stat
from pathlib import Path
import pytest
from harness import snapshot as snap

FORBIDDEN = ("policy/**", "secrets/**", "audit/**", ".harness/**")
BASE = {"src/app.py": b"print(1)\n", "tests/test_app.py": b"assert True\n", "README.md": b"hello\n"}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def make_ws(tmp_path, files=None, name="ws"):
    root = tmp_path / name
    root.mkdir(exist_ok=True)
    for rel, data in (BASE if files is None else files).items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o644)
    return root

def take(ws, store, forbidden=FORBIDDEN, **kwargs):
    return snap.take_snapshot(ws, store, forbidden, **kwargs)

def refuse(code, fn, *args, **kwargs):
    with pytest.raises(snap.SnapshotError) as info:
        fn(*args, **kwargs)
    assert info.value.code == code
    return info.value

def leftovers(store):
    path = Path(store)
    return sorted(p.name for p in path.iterdir()) if path.exists() else []

def stored(store, snapshot, rel):
    return Path(store) / snapshot.id / "files" / rel

def overwrite(path, data):
    path.chmod(0o600)
    path.write_bytes(data)

@pytest.fixture
def ws(tmp_path):
    return make_ws(tmp_path)

@pytest.fixture
def store(tmp_path):
    return tmp_path / "store"

# ---------- take_snapshot: kết quả ----------

def test_snapshot_lists_the_files_sorted_with_size_mode_and_sha256(ws, store):
    result = take(ws, store)
    assert [f.path for f in result.files] == ["README.md", "src/app.py", "tests/test_app.py"]
    first = result.files[1]
    assert (first.size, first.mode, first.sha256) == (len(BASE["src/app.py"]), 0o644, sha(BASE["src/app.py"]))

def test_snapshot_total_bytes_is_the_sum_of_file_sizes(ws, store):
    assert take(ws, store).total_bytes == sum(len(v) for v in BASE.values())

def test_snapshot_id_is_64_lowercase_hex(ws, store):
    assert re.fullmatch(r"[0-9a-f]{64}", take(ws, store).id)

def test_the_same_content_gives_the_same_id_in_another_store(ws, tmp_path):
    assert take(ws, tmp_path / "s1").id == take(ws, tmp_path / "s2").id

def test_id_does_not_depend_on_creation_order_or_mtime(tmp_path):
    first = make_ws(tmp_path, dict(BASE), name="a")
    second = make_ws(tmp_path, dict(reversed(list(BASE.items()))), name="b")
    os.utime(second / "README.md", (1, 1))
    assert take(first, tmp_path / "s1").id == take(second, tmp_path / "s2").id

def test_id_changes_when_content_changes(ws, tmp_path):
    before = take(ws, tmp_path / "s1").id
    overwrite(ws / "src/app.py", b"print(2)\n")
    assert take(ws, tmp_path / "s2").id != before

def test_id_changes_when_a_path_changes(ws, tmp_path):
    before = take(ws, tmp_path / "s1").id
    (ws / "README.md").rename(ws / "READ.md")
    assert take(ws, tmp_path / "s2").id != before

def test_id_changes_when_the_mode_changes(ws, tmp_path):
    before = take(ws, tmp_path / "s1").id
    (ws / "src/app.py").chmod(0o755)
    assert take(ws, tmp_path / "s2").id != before

def test_the_snapshot_mode_is_recorded_as_the_original_permission_bits(ws, store):
    (ws / "src/app.py").chmod(0o755)
    assert {f.path: f.mode for f in take(ws, store).files}["src/app.py"] == 0o755

def test_an_empty_workspace_gives_an_empty_snapshot(tmp_path, store):
    result = take(make_ws(tmp_path, {}), store)
    assert (result.files, result.total_bytes) == ((), 0)

def test_empty_directories_are_not_recorded(ws, tmp_path):
    before = take(ws, tmp_path / "s1")
    (ws / "empty/deeper").mkdir(parents=True)
    after = take(ws, tmp_path / "s2")
    assert (after.id, after.files) == (before.id, before.files)

def test_read_snapshot_file_returns_the_original_bytes(ws, store):
    result = take(ws, store)
    assert snap.read_snapshot_file(store, result.id, "src/app.py") == BASE["src/app.py"]

def test_stored_files_have_no_write_permission(ws, store):
    result = take(ws, store)
    for f in result.files:
        assert stat.S_IMODE(stored(store, result, f.path).stat().st_mode) & 0o222 == 0

def test_changing_the_source_afterwards_does_not_change_the_snapshot(ws, store):
    result = take(ws, store)
    overwrite(ws / "src/app.py", b"changed\n")
    assert snap.verify_snapshot(store, result.id) == result
    assert snap.read_snapshot_file(store, result.id, "src/app.py") == BASE["src/app.py"]

def test_taking_the_same_content_twice_is_refused_and_leaves_the_first_alone(ws, store):
    result = take(ws, store)
    refuse("snapshot_exists", take, ws, store)
    assert leftovers(store) == [result.id]
    assert snap.verify_snapshot(store, result.id) == result

# ---------- take_snapshot: vùng bị loại ----------

@pytest.mark.parametrize("rel", ["policy/default.yaml", "secrets/key.txt", "audit/run.log", ".harness/undo/x/old"])
def test_forbidden_zones_are_never_copied(tmp_path, store, rel):
    files = {**BASE, rel: b"MARKER"}
    result = take(make_ws(tmp_path, files), store)
    assert rel not in [f.path for f in result.files]
    assert not stored(store, result, rel).exists()

def test_the_harness_zone_is_excluded_even_when_the_caller_forbids_nothing(tmp_path, store):
    result = take(make_ws(tmp_path, {**BASE, ".harness/undo/x": b"1"}), store, forbidden=())
    assert ".harness/undo/x" not in [f.path for f in result.files]

def test_forbidden_matching_ignores_letter_case(tmp_path, store):
    result = take(make_ws(tmp_path, {**BASE, "Secrets/k.txt": b"1"}), store)
    assert "Secrets/k.txt" not in [f.path for f in result.files]

def test_a_symlink_inside_a_forbidden_zone_is_ignored_not_refused(ws, store):
    (ws / "secrets").mkdir()
    os.symlink("/etc/hosts", ws / "secrets/link")
    assert "secrets/link" not in [f.path for f in take(ws, store).files]

def test_a_store_inside_the_workspace_is_not_part_of_the_snapshot(ws):
    vault = ws / "vault"
    result = take(ws, vault)
    assert not any(f.path.startswith("vault") for f in result.files)
    refuse("snapshot_exists", take, ws, vault)

# ---------- take_snapshot: từ chối ----------

def test_a_symlink_to_a_file_is_refused(ws, store):
    os.symlink(ws / "README.md", ws / "link.md")
    refuse("unsafe_path", take, ws, store)

def test_a_symlink_to_a_directory_is_refused(ws, store):
    os.symlink(ws / "src", ws / "srclink")
    refuse("unsafe_path", take, ws, store)

def test_a_dangling_symlink_is_refused(ws, store):
    os.symlink(ws / "missing", ws / "dangling")
    refuse("unsafe_path", take, ws, store)

def test_a_fifo_is_refused(ws, store):
    os.mkfifo(ws / "pipe")
    refuse("not_regular", take, ws, store)

def test_a_hardlinked_file_is_refused(ws, store):
    os.link(ws / "README.md", ws / "again.md")
    refuse("not_regular", take, ws, store)

def test_a_file_name_with_a_newline_is_refused(ws, store):
    (ws / "bad\nname").write_bytes(b"1")
    refuse("unsafe_path", take, ws, store)

def test_a_file_of_exactly_the_limit_is_accepted(tmp_path, store):
    assert take(make_ws(tmp_path, {"a": b"0123456789"}), store, max_file_bytes=10).total_bytes == 10

def test_a_file_over_the_limit_is_refused(tmp_path, store):
    refuse("too_large", take, make_ws(tmp_path, {"a": b"0123456789A"}), store, max_file_bytes=10)

def test_a_total_of_exactly_the_limit_is_accepted(tmp_path, store):
    assert take(make_ws(tmp_path, {"a": b"123456", "b": b"123456"}), store, max_total_bytes=12).total_bytes == 12

def test_a_total_over_the_limit_is_refused(tmp_path, store):
    refuse("quota_exceeded", take, make_ws(tmp_path, {"a": b"123456", "b": b"123456"}), store, max_total_bytes=11)

def test_exactly_enough_free_space_is_accepted(tmp_path, store):
    ws = make_ws(tmp_path, {"a": b"123456", "b": b"123456"})
    assert take(ws, store, min_free_bytes=100, free_bytes=lambda path: 112).total_bytes == 12

def test_too_little_free_space_is_refused(tmp_path, store):
    ws = make_ws(tmp_path, {"a": b"123456", "b": b"123456"})
    refuse("no_space", take, ws, store, min_free_bytes=100, free_bytes=lambda path: 111)

@pytest.mark.parametrize("kind", ["too_large", "quota_exceeded", "no_space", "symlink", "source_changed"])
def test_a_refused_snapshot_leaves_nothing_in_the_store(tmp_path, store, kind):
    ws = make_ws(tmp_path, {"a": b"AAAAAA", "b": b"BBBBBB"})
    kwargs = {}
    if kind == "too_large":
        kwargs["max_file_bytes"] = 5
    elif kind == "quota_exceeded":
        kwargs["max_total_bytes"] = 11
    elif kind == "no_space":
        kwargs.update(min_free_bytes=100, free_bytes=lambda path: 0)
    elif kind == "symlink":
        os.symlink(ws / "a", ws / "z")
    else:
        kwargs["on_copied"] = lambda rel: overwrite(ws / rel, b"CCCCCC")
    with pytest.raises(snap.SnapshotError):
        take(ws, store, **kwargs)
    assert leftovers(store) == []

def test_a_file_that_changes_while_it_is_copied_is_refused(tmp_path, store):
    ws = make_ws(tmp_path, {"a": b"AAAA"})
    refuse("source_changed", take, ws, store, on_copied=lambda rel: overwrite(ws / rel, b"BBBB"))

def test_a_file_that_disappears_while_it_is_copied_is_refused(tmp_path, store):
    ws = make_ws(tmp_path, {"a": b"AAAA"})
    refuse("source_changed", take, ws, store, on_copied=lambda rel: (ws / rel).unlink())

def test_on_copied_is_not_called_for_excluded_files(tmp_path, store):
    seen = []
    take(make_ws(tmp_path, {**BASE, "secrets/k": b"1"}), store, on_copied=seen.append)
    assert sorted(seen) == ["README.md", "src/app.py", "tests/test_app.py"]

# ---------- take_snapshot: cấu hình sai ----------

def test_a_missing_workspace_is_a_bad_config(tmp_path, store):
    refuse("bad_config", take, tmp_path / "nope", store)

def test_a_workspace_that_is_a_file_is_a_bad_config(tmp_path, store):
    (tmp_path / "file").write_bytes(b"1")
    refuse("bad_config", take, tmp_path / "file", store)

def test_a_store_that_is_a_symlink_is_a_bad_config(ws, tmp_path):
    (tmp_path / "real").mkdir()
    os.symlink(tmp_path / "real", tmp_path / "store")
    refuse("bad_config", take, ws, tmp_path / "store")

@pytest.mark.parametrize("name", ["max_file_bytes", "max_total_bytes", "min_free_bytes"])
@pytest.mark.parametrize("value", [0, -1, True, "1", 1.5])
def test_bad_limits_are_a_bad_config(ws, store, name, value):
    refuse("bad_config", take, ws, store, **{name: value})

@pytest.mark.parametrize("forbidden", ["policy/**", (1,), None, ["ok", 2]])
def test_a_bad_forbidden_list_is_a_bad_config(ws, store, forbidden):
    refuse("bad_config", take, ws, store, forbidden=forbidden)

def test_errors_do_not_echo_file_names_or_contents(ws, store):
    os.symlink(ws / "README.md", ws / "MARKER_link")
    (ws / "MARKER_big.bin").write_bytes(b"MARKER" * 10)
    for kwargs in ({}, {"max_file_bytes": 5}):
        with pytest.raises(snap.SnapshotError) as info:
            take(ws, store, **kwargs)
        assert "MARKER" not in str(info.value) and "MARKER" not in info.value.detail

# ---------- verify_snapshot ----------

def test_verify_returns_the_same_snapshot_that_was_taken(ws, store):
    result = take(ws, store)
    assert snap.verify_snapshot(store, result.id) == result

def test_verify_detects_a_modified_file(ws, store):
    result = take(ws, store)
    overwrite(stored(store, result, "src/app.py"), b"evil\n")
    refuse("tampered", snap.verify_snapshot, store, result.id)

def test_verify_detects_an_extra_file(ws, store):
    result = take(ws, store)
    (Path(store) / result.id / "files" / "extra.txt").write_bytes(b"1")
    refuse("tampered", snap.verify_snapshot, store, result.id)

def test_verify_detects_a_missing_file(ws, store):
    result = take(ws, store)
    stored(store, result, "README.md").unlink()
    refuse("tampered", snap.verify_snapshot, store, result.id)

def test_verify_detects_an_edited_manifest(ws, store):
    result = take(ws, store)
    path = Path(store) / result.id / "manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["files"][0]["sha256"] = "0" * 64
    path.chmod(0o600)
    path.write_text(json.dumps(data), encoding="utf-8")
    refuse("tampered", snap.verify_snapshot, store, result.id)

def test_verify_detects_a_file_replaced_by_a_symlink(ws, store, tmp_path):
    result = take(ws, store)
    outside = tmp_path / "outside.txt"
    outside.write_bytes(BASE["README.md"])
    target = stored(store, result, "README.md")
    target.unlink()
    os.symlink(outside, target)
    refuse("tampered", snap.verify_snapshot, store, result.id)

def test_verify_detects_a_missing_manifest(ws, store):
    result = take(ws, store)
    (Path(store) / result.id / "manifest.json").unlink()
    refuse("tampered", snap.verify_snapshot, store, result.id)

def test_verify_of_a_well_formed_but_unknown_id_is_unknown_snapshot(ws, store):
    take(ws, store)
    refuse("unknown_snapshot", snap.verify_snapshot, store, "0" * 64)

@pytest.mark.parametrize("bad", ["", "../x", "g" * 64, "a" * 63, "A" * 64, "a" * 64 + "/", None, 5, 10**63])
def test_verify_of_a_malformed_id_is_unknown_snapshot(ws, store, bad):
    take(ws, store)
    refuse("unknown_snapshot", snap.verify_snapshot, store, bad)

# ---------- read_snapshot_file ----------

@pytest.mark.parametrize("bad", ["nope.txt", "../x", "/etc/passwd", "src/../README.md", "./README.md", "", "src", 5, None])
def test_reading_a_path_outside_the_manifest_is_refused(ws, store, bad):
    result = take(ws, store)
    refuse("unsafe_path", snap.read_snapshot_file, store, result.id, bad)

def test_reading_a_tampered_file_is_refused(ws, store):
    result = take(ws, store)
    overwrite(stored(store, result, "README.md"), b"evil\n")
    refuse("tampered", snap.read_snapshot_file, store, result.id, "README.md")

def test_reading_from_an_unknown_snapshot_is_refused(ws, store):
    take(ws, store)
    refuse("unknown_snapshot", snap.read_snapshot_file, store, "0" * 64, "README.md")

def test_read_errors_do_not_echo_the_requested_path(ws, store):
    result = take(ws, store)
    error = refuse("unsafe_path", snap.read_snapshot_file, store, result.id, "MARKER/../x")
    assert "MARKER" not in str(error)

# ---------- compute_diff ----------

def diff(ws, store, result, **kwargs):
    return snap.compute_diff(store, result.id, ws, **kwargs)

def test_an_unchanged_workspace_has_an_empty_diff(ws, store):
    result = take(ws, store)
    assert diff(ws, store, result).changes == ()

def test_a_new_file_is_reported_as_created(ws, store):
    result = take(ws, store)
    (ws / "src/new.py").write_bytes(b"new\n")
    (ws / "src/new.py").chmod(0o640)
    assert diff(ws, store, result).changes == (snap.Change("src/new.py", "created", None, sha(b"new\n"), None, 0o640),)

def test_a_changed_file_is_reported_as_modified_with_both_hashes(ws, store):
    result = take(ws, store)
    overwrite(ws / "README.md", b"bye\n")
    (change,) = diff(ws, store, result).changes
    assert (change.path, change.kind) == ("README.md", "modified")
    assert (change.old_sha256, change.new_sha256) == (sha(BASE["README.md"]), sha(b"bye\n"))

def test_a_removed_file_is_reported_as_deleted(ws, store):
    result = take(ws, store)
    (ws / "README.md").unlink()
    assert diff(ws, store, result).changes == (
        snap.Change("README.md", "deleted", sha(BASE["README.md"]), None, 0o644, None),)

def test_a_mode_only_change_is_reported_as_modified(ws, store):
    result = take(ws, store)
    (ws / "src/app.py").chmod(0o755)
    (change,) = diff(ws, store, result).changes
    assert (change.kind, change.old_mode, change.new_mode) == ("modified", 0o644, 0o755)
    assert change.old_sha256 == change.new_sha256

def test_changes_are_sorted_by_path(ws, store):
    result = take(ws, store)
    (ws / "z.txt").write_bytes(b"1")
    (ws / "a.txt").write_bytes(b"1")
    (ws / "README.md").unlink()
    assert [c.path for c in diff(ws, store, result).changes] == ["README.md", "a.txt", "z.txt"]

def test_the_diff_names_its_base_snapshot(ws, store):
    result = take(ws, store)
    assert diff(ws, store, result).base == result.id

def test_the_diff_hash_is_stable_for_the_same_state(ws, store):
    result = take(ws, store)
    (ws / "new.txt").write_bytes(b"1")
    first = diff(ws, store, result).hash
    assert re.fullmatch(r"[0-9a-f]{64}", first)
    assert diff(ws, store, result).hash == first

def test_the_diff_hash_changes_when_one_character_changes(ws, store):
    result = take(ws, store)
    (ws / "new.txt").write_bytes(b"x")
    first = diff(ws, store, result).hash
    overwrite(ws / "new.txt", b"y")
    assert diff(ws, store, result).hash != first

def test_the_diff_hash_is_bound_to_the_base_snapshot(tmp_path, store):
    one = make_ws(tmp_path, {"a.txt": b"1"}, name="one")
    two = make_ws(tmp_path, {"b.txt": b"2"}, name="two")
    base_one, base_two = take(one, store), take(two, store)
    for root in (one, two):
        (root / "new.txt").write_bytes(b"same")
        (root / "new.txt").chmod(0o644)
    first, second = diff(one, store, base_one), diff(two, store, base_two)
    assert [c for c in first.changes if c.path == "new.txt"] == [c for c in second.changes if c.path == "new.txt"]
    assert first.hash != second.hash

def test_forbidden_zones_never_appear_in_a_diff(ws, store):
    result = take(ws, store)
    (ws / "secrets").mkdir()
    (ws / "secrets/k.txt").write_bytes(b"1")
    assert diff(ws, store, result).changes == ()

def test_a_store_inside_the_workspace_never_appears_in_a_diff(ws):
    vault = ws / "vault"
    result = take(ws, vault)
    assert snap.compute_diff(vault, result.id, ws).changes == ()

def test_a_symlink_added_to_the_workspace_is_refused(ws, store):
    result = take(ws, store)
    os.symlink(ws / "README.md", ws / "link")
    refuse("unsafe_path", diff, ws, store, result)

def test_a_new_file_over_the_limit_is_refused(ws, store):
    result = take(ws, store)
    (ws / "big").write_bytes(b"0123456789A")
    refuse("too_large", diff, ws, store, result, max_file_bytes=10)

def test_diff_against_a_tampered_snapshot_is_refused(ws, store):
    result = take(ws, store)
    overwrite(stored(store, result, "README.md"), b"evil\n")
    refuse("tampered", diff, ws, store, result)

def test_diff_against_an_unknown_snapshot_is_refused(ws, store):
    take(ws, store)
    refuse("unknown_snapshot", snap.compute_diff, store, "0" * 64, ws)

def test_diff_changes_neither_the_workspace_nor_the_store(ws, store):
    result = take(ws, store)
    (ws / "new.txt").write_bytes(b"1")
    before = (sorted(p.name for p in ws.rglob("*")), leftovers(store))
    diff(ws, store, result)
    assert (sorted(p.name for p in ws.rglob("*")), leftovers(store)) == before
    assert snap.verify_snapshot(store, result.id) == result

# ---------- thêm sau phá cố ý: cấu hình, vùng cấm, chép, quyền ----------

def test_a_snapshot_into_the_workspace_itself_is_a_bad_config(ws):
    refuse("bad_config", take, ws, ws)

@pytest.mark.parametrize("name", ["free_bytes", "on_copied"])
def test_a_non_callable_hook_is_a_bad_config(ws, store, name):
    refuse("bad_config", take, ws, store, **{name: "not callable"})

@pytest.mark.parametrize("value", [0, -1, True, "1", 1.5])
def test_a_bad_diff_limit_is_a_bad_config(ws, store, value):
    result = take(ws, store)
    refuse("bad_config", diff, ws, store, result, max_file_bytes=value)

def test_a_file_pattern_in_forbidden_ignores_letter_case(tmp_path, store):
    result = take(make_ws(tmp_path, {**BASE, "KEYS.txt": b"1"}), store, forbidden=("keys.txt",))
    assert "KEYS.txt" not in [f.path for f in result.files]

def test_a_file_named_like_a_forbidden_zone_is_excluded(tmp_path, store):
    result = take(make_ws(tmp_path, {**BASE, "secrets": b"MARKER"}), store)
    assert "secrets" not in [f.path for f in result.files]

def test_a_file_name_with_a_delete_character_is_refused(ws, store):
    (ws / "bad\x7fname").write_bytes(b"1")
    refuse("unsafe_path", take, ws, store)

def test_a_name_that_is_not_valid_unicode_is_refused():
    assert snap._bad_name("a\udcffb")

def test_a_directory_sharing_the_store_prefix_is_still_snapshotted_and_diffed(ws):
    vault = ws / "vault"
    (ws / "vault2").mkdir()
    (ws / "vault2/f.txt").write_bytes(b"1")
    result = take(ws, vault)
    assert "vault2/f.txt" in [f.path for f in result.files]
    (ws / "vault2/g.txt").write_bytes(b"2")
    assert [c.path for c in snap.compute_diff(vault, result.id, ws).changes] == ["vault2/g.txt"]

def nested(tmp_path, levels):
    root = make_ws(tmp_path, {}, name=f"deep{levels}")
    leaf = root.joinpath(*["d"] * levels)
    leaf.mkdir(parents=True)
    (leaf / "f").write_bytes(b"1")
    return root

def test_a_directory_tree_of_64_levels_is_accepted(tmp_path, store):
    assert len(take(nested(tmp_path, 64), store).files) == 1

def test_a_directory_tree_of_65_levels_is_refused(tmp_path, store):
    refuse("unsafe_path", take, nested(tmp_path, 65), store)

def read_fd(path, limit):
    fd = os.open(path, os.O_RDONLY)
    try:
        return snap._read_all(fd, limit)
    finally:
        os.close(fd)

def test_a_bounded_read_returns_a_file_of_exactly_the_limit(tmp_path):
    (tmp_path / "f").write_bytes(b"0123456789")
    assert read_fd(tmp_path / "f", 10) == b"0123456789"

def test_a_bounded_read_gives_up_on_a_file_one_byte_over_the_limit(tmp_path):
    (tmp_path / "f").write_bytes(b"0123456789A")
    assert read_fd(tmp_path / "f", 10) is None

def test_a_bounded_read_of_an_empty_file_returns_empty_bytes(tmp_path):
    (tmp_path / "f").write_bytes(b"")
    assert read_fd(tmp_path / "f", 10) == b""

def test_a_file_whose_size_changed_between_scan_and_copy_is_refused(ws, store, monkeypatch):
    real = snap._scan
    def inflated(dir_fd, prefix, zones, store_rel, out, depth, max_file, include):
        real(dir_fd, prefix, zones, store_rel, out, depth, max_file, include)
        out[:] = [(rel, size + 1) for rel, size in out]
    monkeypatch.setattr(snap, "_scan", inflated)
    refuse("source_changed", take, ws, store)

def test_a_file_that_grew_after_the_scan_is_refused_in_a_diff(ws, store, monkeypatch):
    result = take(ws, store)
    (ws / "big").write_bytes(b"x" * 20)
    real = snap._scan
    monkeypatch.setattr(snap, "_scan", lambda dir_fd, prefix, zones, store_rel, out, depth, max_file, include:
                        real(dir_fd, prefix, zones, store_rel, out, depth, 10**9, include))
    refuse("source_changed", diff, ws, store, result, max_file_bytes=15)

def test_a_mode_change_while_copying_is_refused(ws, store):
    refuse("source_changed", take, ws, store, on_copied=lambda rel: (ws / rel).chmod(0o600))

def test_a_file_replaced_by_a_directory_while_copying_is_refused(tmp_path, store):
    ws = make_ws(tmp_path, {"a": b"AAAA"})
    def swap(rel):
        (ws / rel).unlink()
        (ws / rel).mkdir()
    refuse("source_changed", take, ws, store, on_copied=swap)

def test_a_file_replaced_by_a_hardlink_with_the_same_content_is_refused(tmp_path, store):
    ws = make_ws(tmp_path, {"a": b"AAAA", "b": b"AAAA"})
    def relink(rel):
        if rel == "a":
            (ws / "a").unlink()
            os.link(ws / "b", ws / "a")
    refuse("source_changed", take, ws, store, on_copied=relink)

def test_executable_files_keep_the_execute_bit_but_never_a_write_bit(ws, store):
    (ws / "src/app.py").chmod(0o755)
    result = take(ws, store)
    mode = stat.S_IMODE(stored(store, result, "src/app.py").stat().st_mode)
    assert mode & 0o111 and not mode & 0o222

def test_the_manifest_has_no_write_permission(ws, store):
    result = take(ws, store)
    assert stat.S_IMODE((Path(store) / result.id / "manifest.json").stat().st_mode) & 0o222 == 0

# ---------- manifest giả có id khớp (kẻ tấn công tự dựng thư mục snapshot) ----------

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")

def entry(path, data, **override):
    return {"path": path, "size": len(data), "mode": 0o644, "sha256": sha(data), **override}

def manifest_id(manifest):
    return sha(canonical({key: manifest.get(key) for key in ("files", "forbidden", "include")}))

def forge(store, entries, contents=None, manifest=None, snapshot_id=None):
    manifest = {"version": 2, "files": entries, "forbidden": [], "include": None} if manifest is None else manifest
    snapshot_id = snapshot_id or manifest_id(manifest)
    root = Path(store) / snapshot_id
    (root / "files").mkdir(parents=True)
    for rel, data in (contents or {}).items():
        target = root / "files" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return snapshot_id

HELLO = entry("a.txt", b"hello")
SCOPE = {"version": 2, "files": [HELLO], "forbidden": [], "include": None}
FORGED = {
    "old_version": dict(entries=[], manifest={**SCOPE, "version": 1}, contents={"a.txt": b"hello"}),
    "future_version": dict(entries=[], manifest={**SCOPE, "version": 3}, contents={"a.txt": b"hello"}),
    "extra_top_key": dict(entries=[], manifest={**SCOPE, "extra": 1}, contents={"a.txt": b"hello"}),
    "missing_forbidden": dict(entries=[], manifest={k: v for k, v in SCOPE.items() if k != "forbidden"}, contents={"a.txt": b"hello"}),
    "missing_include": dict(entries=[], manifest={k: v for k, v in SCOPE.items() if k != "include"}, contents={"a.txt": b"hello"}),
    "forbidden_not_a_list": dict(entries=[], manifest={**SCOPE, "forbidden": "policy/**"}, contents={"a.txt": b"hello"}),
    "forbidden_item_not_a_string": dict(entries=[], manifest={**SCOPE, "forbidden": ["a", 1]}, contents={"a.txt": b"hello"}),
    "forbidden_null": dict(entries=[], manifest={**SCOPE, "forbidden": None}, contents={"a.txt": b"hello"}),
    "include_a_string": dict(entries=[], manifest={**SCOPE, "include": "src/**"}, contents={"a.txt": b"hello"}),
    "include_item_not_a_string": dict(entries=[], manifest={**SCOPE, "include": [None]}, contents={"a.txt": b"hello"}),
    "files_not_a_list": dict(entries=[], manifest={**SCOPE, "files": {}}, snapshot_id=sha(b"[]")),
    "id_ignores_the_scope": dict(entries=[], manifest={**SCOPE, "forbidden": ["x/**"]}, snapshot_id=sha(canonical([HELLO])),
                                 contents={"a.txt": b"hello"}),
    "entry_extra_key": dict(entries=[{**HELLO, "x": 1}], contents={"a.txt": b"hello"}),
    "entry_missing_key": dict(entries=[{k: v for k, v in HELLO.items() if k != "mode"}], contents={"a.txt": b"hello"}),
    "negative_size": dict(entries=[entry("a.txt", b"hello", size=-1)], contents={"a.txt": b"hello"}),
    "bool_size": dict(entries=[entry("a.txt", b"x", size=True)], contents={"a.txt": b"x"}),
    "size_differs_but_hash_matches": dict(entries=[entry("a.txt", b"hello", size=100)], contents={"a.txt": b"hello"}),
    "bool_mode": dict(entries=[entry("a.txt", b"hello", mode=True)], contents={"a.txt": b"hello"}),
    "negative_mode": dict(entries=[entry("a.txt", b"hello", mode=-1)], contents={"a.txt": b"hello"}),
    "huge_mode": dict(entries=[entry("a.txt", b"hello", mode=0o10000)], contents={"a.txt": b"hello"}),
    "digest_not_hex": dict(entries=[entry("a.txt", b"hello", sha256="xyz")], contents={"a.txt": b"hello"}),
    "digest_not_a_string": dict(entries=[entry("a.txt", b"hello", sha256=5)], contents={"a.txt": b"hello"}),
    "duplicate_path": dict(entries=[HELLO, HELLO], contents={"a.txt": b"hello"}),
    "out_of_order": dict(entries=[entry("b.txt", b"hello"), HELLO], contents={"a.txt": b"hello", "b.txt": b"hello"}),
    "dotdot_path": dict(entries=[entry("../x", b"hello")]),
    "absolute_path": dict(entries=[entry("/abs", b"hello")]),
    "double_slash_path": dict(entries=[entry("a//b", b"hello")]),
    "dot_component_path": dict(entries=[entry("a/./b", b"hello")]),
    "empty_path": dict(entries=[entry("", b"hello")]),
    "newline_path": dict(entries=[entry("a\nb", b"hello")]),
    "non_string_path": dict(entries=[entry(5, b"hello")]),
}

def test_a_forged_but_consistent_snapshot_is_accepted(store):
    sid = forge(store, [HELLO], {"a.txt": b"hello"})
    assert [f.path for f in snap.verify_snapshot(store, sid).files] == ["a.txt"]
    assert snap.read_snapshot_file(store, sid, "a.txt") == b"hello"

@pytest.mark.parametrize("case", sorted(FORGED))
def test_a_forged_manifest_that_breaks_a_rule_is_tampered(store, case):
    sid = forge(store, **FORGED[case])
    refuse("tampered", snap.verify_snapshot, store, sid)

def test_a_forged_size_cannot_be_read_even_when_the_hash_matches(store):
    sid = forge(store, **FORGED["size_differs_but_hash_matches"])
    refuse("tampered", snap.read_snapshot_file, store, sid, "a.txt")

def test_a_forged_dotdot_path_cannot_read_outside_the_files_folder(store):
    sid = forge(store, [entry("../../x", b"hello")])
    (Path(store) / "x").write_bytes(b"hello")
    refuse("tampered", snap.read_snapshot_file, store, sid, "../../x")

def test_a_copied_snapshot_under_another_name_is_tampered(ws, store):
    result = take(ws, store)
    shutil.copytree(Path(store) / result.id, Path(store) / ("f" * 64))
    refuse("tampered", snap.verify_snapshot, store, "f" * 64)

def test_verify_detects_an_extra_entry_next_to_the_manifest(ws, store):
    result = take(ws, store)
    (Path(store) / result.id / "extra").write_bytes(b"1")
    refuse("tampered", snap.verify_snapshot, store, result.id)

def test_verify_detects_an_extra_empty_directory(ws, store):
    result = take(ws, store)
    (Path(store) / result.id / "files" / "surprise").mkdir()
    refuse("tampered", snap.verify_snapshot, store, result.id)

def test_verify_detects_a_manifest_replaced_by_a_directory(ws, store):
    result = take(ws, store)
    manifest = Path(store) / result.id / "manifest.json"
    manifest.unlink()
    manifest.mkdir()
    refuse("tampered", snap.verify_snapshot, store, result.id)

def test_verify_detects_a_manifest_replaced_by_a_symlink(ws, store, tmp_path):
    result = take(ws, store)
    manifest = Path(store) / result.id / "manifest.json"
    copy = tmp_path / "copy.json"
    copy.write_bytes(manifest.read_bytes())
    manifest.unlink()
    os.symlink(copy, manifest)
    refuse("tampered", snap.verify_snapshot, store, result.id)

def test_verify_detects_an_oversized_manifest(ws, store, monkeypatch):
    result = take(ws, store)
    monkeypatch.setattr(snap, "_MAX_MANIFEST_BYTES", 10)
    refuse("tampered", snap.verify_snapshot, store, result.id)

def test_verify_in_a_store_that_does_not_exist_is_unknown_snapshot(tmp_path):
    refuse("unknown_snapshot", snap.verify_snapshot, tmp_path / "nowhere", "0" * 64)

def test_verify_in_a_store_that_is_a_symlink_is_a_bad_config(ws, store, tmp_path):
    result = take(ws, store)
    os.symlink(store, tmp_path / "link")
    refuse("bad_config", snap.verify_snapshot, tmp_path / "link", result.id)

def test_verify_in_a_store_that_is_a_file_is_a_bad_config(tmp_path):
    (tmp_path / "file").write_bytes(b"1")
    refuse("bad_config", snap.verify_snapshot, tmp_path / "file", "0" * 64)

def test_the_store_exclusion_ignores_letter_case_of_the_store_path(ws):
    take(ws, ws / "vault")
    if not (ws / "VAULT").exists():
        pytest.skip("case-sensitive file system")
    refuse("snapshot_exists", take, ws, ws / "VAULT")

def test_a_path_that_sorts_differently_per_directory_still_verifies(tmp_path, store):
    result = take(make_ws(tmp_path, {"a-b": b"1", "a/b": b"2"}), store)
    assert [f.path for f in result.files] == ["a-b", "a/b"]
    assert snap.verify_snapshot(store, result.id) == result

def test_the_store_and_each_snapshot_are_private_to_the_owner(ws, store):
    result = take(ws, store)
    for path in (Path(store), Path(store) / result.id, Path(store) / result.id / "files"):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700

# ---------- sửa sau rà soát của Codex (CX-033): trần manifest khi ghi, hardlink, version, JSON sâu ----------

def manifest_size(ws, tmp_path):
    result = take(ws, tmp_path / "probe")
    return (Path(tmp_path) / "probe" / result.id / "manifest.json").stat().st_size

def test_a_manifest_of_exactly_the_limit_can_be_written_and_verified(ws, store, tmp_path, monkeypatch):
    size = manifest_size(ws, tmp_path)
    monkeypatch.setattr(snap, "_MAX_MANIFEST_BYTES", size)
    result = take(ws, store)
    assert snap.verify_snapshot(store, result.id) == result

def test_a_manifest_over_the_limit_is_refused_when_writing_and_leaves_nothing(ws, store, tmp_path, monkeypatch):
    monkeypatch.setattr(snap, "_MAX_MANIFEST_BYTES", manifest_size(ws, tmp_path) - 1)
    refuse("quota_exceeded", take, ws, store)
    assert leftovers(store) == []

OPERATIONS = {
    "verify": lambda ws, store, result: snap.verify_snapshot(store, result.id),
    "read": lambda ws, store, result: snap.read_snapshot_file(store, result.id, "README.md"),
    "diff": lambda ws, store, result: snap.compute_diff(store, result.id, ws),
}

@pytest.mark.parametrize("operation", sorted(OPERATIONS))
@pytest.mark.parametrize("target", ["file", "manifest"])
def test_an_extra_hardlink_to_a_stored_file_makes_every_operation_refuse(ws, store, tmp_path, operation, target):
    result = take(ws, store)
    source = stored(store, result, "README.md") if target == "file" else Path(store) / result.id / "manifest.json"
    os.link(source, tmp_path / "extra_link")
    refuse("tampered", OPERATIONS[operation], ws, store, result)

def rewrite_manifest(store, result, edit):
    path = Path(store) / result.id / "manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    edit(data)
    path.chmod(0o600)
    path.write_text(json.dumps(data), encoding="utf-8")

@pytest.mark.parametrize("version", [2.0, "2", 1, 3])
def test_a_manifest_version_that_is_not_the_integer_two_is_tampered(ws, store, version):
    result = take(ws, store)
    rewrite_manifest(store, result, lambda data: data.update(version=version))
    refuse("tampered", snap.verify_snapshot, store, result.id)

@pytest.mark.parametrize("opener", ["[" * 100000, '{"a":' * 100000])
def test_a_deeply_nested_manifest_is_tampered_not_a_raw_error(ws, store, opener):
    result = take(ws, store)
    path = Path(store) / result.id / "manifest.json"
    path.chmod(0o600)
    path.write_text(opener, encoding="utf-8")
    refuse("tampered", snap.verify_snapshot, store, result.id)

# ---------- include: chỉ chụp phần role được đọc (bước C2) ----------

def names(snapshot):
    return [f.path for f in snapshot.files]

def test_include_copies_only_the_matching_files(ws, store):
    assert names(take(ws, store, include=("src/**",))) == ["src/app.py"]

def test_include_with_several_patterns_copies_the_union(ws, store):
    assert names(take(ws, store, include=("src/**", "README.md"))) == ["README.md", "src/app.py"]

def test_an_empty_include_gives_an_empty_snapshot(ws, store):
    result = take(ws, store, include=())
    assert result.files == () and result.total_bytes == 0

def test_include_none_means_everything(ws, store):
    assert names(take(ws, store, include=None)) == ["README.md", "src/app.py", "tests/test_app.py"]

def test_forbidden_wins_over_include(tmp_path, store):
    ws = make_ws(tmp_path, {"src/a.py": b"1", "secrets/key.txt": b"MARKER"})
    assert names(take(ws, store, include=("**",))) == ["src/a.py"]

def test_the_harness_zone_is_excluded_even_when_include_matches_everything(tmp_path, store):
    ws = make_ws(tmp_path, {"src/a.py": b"1", ".harness/undo/x": b"2"})
    assert names(take(ws, store, forbidden=(), include=("**",))) == ["src/a.py"]

def test_include_matching_is_case_sensitive_like_the_read_permission(tmp_path, store):
    ws = make_ws(tmp_path, {"SRC/a.py": b"1", "docs/b.md": b"2"})
    assert names(take(ws, store, include=("src/**",))) == []
    assert names(take(ws, tmp_path / "again", include=("SRC/**",))) == ["SRC/a.py"]

def test_forbidden_still_ignores_letter_case_when_include_matches(tmp_path, store):
    ws = make_ws(tmp_path, {"src/a.py": b"1", "Secrets/k.txt": b"MARKER"})
    assert names(take(ws, store, include=("**",))) == ["src/a.py"]

def test_a_file_name_with_a_control_character_is_ignored_outside_include_and_refused_inside(ws, tmp_path):
    (ws / "docs").mkdir()
    (ws / "docs" / "bad\nname").write_bytes(b"1")
    assert names(take(ws, tmp_path / "s1", include=("src/**",))) == ["src/app.py"]
    refuse("unsafe_path", take, ws, tmp_path / "s2", include=("docs/**",))

def test_a_symlink_outside_include_is_ignored_not_refused(ws, store):
    os.symlink("/etc/hosts", ws / "docs-link")
    assert names(take(ws, store, include=("src/**",))) == ["src/app.py"]

def test_a_symlink_inside_include_is_still_refused(ws, store):
    os.symlink("/etc/hosts", ws / "src" / "link")
    refuse("unsafe_path", take, ws, store, include=("src/**",))

def test_a_fifo_outside_include_is_ignored_but_inside_include_is_refused(ws, tmp_path):
    os.mkfifo(ws / "pipe")
    assert names(take(ws, tmp_path / "s1", include=("src/**",))) == ["src/app.py"]
    os.mkfifo(ws / "src" / "pipe")
    refuse("not_regular", take, ws, tmp_path / "s2", include=("src/**",))

def test_a_too_large_file_outside_include_is_ignored(ws, store):
    (ws / "big.bin").write_bytes(b"x" * 100)
    assert names(take(ws, store, include=("src/**",), max_file_bytes=50)) == ["src/app.py"]
    refuse("too_large", take, ws, store, include=("**",), max_file_bytes=50)

def test_files_outside_include_do_not_count_against_the_total_quota(ws, store):
    (ws / "big.bin").write_bytes(b"x" * 1000)
    assert names(take(ws, store, include=("src/**",), max_total_bytes=100)) == ["src/app.py"]

def test_the_id_depends_on_what_was_included(ws, tmp_path):
    first = take(ws, tmp_path / "s1", include=("src/**",))
    second = take(ws, tmp_path / "s2", include=("**",))
    assert first.id != second.id

@pytest.mark.parametrize("include", ["src/**", [1], ["src/**", None], 5, {"src/**"}])
def test_a_bad_include_is_a_bad_config(ws, store, include):
    refuse("bad_config", take, ws, store, include=include)
    assert leftovers(store) == []

def test_diff_uses_the_stored_include_and_ignores_everything_outside_it(ws, store):
    base = take(ws, store, include=("src/**",))
    (ws / "docs").mkdir()
    (ws / "docs" / "new.md").write_bytes(b"1")
    assert diff(ws, store, base).changes == ()

def test_diff_with_include_still_reports_changes_inside_it(ws, store):
    base = take(ws, store, include=("src/**",))
    overwrite(ws / "src" / "app.py", b"print(2)\n")
    (ws / "src" / "new.py").write_bytes(b"1")
    changes = diff(ws, store, base).changes
    assert [(c.path, c.kind) for c in changes] == [("src/app.py", "modified"), ("src/new.py", "created")]

def test_a_snapshot_taken_without_include_reports_every_new_file(ws, store):
    base = take(ws, store)
    (ws / "docs").mkdir()
    (ws / "docs" / "new.md").write_bytes(b"1")
    assert [c.path for c in diff(ws, store, base).changes] == ["docs/new.md"]

# ---------- B2: manifest lưu forbidden và include; compute_diff dùng bản đã lưu ----------

def stored_manifest(store, result):
    return json.loads((Path(store) / result.id / "manifest.json").read_text(encoding="utf-8"))

def test_the_snapshot_reports_the_forbidden_and_include_it_was_taken_with(ws, store):
    result = take(ws, store, include=["src/**"])
    assert (result.forbidden, result.include) == (FORBIDDEN, ("src/**",))

def test_the_snapshot_without_include_reports_none(ws, store):
    assert take(ws, store).include is None

def test_the_manifest_is_version_2_and_stores_forbidden_and_include(ws, store):
    result = take(ws, store, forbidden=("secrets/**",), include=("src/**",))
    data = stored_manifest(store, result)
    assert (data["version"], data["forbidden"], data["include"]) == (2, ["secrets/**"], ["src/**"])

def test_the_manifest_stores_include_null_when_there_is_none(ws, store):
    assert stored_manifest(store, take(ws, store))["include"] is None

def test_the_manifest_does_not_store_the_harness_zone_the_code_adds(ws, store):
    assert ".harness/**" not in stored_manifest(store, take(ws, store, forbidden=("secrets/**",)))["forbidden"]

def test_the_id_is_the_hash_of_files_forbidden_and_include(ws, store):
    result = take(ws, store, forbidden=("secrets/**",), include=("src/**",))
    data = stored_manifest(store, result)
    assert result.id == sha(canonical({"files": data["files"], "forbidden": data["forbidden"], "include": data["include"]}))

def test_the_same_files_with_another_forbidden_list_give_another_id(ws, tmp_path):
    assert take(ws, tmp_path / "s1", forbidden=("a/**",)).id != take(ws, tmp_path / "s2", forbidden=("b/**",)).id

def test_the_same_files_with_another_include_give_another_id(tmp_path):
    ws = make_ws(tmp_path, {"src/a.py": b"1"})
    assert take(ws, tmp_path / "s1", include=("src/**",)).id != take(ws, tmp_path / "s2", include=("**",)).id

def test_include_none_and_include_empty_give_different_ids(ws, tmp_path):
    assert take(ws, tmp_path / "s1").id != take(ws, tmp_path / "s2", include=()).id

def test_verify_returns_the_stored_scope(ws, store):
    result = take(ws, store, include=("src/**",))
    assert snap.verify_snapshot(store, result.id) == result

def test_diff_uses_the_stored_forbidden_not_a_default_list(ws, store):
    base = take(ws, store, forbidden=())
    (ws / "secrets").mkdir()
    (ws / "secrets" / "k.txt").write_bytes(b"1")
    assert [(c.path, c.kind) for c in diff(ws, store, base).changes] == [("secrets/k.txt", "created")]

def test_a_file_in_a_zone_that_was_forbidden_when_taken_is_not_reported_as_created(ws, store):
    (ws / "secrets").mkdir()
    (ws / "secrets" / "k.txt").write_bytes(b"1")
    base = take(ws, store)
    assert diff(ws, store, base).changes == ()

def test_diff_keeps_the_stored_forbidden_even_when_the_workspace_now_has_a_file_in_it(ws, store):
    base = take(ws, store, forbidden=("docs/**",))
    (ws / "docs").mkdir()
    (ws / "docs" / "new.md").write_bytes(b"1")
    assert diff(ws, store, base).changes == ()

def test_diff_with_a_stored_forbidden_still_reports_other_changes(ws, store):
    base = take(ws, store, forbidden=("docs/**",))
    overwrite(ws / "README.md", b"changed\n")
    assert [(c.path, c.kind) for c in diff(ws, store, base).changes] == [("README.md", "modified")]

def test_diff_no_longer_takes_forbidden_or_include(ws, store):
    base = take(ws, store)
    with pytest.raises(TypeError):
        snap.compute_diff(store, base.id, ws, FORBIDDEN)
    with pytest.raises(TypeError):
        snap.compute_diff(store, base.id, ws, include=("src/**",))
    with pytest.raises(TypeError):
        snap.compute_diff(store, base.id, ws, forbidden=())

@pytest.mark.parametrize("scope", [("forbidden", ["x/**"]), ("include", ["src/**"]), ("include", []), ("forbidden", [])])
def test_editing_the_stored_scope_is_tampered_for_every_operation(ws, store, scope):
    result = take(ws, store, forbidden=("secrets/**",), include=None)
    key, value = scope
    rewrite_manifest(store, result, lambda data: data.update({key: value}))
    for operation in OPERATIONS.values():
        refuse("tampered", operation, ws, store, result)

def test_a_manifest_with_a_wrong_scope_cannot_hide_a_change(ws, store):
    result = take(ws, store, forbidden=("secrets/**",))
    rewrite_manifest(store, result, lambda data: data.update(forbidden=["**"]))
    refuse("tampered", diff, ws, store, result)

def test_a_non_string_forbidden_item_is_a_bad_config_not_a_stored_scope(ws, store):
    refuse("bad_config", take, ws, store, forbidden=("a", 1))
    assert leftovers(store) == []

# ---------- remove_snapshot ----------

def test_remove_snapshot_deletes_the_snapshot(ws, store):
    result = take(ws, store)
    assert snap.remove_snapshot(store, result.id) is None
    assert leftovers(store) == []
    refuse("unknown_snapshot", snap.verify_snapshot, store, result.id)

def test_remove_snapshot_leaves_other_snapshots_alone(ws, tmp_path, store):
    first = take(ws, store, include=("src/**",))
    second = take(ws, store, include=("tests/**",))
    snap.remove_snapshot(store, first.id)
    assert leftovers(store) == [second.id]
    assert snap.verify_snapshot(store, second.id).id == second.id

def test_the_same_content_can_be_snapshotted_again_after_removal(ws, store):
    first = take(ws, store)
    snap.remove_snapshot(store, first.id)
    assert take(ws, store).id == first.id

@pytest.mark.parametrize("snapshot_id", ["", "abc", "../x", "A" * 64, "g" * 64, None, 5, "0" * 63, "0" * 65])
def test_remove_snapshot_refuses_a_bad_id(ws, store, snapshot_id):
    take(ws, store)
    refuse("unknown_snapshot", snap.remove_snapshot, store, snapshot_id)
    assert len(leftovers(store)) == 1

def test_remove_snapshot_of_an_unknown_id_is_unknown_snapshot(ws, store):
    take(ws, store)
    refuse("unknown_snapshot", snap.remove_snapshot, store, "0" * 64)

def test_remove_snapshot_also_removes_a_tampered_snapshot(ws, store):
    result = take(ws, store)
    overwrite(stored(store, result, "src/app.py"), b"evil")
    snap.remove_snapshot(store, result.id)
    assert leftovers(store) == []

def test_remove_snapshot_never_follows_a_symlink_to_a_directory(ws, tmp_path, store):
    result = take(ws, store)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_bytes(b"1")
    os.symlink(outside, Path(store) / result.id / "files" / "link")
    snap.remove_snapshot(store, result.id)
    assert (outside / "keep.txt").read_bytes() == b"1"

def test_remove_snapshot_refuses_a_snapshot_id_that_is_a_symlink(ws, tmp_path, store):
    take(ws, store)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_bytes(b"1")
    os.symlink(outside, Path(store) / ("a" * 64))
    refuse("tampered", snap.remove_snapshot, store, "a" * 64)
    assert (outside / "keep.txt").read_bytes() == b"1"

def test_remove_snapshot_on_a_missing_store_is_unknown_snapshot(tmp_path):
    refuse("unknown_snapshot", snap.remove_snapshot, tmp_path / "nowhere", "0" * 64)

def test_remove_snapshot_that_cannot_delete_everything_is_refused(ws, store):
    result = take(ws, store)
    files = Path(store) / result.id / "files"
    files.chmod(0o500)
    try:
        refuse("tampered", snap.remove_snapshot, store, result.id)
    finally:
        files.chmod(0o700)
