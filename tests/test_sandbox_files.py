import base64
import dataclasses
import os
import stat
import threading
import time
import pytest
from fake_docker import FakeDocker
from harness import sandbox as sb

IMAGE = "python@sha256:" + "b" * 64
PROGRAMS = {"python": "/usr/local/bin/python"}
GIB = 1024 ** 3
MARKER = "MARKER_do_not_repeat"
# Chương trình trong container giả: `put(đích, dữ liệu)` ghi một tệp qua mount.
PUT = """
def put(path, data):
    top, rest = path[1:].split("/", 1)
    with open(os.path.join(mounts["/" + top], rest), "wb") as handle:
        handle.write(data)
"""
MAKES_ONE = 'put("/out/a.mp4", b"video")'

@pytest.fixture
def fake(tmp_path):
    return FakeDocker(tmp_path / "bin")

@pytest.fixture
def src(tmp_path):
    path = tmp_path / "input"
    path.mkdir()
    return path

@pytest.fixture
def clip(tmp_path):
    path = tmp_path / "clip"
    path.write_bytes(b"original")
    return path

@pytest.fixture
def folder(tmp_path):
    path = tmp_path / "result"
    path.mkdir()
    return path

def make(tmp_path, fake, **kwargs):
    return sb.DockerSandbox(IMAGE, PROGRAMS, tmp_path / "state", docker=str(fake.path), **{"timeout": 5, **kwargs})

def output(folder, names=("a.mp4",), **kwargs):
    options = {"max_file_bytes": 1000, "max_total_bytes": 5000, "min_free_bytes": 1, "free_bytes": lambda path: 10 ** 9}
    return sb.Output(folder, names, **{**options, **kwargs})

def refuse(code, fn, *args, **kwargs):
    with pytest.raises(sb.SandboxError) as info:
        fn(*args, **kwargs)
    assert info.value.code == code
    return info.value

def does(fake, script, **config):
    fake.configure(script=PUT + script, **config)

def mounts(fake):
    created = next(argv for argv in fake.argvs() if argv[0] == "create")
    return [token for token in created if token.startswith("--mount=")]

def left(folder):
    return sorted(os.path.relpath(os.path.join(top, name), folder) for top, folders, files in os.walk(folder) for name in (*folders, *files))

# ---------- trần cho media ----------

def test_the_media_limits_are_the_ones_the_owner_chose():
    limits = sb.media_limits(11, 11)
    assert (limits["memory_bytes"], limits["pids"], limits["timeout"]) == (2 * GIB, 256, 1800)

@pytest.mark.parametrize("host, docker, cpus", [(11, 11, 8), (10, 10, 8), (9, 9, 7), (4, 4, 2), (3, 3, 1), (2, 2, 1), (1, 1, 1), (11, 4, 4), (32, 32, 8)])
def test_media_leaves_two_cpus_for_the_computer_and_uses_at_most_eight(host, docker, cpus):
    assert sb.media_limits(host, docker)["cpus"] == cpus

def test_the_media_limits_are_accepted_by_the_sandbox(tmp_path, fake, src):
    make(tmp_path, fake, **sb.media_limits(11, 11)).run("python", [], src)
    created = next(argv for argv in fake.argvs() if argv[0] == "create")
    assert {"--cpus=8", "--pids-limit=256", f"--memory={2 * GIB}", f"--memory-swap={2 * GIB}"} <= set(created)

# ---------- tệp vào ----------

def test_a_run_without_files_mounts_only_the_work_folder(tmp_path, fake, src):
    make(tmp_path, fake).run("python", [], src)
    assert mounts(fake) == [f"--mount=type=bind,src={src},dst=/work,readonly,bind-recursive=disabled"]

def test_input_files_are_mounted_read_only_in_order_of_name(tmp_path, fake, src, clip):
    other = tmp_path / "other"
    other.write_bytes(b"x")
    make(tmp_path, fake).run("python", [], src, inputs={"b.mp4": clip, "a.png": other})
    assert mounts(fake)[1:] == [f"--mount=type=bind,src={other},dst=/in/a.png,readonly,bind-recursive=disabled",
                                f"--mount=type=bind,src={clip},dst=/in/b.mp4,readonly,bind-recursive=disabled"]

@pytest.mark.parametrize("name", ["", ".", "..", ".hidden", "-i", "a/b", "a b.mp4", "a,readonly=false", "a=b", "a\n", "é.mp4", "a" * 129, None, 5])
def test_an_input_name_that_is_not_plain_is_a_bad_config(tmp_path, fake, src, clip, name):
    refuse("bad_config", make(tmp_path, fake).run, "python", [], src, inputs={name: clip})
    assert fake.calls() == []

@pytest.mark.parametrize("value", [[], "clip", 5])
def test_inputs_that_are_not_a_mapping_are_a_bad_config(tmp_path, fake, src, value):
    refuse("bad_config", make(tmp_path, fake).run, "python", [], src, inputs=value)

def test_too_many_inputs_are_a_bad_config(tmp_path, fake, src, clip):
    box = make(tmp_path, fake)
    box.run("python", [], src, inputs={f"{n}.png": clip for n in range(64)})
    refuse("bad_config", box.run, "python", [], src, inputs={f"{n}.png": clip for n in range(65)})

@pytest.mark.parametrize("path", ["clip", "/a/../clip", "/a,b", "/a b", None, 5, "/none/clip"])
def test_an_input_path_that_cannot_be_used_is_a_bad_config(tmp_path, fake, src, path):
    refuse("bad_config", make(tmp_path, fake).run, "python", [], src, inputs={"a.mp4": path})

def test_an_input_that_is_a_symlink_is_a_bad_config(tmp_path, fake, src, clip):
    (tmp_path / "link").symlink_to(clip)
    refuse("bad_config", make(tmp_path, fake).run, "python", [], src, inputs={"a.mp4": tmp_path / "link"})

def test_an_input_that_is_a_folder_is_a_bad_config(tmp_path, fake, src):
    refuse("bad_config", make(tmp_path, fake).run, "python", [], src, inputs={"a.mp4": src})

# ---------- cấu hình tệp ra ----------

def test_the_result_and_scratch_folders_are_the_only_writable_mounts(tmp_path, fake, src, clip, folder):
    does(fake, MAKES_ONE)
    make(tmp_path, fake).run("python", [], src, inputs={"b.mp4": clip}, output=output(folder))
    assert [mount for mount in mounts(fake) if "readonly" not in mount] == [
        f"--mount=type=bind,src={folder}/files,dst=/out,bind-recursive=disabled",
        f"--mount=type=bind,src={folder}/scratch,dst=/scratch,bind-recursive=disabled"]

def test_the_container_user_can_write_to_both_folders(tmp_path, fake, src, folder):
    does(fake, """
modes = [oct(os.stat(mounts[name]).st_mode & 0o777) for name in ("/out", "/scratch")]
put("/out/a.mp4", repr(modes).encode())
""")
    old = os.umask(0o077)
    try:
        made = make(tmp_path, fake).run("python", [], src, output=output(folder)).files[0]
    finally:
        os.umask(old)
    assert made.path.read_bytes() == b"['0o777', '0o777']"

@pytest.mark.parametrize("names", [(), "a.mp4", None, ("a/b",), ("..",), (".a",), ("a b",), (5,), ("a.mp4", "a.mp4"), ("a.mp4", "A.MP4"), tuple(f"{n}.png" for n in range(65))])
def test_output_names_that_are_not_plain_and_different_are_a_bad_config(tmp_path, fake, src, folder, names):
    refuse("bad_config", make(tmp_path, fake).run, "python", [], src, output=output(folder, names))
    assert (fake.calls(), left(folder)) == ([], [])

@pytest.mark.parametrize("name", ["max_file_bytes", "max_total_bytes", "min_free_bytes"])
@pytest.mark.parametrize("value", [0, -1, True, 1.5, None])
def test_an_output_limit_that_is_not_a_positive_integer_is_a_bad_config(tmp_path, fake, src, folder, name, value):
    refuse("bad_config", make(tmp_path, fake).run, "python", [], src, output=output(folder, **{name: value}))

def test_an_output_of_another_kind_is_a_bad_config(tmp_path, fake, src, folder):
    refuse("bad_config", make(tmp_path, fake).run, "python", [], src, output=folder)

def test_a_result_folder_that_is_not_empty_is_a_bad_config_and_is_left_alone(tmp_path, fake, src, folder):
    (folder / "mine.txt").write_bytes(b"x")
    refuse("bad_config", make(tmp_path, fake).run, "python", [], src, output=output(folder))
    assert left(folder) == ["mine.txt"]

@pytest.mark.parametrize("kind", ["missing", "symlink", "file", "relative"])
def test_a_result_folder_that_cannot_be_used_is_a_bad_config(tmp_path, fake, src, folder, kind):
    (tmp_path / "symlink").symlink_to(folder)
    (tmp_path / "file").write_bytes(b"x")
    refuse("bad_config", make(tmp_path, fake).run, "python", [], src, output=output("result" if kind == "relative" else tmp_path / kind))

def test_too_little_free_space_is_found_before_the_run(tmp_path, fake, src, folder):
    refuse("no_space", make(tmp_path, fake).run, "python", [], src, output=output(folder, min_free_bytes=100, free_bytes=lambda path: 99))
    assert ("create" in fake.subcommands(), left(folder)) == (False, [])

def test_the_real_free_space_is_used_without_a_probe(tmp_path, fake, src, folder):
    refuse("no_space", make(tmp_path, fake).run, "python", [], src, output=output(folder, min_free_bytes=2 ** 62, free_bytes=None))

# ---------- kết quả tốt ----------

def test_the_files_made_are_returned_in_order_of_name(tmp_path, fake, src, folder):
    does(fake, 'put("/out/b.png", b"12"); put("/out/a.mp4", b"video")')
    result = make(tmp_path, fake).run("python", [], src, output=output(folder, ("b.png", "a.mp4")))
    assert [(made.name, made.size, made.path.read_bytes()) for made in result.files] == [("a.mp4", 5, b"video"), ("b.png", 2, b"12")]

def test_a_result_file_cannot_be_changed(tmp_path, fake, src, folder):
    does(fake, MAKES_ONE)
    made = make(tmp_path, fake).run("python", [], src, output=output(folder)).files[0]
    with pytest.raises(dataclasses.FrozenInstanceError):
        made.size = 1

def test_a_run_without_an_output_returns_no_files(tmp_path, fake, src):
    assert make(tmp_path, fake).run("python", [], src).files == ()

def test_the_scratch_folder_is_emptied_after_a_good_run(tmp_path, fake, src, folder):
    does(fake, MAKES_ONE + '; os.mkdir(mounts["/scratch"] + "/parts"); put("/scratch/parts/1.ts", b"part")')
    make(tmp_path, fake).run("python", [], src, output=output(folder))
    assert left(folder) == ["files", "files/a.mp4"]

def test_the_files_are_checked_only_after_the_container_is_gone(tmp_path, fake, src, folder, monkeypatch):
    does(fake, MAKES_ONE)
    box, seen, real = make(tmp_path, fake), [], sb._collect
    monkeypatch.setattr(sb, "_collect", lambda *args: seen.append(fake.containers()) or real(*args))
    box.run("python", [], src, output=output(folder))
    assert seen == [[]]

# ---------- kết quả bị từ chối ----------

BAD = {
    "missing": "pass",
    "empty": 'put("/out/a.mp4", b"")',
    "undeclared": MAKES_ONE + '; put("/out/b.mp4", b"x")',
    "hidden": MAKES_ONE + '; put("/out/.b", b"x")',
    "symlink": 'os.symlink("/etc/hosts", mounts["/out"] + "/a.mp4")',
    "fifo": 'os.mkfifo(mounts["/out"] + "/a.mp4")',
    "folder": 'os.mkdir(mounts["/out"] + "/a.mp4")',
    "hardlink": MAKES_ONE + '; os.link(mounts["/out"] + "/a.mp4", mounts["/scratch"] + "/twin")',
}

@pytest.mark.parametrize("script", BAD.values(), ids=BAD.keys())
def test_a_result_that_is_not_what_was_declared_is_refused_and_removed(tmp_path, fake, src, folder, script):
    does(fake, script)
    refuse("bad_output", make(tmp_path, fake).run, "python", [], src, output=output(folder))
    assert left(folder) == []

def test_one_bad_file_refuses_the_good_ones_too(tmp_path, fake, src, folder):
    does(fake, MAKES_ONE + '; os.symlink("/etc/hosts", mounts["/out"] + "/b.mp4")')
    refuse("bad_output", make(tmp_path, fake).run, "python", [], src, output=output(folder, ("a.mp4", "b.mp4")))
    assert left(folder) == []

def test_what_the_program_printed_comes_with_a_refused_result(tmp_path, fake, src, folder):
    does(fake, "pass", stdout_b64=base64.b64encode(b"Invalid argument").decode())
    assert refuse("bad_output", make(tmp_path, fake).run, "python", [], src, output=output(folder)).output == "Invalid argument"

def test_an_error_does_not_repeat_the_name_of_a_file(tmp_path, fake, src, folder):
    does(fake, MAKES_ONE + f'; put("/out/{MARKER}", b"x")')
    error = refuse("bad_output", make(tmp_path, fake).run, "python", [], src, output=output(folder))
    assert MARKER not in str(error)

def test_a_program_that_failed_gives_its_exit_code_and_no_files(tmp_path, fake, src, folder):
    does(fake, MAKES_ONE, exit_code=3)
    result = make(tmp_path, fake).run("python", [], src, output=output(folder))
    assert (result.exit_code, result.files, left(folder)) == (3, (), [])

@pytest.mark.parametrize("exit_code", [0, 1, 137])
def test_running_out_of_memory_is_its_own_error(tmp_path, fake, src, folder, exit_code):
    does(fake, MAKES_ONE, oom=True, exit_code=exit_code, stdout_b64=base64.b64encode(b"frame 10").decode())
    error = refuse("out_of_memory", make(tmp_path, fake).run, "python", [], src, output=output(folder))
    assert (error.output, left(folder)) == ("frame 10", [])

def test_a_run_without_an_output_still_reports_memory_as_before(tmp_path, fake, src):
    fake.configure(oom=True, exit_code=137)
    assert make(tmp_path, fake).run("python", [], src).oom_killed is True

# ---------- trần dung lượng ----------

def test_a_file_of_exactly_the_limit_is_accepted(tmp_path, fake, src, folder):
    does(fake, MAKES_ONE)
    assert make(tmp_path, fake).run("python", [], src, output=output(folder, max_file_bytes=5, max_total_bytes=5)).files[0].size == 5

@pytest.mark.parametrize("limit", ["max_file_bytes", "max_total_bytes"])
def test_a_file_one_byte_over_a_limit_is_refused(tmp_path, fake, src, folder, limit):
    does(fake, MAKES_ONE)
    refuse("too_large", make(tmp_path, fake).run, "python", [], src, output=output(folder, **{limit: 4}))
    assert left(folder) == []

# Ghi rồi chờ tới khi bị dừng: không dừng thì bộ test thấy `timeout` chứ không phải mã mong đợi.
WAIT = "\nwhile not killed(): time.sleep(0.02)\n"

GROWS = {
    "the result": 'put("/out/a.mp4", b"x" * 5001)',
    "scratch": 'put("/scratch/part", b"x" * 5001)',
    "a folder in scratch": 'os.makedirs(mounts["/scratch"] + "/a/b"); put("/scratch/a/b/part", b"x" * 5001)',
    "both together": 'put("/out/a.mp4", b"x" * 900); put("/scratch/part", b"x" * 4101)',
    "one result file": 'put("/out/a.mp4", b"x" * 1001)',
    "too many files": '[put(f"/scratch/{n}", b"") for n in range(1001)]',
    "too many folders": '[os.mkdir(mounts["/scratch"] + f"/{n}") for n in range(1001)]',
    "folders too deep": 'os.makedirs(mounts["/scratch"] + "/a" * 20)',
}

@pytest.mark.parametrize("script", GROWS.values(), ids=GROWS.keys())
def test_a_run_that_goes_over_a_limit_is_stopped_while_it_runs(tmp_path, fake, src, folder, script):
    does(fake, script + WAIT)
    refuse("too_large", make(tmp_path, fake, timeout=20).run, "python", [], src, output=output(folder))
    assert ("kill" in fake.subcommands(), fake.containers(), left(folder)) == (True, [], [])

def test_a_run_is_stopped_when_the_disk_fills_up_out_of_sight(tmp_path, fake, src, folder):
    # Tệp đã xóa mà còn mở vẫn chiếm đĩa nhưng không thấy trong thư mục.
    does(fake, 'put("/scratch/started", b"")' + WAIT)
    free = lambda path: 99 if os.path.exists(folder / "scratch/started") else 10 ** 9
    refuse("no_space", make(tmp_path, fake, timeout=20).run, "python", [], src, output=output(folder, min_free_bytes=100, free_bytes=free))
    assert ("kill" in fake.subcommands(), left(folder)) == (True, [])

def test_a_locked_folder_in_scratch_stops_the_run_and_is_removed(tmp_path, fake, src, folder):
    does(fake, 'os.makedirs(mounts["/scratch"] + "/a/b"); os.chmod(mounts["/scratch"] + "/a", 0)' + WAIT)
    refuse("bad_output", make(tmp_path, fake, timeout=20).run, "python", [], src, output=output(folder))
    assert left(folder) == []

def test_a_file_that_disappears_while_it_is_measured_is_no_problem(tmp_path, fake, src, folder):
    does(fake, """
for n in range(200):
    put("/scratch/part", b"x")
    os.unlink(mounts["/scratch"] + "/part")
""" + MAKES_ONE)
    assert make(tmp_path, fake, timeout=20).run("python", [], src, output=output(folder)).exit_code == 0

def test_a_measured_folder_may_lose_files_or_be_gone(tmp_path):
    for name in ("a", "b"):
        (tmp_path / name).write_bytes(b"12")
    sizes = sb._sizes(tmp_path)
    first = next(sizes)
    for name in ("a", "b"):
        (tmp_path / name).unlink()
    assert (first, list(sizes), list(sb._sizes(tmp_path / "none"))) == (2, [], [])

def test_files_after_one_that_disappeared_are_still_measured(tmp_path):
    for number in range(1, 21):
        (tmp_path / str(number)).write_bytes(b"x" * number)
    sizes = sb._sizes(tmp_path)
    first = next(sizes)
    gone = [number for number in range(2, 21, 2) if number != first]
    for number in gone:
        (tmp_path / str(number)).unlink()
    assert sorted([first, *sizes]) == [number for number in range(1, 21) if number not in gone]

def test_a_part_may_be_bigger_than_one_result_may_be(tmp_path, fake, src, folder):
    does(fake, 'put("/scratch/part", b"x" * 1500); ' + MAKES_ONE)
    assert make(tmp_path, fake).run("python", [], src, output=output(folder)).files[0].size == 5

def test_the_limits_are_checked_again_at_the_end(folder):
    (folder / "files").mkdir()
    (folder / "files/a.mp4").write_bytes(b"x" * 1001)
    refuse("too_large", sb._collect, output(folder), str(folder))

@pytest.mark.parametrize("target", ["", "/big"], ids=["folder", "file"])
def test_a_link_in_scratch_is_not_followed_when_measuring_or_removing(tmp_path, fake, src, folder, target):
    outside = tmp_path / "outside"
    outside.mkdir()
    outside.chmod(0o755)
    (outside / "big").write_bytes(b"x" * 9000)
    does(fake, MAKES_ONE + f'; os.symlink({str(outside) + target!r}, mounts["/scratch"] + "/link")')
    make(tmp_path, fake).run("python", [], src, output=output(folder))
    assert (os.listdir(outside), stat.S_IMODE(outside.stat().st_mode), left(folder)) == (["big"], 0o755, ["files", "files/a.mp4"])

# ---------- dừng giữa chừng ----------

def test_a_timeout_leaves_no_files(tmp_path, fake, src, folder):
    does(fake, MAKES_ONE + WAIT)
    refuse("timeout", make(tmp_path, fake, timeout=1).run, "python", [], src, output=output(folder))
    assert left(folder) == []

def test_a_cancel_leaves_no_files(tmp_path, fake, src, folder):
    does(fake, MAKES_ONE + WAIT)
    cancel, codes = threading.Event(), []
    box = make(tmp_path, fake, timeout=20)
    thread = threading.Thread(target=lambda: codes.append(refuse("cancelled", box.run, "python", [], src, cancel=cancel, output=output(folder)).code))
    thread.start()
    deadline = time.monotonic() + 10
    while not (folder / "files/a.mp4").exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    cancel.set()
    thread.join(10)
    assert (codes, left(folder)) == (["cancelled"], [])

def test_files_stay_when_the_container_may_still_be_writing(tmp_path, fake, src, folder):
    does(fake, MAKES_ONE, rm_noop=True)
    refuse("cleanup_pending", make(tmp_path, fake).run, "python", [], src, output=output(folder))
    assert "files/a.mp4" in left(folder)

def test_a_busy_sandbox_does_not_touch_the_result_folder(tmp_path, fake, src, folder):
    does(fake, MAKES_ONE + WAIT)
    first, second = make(tmp_path, fake, timeout=3), make(tmp_path, fake)
    other = tmp_path / "other"
    other.mkdir()
    thread = threading.Thread(target=lambda: refuse("timeout", first.run, "python", [], src, output=output(folder)))
    thread.start()
    deadline = time.monotonic() + 10
    while not (folder / "files/a.mp4").exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    refuse("busy", second.run, "python", [], src, output=output(other))
    thread.join(10)
    assert left(other) == []

def test_the_result_folder_itself_stays(tmp_path, fake, src, folder):
    before = stat.S_IMODE(folder.stat().st_mode)
    does(fake, "pass")
    refuse("bad_output", make(tmp_path, fake).run, "python", [], src, output=output(folder))
    assert stat.S_IMODE(folder.stat().st_mode) == before
