"""Chạy một lệnh trong container Docker cô lập (Giai đoạn 3, bước C1).

Mỗi lần chạy: `create` (tên ngẫu nhiên đã ghi vào sổ trước), `start -a`, `inspect` (mã thoát thật), `rm -f`, rồi
`inspect` để xác nhận container đã mất. Docker thiếu hoặc daemon tắt thì dừng (`sandbox_unavailable`), không bao giờ
chạy trực tiếp trên máy. Dựng ảnh, video (M2) thêm tệp vào `/in` chỉ đọc, và hai chỗ ghi được `/out`, `/scratch` có trần dung lượng. Một khóa tệp trong `state_dir` bảo đảm chỉ một lần chạy tại một thời điểm và `recover()`
không đụng vào lần chạy đang sống. Lỗi chỉ mang mã và câu cố định: không chép gì Docker in ra, không chép đối số.
"""

import contextlib
import fcntl
import json
import math
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path
from harness.snapshot import _free_space

MAX_SANDBOX_MEMORY_BYTES = 256 * 1024 * 1024
MAX_SANDBOX_PIDS = 64
SANDBOX_TIMEOUT = 60
SANDBOX_OUTPUT_BYTES = 65536
SANDBOX_TMPFS_BYTES = 32 * 1024 * 1024
SANDBOX_NOFILE = 256
SANDBOX_ADMIN_TIMEOUT = 10
MEDIA_MEMORY_BYTES = 2 * 1024 ** 3
MEDIA_PIDS = 256
MEDIA_TIMEOUT = 1800
MEDIA_CPUS = 8
MAX_RUN_FILES = 64
_SPARE_CPUS = 2
_MAX_SECONDS = 86400
# Số mục và độ sâu tối đa trong `/out` và `/scratch`: việc đo dung lượng chạy liên tục nên phải nhanh.
_MAX_ENTRIES = 1000
_MAX_DEPTH = 16
_LATE_CREATE_WAIT = 1.0
_PATH = "/usr/local/bin:/usr/bin:/bin"
_CLI_PATH = "/usr/bin:/bin"
_DEFAULT_ENV = {"HOME": "/tmp", "PYTHONDONTWRITEBYTECODE": "1"}
_IMAGE = re.compile(r"(?:[a-z0-9][a-z0-9._/:-]*@)?sha256:[0-9a-f]{64}")
_PROGRAM_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
_PROGRAM_PATH = re.compile(r"/[A-Za-z0-9_./+-]*")
_INPUT_PATH = re.compile(r"/[A-Za-z0-9_./+-]*")
_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
_CONTAINER_ID = re.compile(r"[0-9a-f]{64}")
_DOCKER_HOST = re.compile(r"unix://(/[A-Za-z0-9_./+-]*)")
_MISSING = b"error: no such object: "
_UNKNOWN_HOST = object()
_POLL = 0.02
_CHUNK = 4096

class SandboxError(ValueError):
    def __init__(self, code, detail, *, output="", truncated=False):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail
        self.output = output
        self.truncated = truncated

@dataclass(frozen=True)
class Output:
    """Nơi nhận tệp mà chương trình làm ra. `folder` phải trống; harness tạo `files` và `scratch` trong đó."""
    folder: object
    names: tuple
    max_file_bytes: int
    max_total_bytes: int
    min_free_bytes: int
    free_bytes: object = None

@dataclass(frozen=True)
class OutputFile:
    name: str
    size: int
    path: Path

@dataclass(frozen=True)
class SandboxResult:
    exit_code: int
    output: str
    oom_killed: bool
    duration: float
    files: tuple = ()

@dataclass(frozen=True)
class PendingEntries:
    """Tên các container chờ dọn, chia theo endpoint Docker so với sandbox đang hỏi."""
    same: tuple
    other: tuple
    unknown: tuple

class _Stop(Exception):
    """Dừng giữa chừng; `abnormal` nghĩa là container có thể còn chạy, `interrupted` là `create` bị ngắt."""

    def __init__(self, code, detail, *, abnormal=False, interrupted=False, output=b"", truncated=False):
        super().__init__(code)
        self.code = code
        self.detail = detail
        self.abnormal = abnormal
        self.interrupted = interrupted
        self.output = output
        self.truncated = truncated

def _fail(code, detail):
    raise SandboxError(code, detail)

def _is_int(value):
    return type(value) is int and value >= 1

def _is_number(value):
    if type(value) not in (int, float) or value <= 0:
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False

def _is_wait(value):
    return _is_number(value) and value <= _MAX_SECONDS

def _clean(raw):
    text = raw.decode("utf-8", "replace")
    return "".join("�" if (ord(c) < 32 and c not in "\n\t") or ord(c) == 127 else c for c in text)

def _kill_group(proc):
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)
    with contextlib.suppress(Exception):
        proc.wait(timeout=2)

def check_docker_host(value):
    """Đường dẫn socket trong `unix:///đường/dẫn` (tuyệt đối, sạch), hoặc None nếu `value` là None; sai thì `bad_config`."""
    if value is None:
        return None
    match = _DOCKER_HOST.fullmatch(value) if isinstance(value, str) else None
    path = match.group(1) if match else ""
    parts = path.split("/")[1:]
    if not path or any(part in ("", ".", "..") for part in parts):
        _fail("bad_config", "docker_host must be a clean absolute unix socket address")
    return path

def _chomp(data):
    """Bỏ đúng một dấu kết dòng cuối (LF hoặc CRLF); mọi ký tự kết dòng khác giữ nguyên để so khớp từ chối chúng."""
    return data[:-2] if data.endswith(b"\r\n") else data[:-1] if data.endswith(b"\n") else data

def _is_missing(name, code, out, err):
    """Docker 29.8 thiếu đối tượng: mã 1, stdout rỗng hoặc `[]`, stderr đúng `error: no such object: <tên>` (tiền tố không phân biệt hoa thường)."""
    if code != 1 or _chomp(out) not in (b"", b"[]"):
        return False
    line = _chomp(err)
    return line[:len(_MISSING)].lower() == _MISSING and line[len(_MISSING):] == name.encode("utf-8")

def _check_programs(programs):
    if not isinstance(programs, dict) or not programs:
        _fail("bad_config", "programs must be a non-empty mapping")
    for name, path in programs.items():
        if not isinstance(name, str) or not _PROGRAM_NAME.fullmatch(name):
            _fail("bad_config", "a program name is not valid")
        if not isinstance(path, str) or not _PROGRAM_PATH.fullmatch(path) or ".." in path.split("/"):
            _fail("bad_config", "a program path is not valid")
    return dict(programs)

def _check_env(env):
    if env is None:
        return dict(_DEFAULT_ENV)
    if not isinstance(env, dict):
        _fail("bad_config", "env must be a mapping")
    for name, value in env.items():
        if not isinstance(name, str) or name == "PATH" or not _ENV_NAME.fullmatch(name):
            _fail("bad_config", "an environment name is not valid")
        if not isinstance(value, str) or any(ord(c) < 32 or ord(c) == 127 for c in value):
            _fail("bad_config", "an environment value is not valid")
    return dict(env)

def _check_path(value, name):
    try:
        path = os.fspath(value)
    except TypeError:
        _fail("bad_config", f"{name} is not a path")
    if not isinstance(path, str) or not _INPUT_PATH.fullmatch(path) or ".." in path.split("/"):
        _fail("bad_config", f"{name} is not an allowed absolute path")
    return path

def _check_folder(value, name):
    path = _check_path(value, name)
    if os.path.islink(path) or not os.path.isdir(path):
        _fail("bad_config", f"{name} is not a real directory")
    return path

def _is_file_name(name):
    return isinstance(name, str) and _FILE_NAME.fullmatch(name) is not None

def _check_inputs(inputs):
    """[(tên trong `/in`, đường dẫn trên máy), ...] theo thứ tự tên."""
    if inputs is None:
        return []
    if not isinstance(inputs, dict) or len(inputs) > MAX_RUN_FILES or not all(map(_is_file_name, inputs)):
        _fail("bad_config", "inputs must map a few plain names to files")
    found = []
    for name, value in sorted(inputs.items()):
        path = _check_path(value, "an input")
        if os.path.islink(path) or not os.path.isfile(path):
            _fail("bad_config", "an input is not a real file")
        found.append((name, path))
    return found

def _check_output(output):
    """Thư mục của `output` sau khi kiểm mọi trường; chưa ghi gì."""
    if not isinstance(output, Output):
        _fail("bad_config", "output must be an Output")
    names = output.names
    if not isinstance(names, (tuple, list)) or not 1 <= len(names) <= MAX_RUN_FILES or not all(map(_is_file_name, names)):
        _fail("bad_config", "output names must be a few plain names")
    # Hệ thống file của macOS không phân biệt hoa thường.
    if len({name.casefold() for name in names}) != len(names):
        _fail("bad_config", "output names must be different")
    if not all(map(_is_int, (output.max_file_bytes, output.max_total_bytes, output.min_free_bytes))):
        _fail("bad_config", "output limits must be integers >= 1")
    folder = _check_folder(output.folder, "the result folder")
    if os.listdir(folder):
        _fail("bad_config", "the result folder is not empty")
    return folder

def media_limits(host_cpus, docker_cpus):
    """Trần của `DockerSandbox` khi dựng ảnh, video; chừa CPU cho máy và không vượt số CPU mà Docker có."""
    return {"memory_bytes": MEDIA_MEMORY_BYTES, "cpus": max(1, min(MEDIA_CPUS, host_cpus - _SPARE_CPUS, docker_cpus)),
            "pids": MEDIA_PIDS, "timeout": MEDIA_TIMEOUT, "tmpfs_bytes": 2 * SANDBOX_TMPFS_BYTES, "nofile": 4 * SANDBOX_NOFILE}

def _sizes(folder, depth=0):
    """Kích thước của mọi mục trong `folder`, không theo symlink. Mục vừa bị gỡ thì bỏ qua; quá sâu thì coi như vô hạn."""
    if depth > _MAX_DEPTH:
        yield math.inf
        return
    with contextlib.suppress(FileNotFoundError, NotADirectoryError), os.scandir(folder) as entries:
        for entry in entries:
            if entry.is_dir(follow_symlinks=False):
                yield 0
                yield from _sizes(entry.path, depth + 1)
                continue
            with contextlib.suppress(FileNotFoundError):
                yield entry.stat(follow_symlinks=False).st_size

_OVER = {"too_large": "the files are over the size limit", "no_space": "not enough free disk space", "bad_output": "the files cannot be read"}

def _problem(output, folder):
    """Mã lỗi nếu những gì đã ghi vượt trần hoặc đĩa sắp đầy, không thì None."""
    # Tệp đã xóa mà còn mở vẫn chiếm đĩa nhưng không thấy được, nên phải xem cả chỗ trống thật.
    if _free_space(folder, output.free_bytes) < output.min_free_bytes:
        return "no_space"
    total = count = 0
    try:
        for top in ("files", "scratch"):
            for size in _sizes(os.path.join(folder, top)):
                total, count = total + size, count + 1
                if total > output.max_total_bytes or count > _MAX_ENTRIES or top == "files" and size > output.max_file_bytes:
                    return "too_large"
    except OSError:
        return "bad_output"
    return None

def _collect(output, folder):
    """Các tệp đã khai báo, chỉ khi `files` có đúng chúng và đều là tệp thường, một liên kết, không rỗng."""
    problem = _problem(output, folder)
    if problem is not None:
        _fail(problem, _OVER[problem])
    place = os.path.join(folder, "files")
    if sorted(os.listdir(place)) != sorted(output.names):
        _fail("bad_output", "the program did not make exactly the declared files")
    made = []
    for name in sorted(output.names):
        path = os.path.join(place, name)
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size == 0:
            _fail("bad_output", "a result is not a regular file with content")
        made.append(OutputFile(name, info.st_size, Path(path)))
    return tuple(made)

def _remove(folder, *names):
    for name in names:
        top = os.path.join(folder, name)
        for place, folders, _ in os.walk(top):
            for child in folders:
                path = os.path.join(place, child)
                # Chương trình có thể đã khóa thư mục của nó; `chmod` theo symlink nên phải bỏ symlink ra.
                if not os.path.islink(path):
                    with contextlib.suppress(OSError):
                        os.chmod(path, 0o700)
        shutil.rmtree(top, ignore_errors=True)

class DockerSandbox:
    def __init__(self, image, programs, state_dir, *, docker="/usr/local/bin/docker",
                 memory_bytes=MAX_SANDBOX_MEMORY_BYTES, cpus=1, pids=MAX_SANDBOX_PIDS, timeout=SANDBOX_TIMEOUT,
                 max_output=SANDBOX_OUTPUT_BYTES, tmpfs_bytes=SANDBOX_TMPFS_BYTES, nofile=SANDBOX_NOFILE,
                 admin_timeout=SANDBOX_ADMIN_TIMEOUT, env=None, docker_host=None):
        if not isinstance(image, str) or not _IMAGE.fullmatch(image):
            _fail("bad_config", "image must be pinned by digest or id")
        if not isinstance(docker, str) or not os.path.isabs(docker):
            _fail("bad_config", "docker must be an absolute path")
        for name, value in (("memory_bytes", memory_bytes), ("pids", pids), ("max_output", max_output),
                            ("tmpfs_bytes", tmpfs_bytes), ("nofile", nofile)):
            if not _is_int(value):
                _fail("bad_config", f"{name} must be an integer >= 1")
        if not _is_number(cpus):
            _fail("bad_config", "cpus must be a positive number")
        for name, value in (("timeout", timeout), ("admin_timeout", admin_timeout)):
            if not _is_wait(value):
                _fail("bad_config", f"{name} must be a positive number of seconds, at most one day")
        self._image = image
        self._docker = docker
        check_docker_host(docker_host)
        self._docker_host = docker_host
        self._programs = _check_programs(programs)
        self._env = _check_env(env)
        self._memory = memory_bytes
        self._cpus = cpus
        self._pids = pids
        self._timeout = timeout
        self._max_output = max_output
        self._tmpfs = tmpfs_bytes
        self._nofile = nofile
        self._admin_timeout = admin_timeout
        self._state = self._prepare_state(state_dir)
        self._backend_ok = False
        self.run_id = secrets.token_hex(4)

    # ---------- thư mục trạng thái, sổ, khóa ----------

    @staticmethod
    def _prepare_state(state_dir):
        try:
            if os.path.islink(state_dir):
                _fail("bad_config", "state_dir must not be a symlink")
            os.makedirs(state_dir, mode=0o700, exist_ok=True)
            return Path(state_dir)
        except (OSError, TypeError, ValueError):
            _fail("bad_config", "state_dir is not usable")

    @property
    def state_dir(self):
        return self._state

    def _ledger_path(self):
        return self._state / "sandbox-ledger.jsonl"

    def _append(self, name, state):
        line = json.dumps({"name": name, "run": self.run_id, "state": state, "host": self._docker_host}, sort_keys=True) + "\n"
        data = b"\n" + line.encode("utf-8")
        try:
            fd = os.open(self._ledger_path(), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                while data:
                    written = os.write(fd, data)
                    if written <= 0:
                        raise OSError("the ledger write made no progress")
                    data = data[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            _fail("sandbox_unavailable", "the ledger cannot be written")

    def _entries(self):
        entries = {}
        try:
            text = self._ledger_path().read_text(encoding="utf-8")
        except FileNotFoundError:
            return entries
        for line in text.splitlines():
            try:
                item = json.loads(line)
                # Thiếu `host` thì không đoán: khác mọi endpoint nên `recover` không đụng tới.
                entries[item["name"]] = {"run": item["run"], "state": item["state"], "host": item.get("host", _UNKNOWN_HOST)}
            except (ValueError, KeyError, TypeError):
                continue
        return entries

    def pending(self):
        """Tên các container đã tạo (hoặc đang tạo) mà chưa xác nhận được là đã mất."""
        return [name for name, entry in self._entries().items() if entry["state"] == "creating"]

    def pending_by_endpoint(self):
        """Chia các mục chờ dọn theo endpoint; chỉ đọc sổ, không gọi Docker và không cần khóa."""
        same, other, unknown = [], [], []
        for name, entry in self._entries().items():
            if entry["state"] != "creating":
                continue
            host = entry["host"]
            if host is not None and not isinstance(host, str):
                unknown.append(name)
            elif host == self._docker_host:
                same.append(name)
            else:
                other.append(name)
        return PendingEntries(tuple(sorted(same)), tuple(sorted(other)), tuple(sorted(unknown)))

    @contextlib.contextmanager
    def _locked(self):
        fd = os.open(self._state / "sandbox.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                held = True
            except BlockingIOError:
                held = False
            yield held
        finally:
            os.close(fd)

    # ---------- gọi Docker CLI ----------

    def _cli_env(self, config):
        env = {"PATH": _CLI_PATH, "DOCKER_CONFIG": config}
        if self._docker_host is not None:
            env["DOCKER_HOST"] = self._docker_host
        return env

    def _spawn(self, args, *, stdout, stderr):
        config = tempfile.mkdtemp(prefix="harness-docker-")
        try:
            proc = subprocess.Popen([self._docker, *args], cwd="/", stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                    env=self._cli_env(config), start_new_session=True)
        except OSError:
            shutil.rmtree(config, ignore_errors=True)
            return None, None
        return proc, config

    def _admin(self, args):
        """Lệnh quản trị ngắn. Trả về (mã thoát, stdout, stderr); mã thoát là None nếu không chạy được hoặc quá hạn."""
        proc, config = self._spawn(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc is None:
            return None, b"", b""
        try:
            try:
                out, err = proc.communicate(timeout=self._admin_timeout)
            except subprocess.TimeoutExpired:
                _kill_group(proc)
                return None, b"", b""
            return proc.returncode, out, err
        finally:
            _kill_group(proc)
            shutil.rmtree(config, ignore_errors=True)

    def _inspect(self, name):
        """Trả về (`gone`|`exists`|`unknown`, dữ liệu đã phân tích hoặc None)."""
        code, out, err = self._admin(["inspect", name])
        if code is None:
            return "unknown", None
        if code == 0:
            try:
                return "exists", json.loads(out.decode("utf-8"))[0]
            except (ValueError, IndexError, KeyError, TypeError):
                return "exists", None
        if _is_missing(name, code, out, err):
            return "gone", None
        return "unknown", None

    def _check_daemon(self):
        code, _, _ = self._admin(["info"])
        if code != 0:
            _fail("sandbox_unavailable", "the docker daemon is not available")

    def check_backend(self):
        if self._backend_ok:
            return
        self._check_daemon()
        code, out, _ = self._admin(["image", "inspect", self._image])
        if code != 0:
            _fail("sandbox_unavailable", "the sandbox image is not available")
        try:
            info = json.loads(out.decode("utf-8"))[0]
            volumes = info["Config"].get("Volumes")
            image_id = info["Id"]
        except (ValueError, IndexError, KeyError, TypeError, AttributeError):
            _fail("sandbox_unavailable", "the sandbox image cannot be inspected")
        if volumes:
            _fail("bad_config", "the sandbox image declares volumes")
        if self._image.startswith("sha256:") and image_id != self._image:
            _fail("bad_config", "the sandbox image does not match the pinned id")
        self._backend_ok = True

    # ---------- chạy ----------

    def run(self, program, args, input_dir, *, cancel=None, inputs=None, output=None):
        """`inputs` là {tên trong `/in`: tệp trên máy}; có `output` thì hết RAM là lỗi, và `files` của kết quả là các tệp đã khai báo."""
        if not isinstance(program, str) or program not in self._programs:
            _fail("unknown_program", "the program is not in the table")
        if not isinstance(args, (list, tuple)) or not all(isinstance(a, str) and "\x00" not in a for a in args):
            _fail("bad_config", "args must be a list of strings")
        source = _check_folder(input_dir, "input_dir")
        mounts = [f"--mount=type=bind,src={path},dst=/in/{name},readonly,bind-recursive=disabled" for name, path in _check_inputs(inputs)]
        folder = None if output is None else _check_output(output)
        if cancel is not None and not isinstance(cancel, threading.Event):
            _fail("bad_config", "cancel must be a threading.Event")
        if cancel is not None and cancel.is_set():
            _fail("cancelled", "the run was cancelled")
        with self._locked() as held:
            if not held:
                _fail("busy", "another run is in progress")
            waiting = self.pending_by_endpoint()
            if waiting.other or waiting.unknown:
                _fail("cleanup_pending", "a container from an earlier run belongs to another or an unknown docker endpoint")
            if waiting.same:
                _fail("cleanup_pending", "a container from an earlier run is not confirmed removed")
            self.check_backend()
            if folder is None:
                return self._execute(self._programs[program], list(args), source, cancel, mounts)
            return self._produce(self._programs[program], list(args), source, cancel, mounts, output, folder)

    def _produce(self, program_path, args, source, cancel, mounts, output, folder):
        """Một lần chạy có tệp ra. Lần nào không đạt cũng bỏ hết tệp, trừ khi container có thể còn đang ghi."""
        if _free_space(folder, output.free_bytes) < output.min_free_bytes:
            _fail("no_space", _OVER["no_space"])
        try:
            for name, place in (("files", "/out"), ("scratch", "/scratch")):
                path = os.path.join(folder, name)
                os.mkdir(path)
                # Người dùng trong container (65534) phải ghi được; `mkdir` còn bị umask bớt quyền.
                os.chmod(path, 0o777)
                mounts.append(f"--mount=type=bind,src={path},dst={place},bind-recursive=disabled")
            result = self._execute(program_path, args, source, cancel, mounts, lambda: _problem(output, folder))
            if result.oom_killed:
                raise SandboxError("out_of_memory", "the program ran out of memory", output=result.output)
            if result.exit_code != 0:
                _remove(folder, "files", "scratch")
                return result
            try:
                made = _collect(output, folder)
            except SandboxError as exc:
                raise SandboxError(exc.code, exc.detail, output=result.output) from None
            _remove(folder, "scratch")
            return replace(result, files=made)
        except BaseException as exc:
            if getattr(exc, "code", None) != "cleanup_pending":
                _remove(folder, "files", "scratch")
            raise

    def _create_args(self, name, source, program_path, args, mounts=()):
        env = [f"{key}={value}" for key, value in sorted(self._env.items())]
        return [
            "create", f"--name={name}", "--label=harness-sandbox=1", f"--label=harness-run={self.run_id}", "--pull=never",
            "--network=none", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only",
            "--user=65534:65534", "--init", "--ipc=none", "--cgroupns=private", "--log-driver=none",
            f"--memory={self._memory}", f"--memory-swap={self._memory}", f"--cpus={self._cpus}", f"--pids-limit={self._pids}",
            "--ulimit=core=0:0", f"--ulimit=nofile={self._nofile}:{self._nofile}",
            f"--tmpfs=/tmp:rw,noexec,nosuid,nodev,size={self._tmpfs},mode=1777",
            f"--mount=type=bind,src={source},dst=/work,readonly,bind-recursive=disabled", *mounts,
            "--workdir=/work", "--entrypoint=/usr/bin/env", self._image, "-i", f"PATH={_PATH}", *env, program_path, *args,
        ]

    def _execute(self, program_path, args, source, cancel, mounts, problem=None):
        started = time.monotonic()
        deadline = started + self._timeout
        name = "harness-sbx-" + secrets.token_hex(8)
        self._append(name, "creating")
        failure = None
        result = None
        try:
            try:
                result = self._attempt(name, self._create_args(name, source, program_path, args, mounts), cancel, deadline, started, problem)
            except _Stop as stop:
                failure = stop
        finally:
            gone = self._cleanup(name, failure is not None and failure.abnormal, failure is not None and failure.interrupted)
        if not gone:
            output, truncated = (failure.output, failure.truncated) if failure else (b"", False)
            raise SandboxError("cleanup_pending", "the container is not confirmed removed", output=_clean(output), truncated=truncated)
        if failure is not None:
            raise SandboxError(failure.code, failure.detail, output=_clean(failure.output), truncated=failure.truncated)
        return result

    def _attempt(self, name, create_args, cancel, deadline, started, problem):
        self._create(name, create_args, cancel, deadline)
        if cancel is not None and cancel.is_set():
            raise _Stop("cancelled", "the run was cancelled", abnormal=True)
        if time.monotonic() >= deadline:
            raise _Stop("timeout", "the run took too long", abnormal=True)
        output, truncated = self._start(name, cancel, deadline, problem)
        code, oom = self._outcome(name)
        return SandboxResult(code, _clean(output), oom, time.monotonic() - started)

    def _watch(self, proc, cancel, deadline, extra=None):
        """Chờ tiến trình xong. Trả về `done`, `timeout`, `cancelled` hoặc kết quả của `extra`."""
        while True:
            if proc.poll() is not None:
                return "done"
            if cancel is not None and cancel.is_set():
                return "cancelled"
            if time.monotonic() >= deadline:
                return "timeout"
            if extra is not None and extra():
                return "extra"
            time.sleep(_POLL)

    def _create(self, name, args, cancel, deadline):
        proc, config = self._spawn(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if proc is None:
            raise _Stop("start_failed", "docker could not be started")
        try:
            state = self._watch(proc, cancel, deadline)
            if state != "done":
                _kill_group(proc)
                code = "timeout" if state == "timeout" else "cancelled"
                raise _Stop(code, "the run did not finish", abnormal=True, interrupted=True)
            out = proc.stdout.read() if proc.stdout else b""
            if proc.returncode != 0 or not _CONTAINER_ID.fullmatch(out.decode("utf-8", "replace").strip()):
                raise _Stop("start_failed", "the container could not be created")
        finally:
            _kill_group(proc)
            shutil.rmtree(config, ignore_errors=True)

    def _start(self, name, cancel, deadline, problem):
        proc, config = self._spawn(["start", "-a", name], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc is None:
            raise _Stop("start_failed", "docker could not be started")
        buffer = bytearray()
        found = []
        flags = {"overflow": False}
        guard = threading.Lock()

        def pump(stream):
            fd = stream.fileno()
            while True:
                try:
                    chunk = os.read(fd, _CHUNK)
                except OSError:
                    return
                if not chunk:
                    return
                with guard:
                    room = self._max_output - len(buffer)
                    buffer.extend(chunk[:max(room, 0)])
                    if len(chunk) > room:
                        flags["overflow"] = True

        def over():
            if flags["overflow"]:
                return True
            code = None if problem is None else problem()
            if code is not None:
                found.append(code)
            return code is not None

        readers = [threading.Thread(target=pump, args=(stream,), daemon=True) for stream in (proc.stdout, proc.stderr)]
        for reader in readers:
            reader.start()
        try:
            state = self._watch(proc, cancel, deadline, extra=over)
        finally:
            if proc.poll() is None:
                _kill_group(proc)
            for reader in readers:
                reader.join(timeout=2)
            shutil.rmtree(config, ignore_errors=True)
        with guard:
            output, overflow = bytes(buffer), flags["overflow"]
        if found:
            raise _Stop(found[0], _OVER[found[0]], abnormal=True, output=output)
        if state == "extra" or (state == "done" and overflow):
            raise _Stop("output_limit", "the output is over the limit", abnormal=True, output=output, truncated=True)
        if state == "timeout":
            raise _Stop("timeout", "the run took too long", abnormal=True, output=output)
        if state == "cancelled":
            raise _Stop("cancelled", "the run was cancelled", abnormal=True, output=output)
        return output, False

    def _outcome(self, name):
        data = self._inspect(name)[1]
        try:
            state = data["State"]
            code = state["ExitCode"]
            oom = state["OOMKilled"]
            status = state["Status"]
        except (TypeError, KeyError):
            raise _Stop("start_failed", "the container result cannot be read") from None
        if status != "exited" or type(code) is not int or type(oom) is not bool:
            raise _Stop("start_failed", "the container did not run")
        return code, oom

    def _cleanup(self, name, abnormal, interrupted):
        """Dừng, xóa và xác nhận container đã mất. `create` bị ngắt thì làm lại sau một lúc (daemon có thể tạo muộn)."""
        gone = False
        for round_ in range(2 if interrupted else 1):
            if round_:
                time.sleep(_LATE_CREATE_WAIT)
            if abnormal:
                self._admin(["kill", name])
            self._admin(["rm", "-f", name])
            gone = self._inspect(name)[0] == "gone"
        if gone:
            self._append(name, "removed")
        return gone

    # ---------- dọn sau sự cố ----------

    def recover(self, *, include_unknown=False):
        """Dọn các container bỏ dở trong sổ, chỉ khi nhãn chủ sở hữu khớp; đang có lần chạy khác thì ném `busy`.

        Mục của endpoint Docker khác giữ nguyên và không được hỏi: daemon này không biết container đó nên sẽ báo nhầm là đã mất.
        Mục không rõ endpoint chỉ được xử lý khi `include_unknown` (chủ dự án xác nhận). Không cần image, chỉ cần daemon.
        """
        with self._locked() as held:
            if not held:
                _fail("busy", "another run is in progress")
            entries = self._entries()
            waiting = self.pending_by_endpoint()
            names = [*waiting.same, *(waiting.unknown if include_unknown else ())]
            if not names:
                return []
            self._check_daemon()
            resolved = []
            for name in names:
                kind, data = self._inspect(name)
                if kind == "gone":
                    self._append(name, "removed")
                    resolved.append(name)
                elif kind == "exists" and self._owned(data, entries[name]["run"]):
                    self._admin(["kill", name])
                    self._admin(["rm", "-f", name])
                    if self._inspect(name)[0] == "gone":
                        self._append(name, "removed")
                        resolved.append(name)
            return resolved

    @staticmethod
    def _owned(data, run):
        try:
            labels = data["Config"]["Labels"]
            return labels.get("harness-sandbox") == "1" and labels.get("harness-run") == run
        except (TypeError, KeyError, AttributeError):
            return False

    def strays(self):
        """Container có nhãn của harness nhưng không có trong sổ. Chỉ liệt kê, không xóa."""
        code, out, _ = self._admin(["ps", "-a", "--filter=label=harness-sandbox=1", "--format={{.Names}}"])
        if code != 0:
            _fail("sandbox_unavailable", "the docker daemon is not available")
        known = set(self.pending())
        return sorted(line for line in out.decode("utf-8", "replace").split() if line not in known)
