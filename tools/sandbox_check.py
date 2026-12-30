"""Kiểm chứng sandbox bằng Docker thật (bước C3c). Chạy tay, không thuộc bộ test.

    python -m tools.sandbox_check --image sha256:<id> --docker-host unix:///<socket> --root <thư mục> [nhóm ...]

Nhóm: preflight isolation limits lifecycle recover gateway (mặc định: tất cả, theo thứ tự). Mỗi lần chạy tạo một thư mục con
mới trong `--root`. Script chỉ xóa container do chính nó tạo (nhãn `harness-run` là của lần chạy này, hoặc đúng ID đã ghi
lại); không `prune`, không tải image, không dùng mạng. Danh sách container được so trước và sau. Nhóm `isolation` có ca hỏng
thì dừng ngay. Mã thoát: 0 mọi ca đạt, 1 có ca hỏng, 2 sai dòng lệnh.
"""

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from harness.approvals import ApprovalQueue
from harness.auditlog import AuditLog, verify
from harness.gateway import ToolGateway
from harness.policy import load_policy
from harness.policy_engine import EngineContext
from harness.roles import Role
from harness.sandbox import DockerSandbox, SandboxError
from harness.sandbox_config import load_sandbox
from harness.schema import AgentAction

ROOT = Path(__file__).resolve().parent.parent
PYTHON = "/usr/local/bin/python"
PROGRAMS = {"python": PYTHON, "pytest": "/usr/local/bin/pytest", "absent": "/usr/local/bin/absent-program"}
MARKER = ".harness-c3-check"
MIB = 1024 * 1024
_ID = re.compile(r"[0-9a-f]{64}")
PROBE = r'''
import errno, fcntl, json, os, resource, secrets, shutil, socket, struct, subprocess, tempfile
out = {}
status = dict(line.split(":", 1) for line in open("/proc/self/status") if ":" in line)
out["status"] = {key: status[key].strip() for key in ("Uid", "Gid", "Groups", "CapEff", "CapPrm", "CapInh", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp")}
out["environ"] = sorted(item.split("=", 1)[0] for item in open("/proc/self/environ").read().split("\0") if item)
def write(folder):
    # Tên ngẫu nhiên, tạo độc quyền: không bao giờ ghi đè hay xóa tệp có sẵn.
    path = os.path.join(folder, "probe-" + secrets.token_hex(16))
    try:
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except OSError as exc:
        return errno.errorcode.get(exc.errno, str(exc.errno))
    os.unlink(path)
    return "written"
mounts, kinds = {}, {}
for line in open("/proc/self/mountinfo"):
    fields = line.split()
    mounts[fields[4]] = fields[5].split(",")
    kinds[fields[4]] = fields[fields.index("-") + 1]
out["mounts"] = mounts
known = {"/", "/work", "/tmp", "/etc/resolv.conf", "/etc/hostname", "/etc/hosts", "/usr/sbin/docker-init"}
out["unknown_mounts"] = sorted(path for path in mounts if path not in known and path.split("/")[1] not in ("proc", "sys", "dev"))
out["tmp_kind"] = kinds.get("/tmp")
out["mqueue"] = [kinds.get("/dev/mqueue"), os.listdir("/dev/mqueue") if os.path.isdir("/dev/mqueue") else []]
if out["unknown_mounts"] or out["tmp_kind"] != "tmpfs":
    # Mount lạ hoặc `/tmp` không phải tmpfs riêng có thể là thư mục của máy: chỉ báo, không thử ghi gì.
    print(json.dumps(out))
    raise SystemExit(0)
folders = ("/", "/etc", "/usr", "/var/tmp", "/home", "/root", "/run", "/dev", "/dev/shm", "/dev/mqueue", "/proc", "/sys", "/tmp", "/work")
out["writable"] = sorted(path for path in folders if os.path.isdir(path) and write(path) == "written")
out["work_write"] = write("/work")
own = tempfile.mkdtemp(prefix="probe-", dir="/tmp")
program = os.path.join(own, "true")
shutil.copy("/bin/true", program)
os.chmod(program, 0o755)
try:
    subprocess.run([program])
    out["tmp_exec"] = "ran"
except OSError as exc:
    out["tmp_exec"] = errno.errorcode.get(exc.errno)
try:
    with open(os.path.join(own, "big"), "xb") as handle:
        for _ in range(40):
            handle.write(b"x" * 1048576)
            handle.flush()
    out["tmp_fill"] = "no limit"
except OSError as exc:
    out["tmp_fill"] = errno.errorcode.get(exc.errno)
shutil.rmtree(own)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
up = []
names = [name for _, name in socket.if_nameindex()]
for name in names:
    flags = struct.unpack("16sH14s", fcntl.ioctl(sock, 0x8913, struct.pack("16sH14s", name.encode(), 0, b"")))[1]
    if flags & 1:
        up.append(name)
out["interfaces"] = sorted(names)
out["up"] = sorted(up)
out["routes"] = len(open("/proc/net/route").read().splitlines()) - 1
try:
    socket.create_connection(("192.0.2.1", 80), timeout=2)
    out["connect"] = "connected"
except OSError as exc:
    out["connect"] = errno.errorcode.get(exc.errno, type(exc).__name__)
out["host_paths"] = [path for path in ("/Users", "/host_mnt", "/private", "/Volumes", "/var/run/docker.sock", "/run/docker.sock", "/run/host-services") if os.path.exists(path)]
out["nofile"] = resource.getrlimit(resource.RLIMIT_NOFILE)
out["core"] = resource.getrlimit(resource.RLIMIT_CORE)
def cgroup(name):
    try:
        return open("/sys/fs/cgroup/" + name).read().strip()
    except OSError:
        return None
out["cgroup"] = {name: cgroup(name) for name in ("memory.max", "memory.swap.max", "pids.max", "cpu.max")}
out["pids"] = sum(name.isdigit() for name in os.listdir("/proc"))
print(json.dumps(out))
'''
FORKS = r'''
import errno, os, signal, time
children = []
result = "no limit"
for _ in range(200):
    try:
        pid = os.fork()
    except OSError as exc:
        result = errno.errorcode[exc.errno]
        break
    if pid == 0:
        time.sleep(20)
        os._exit(0)
    children.append(pid)
for pid in children:
    os.kill(pid, signal.SIGKILL)
print(result, len(children))
'''
PASSING_TEST = '''
import os

def fail(error):
    raise error

def test_only_the_allowed_files_are_visible():
    found = sorted(os.path.relpath(os.path.join(base, name), "/work") for base, _, names in os.walk("/work", onerror=fail) for name in names)
    assert found == ["workspace/src/calc.py", "workspace/tests/test_bad.py", "workspace/tests/test_good.py", "workspace/tests/test_slow.py"]
'''

class Stop(Exception):
    """Không thể tiếp tục an toàn."""

def parse_ps(text):
    """`ID TÊN TRẠNG_THÁI` mỗi dòng -> {ID: (tên, trạng thái)}. Dòng sai dạng hoặc ID trùng thì dừng, không bỏ qua."""
    found = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 3 or not _ID.fullmatch(parts[0]) or parts[0] in found:
            raise Stop("docker ps gave an unexpected line")
        found[parts[0]] = (parts[1], parts[2])
    return found

def foreign_changes(before, after):
    """Mô tả container có trước khi chạy mà nay mất hoặc đổi, và container mới còn sót."""
    changes = [f"changed or gone: {before[key][0]}" for key in before if after.get(key) != before[key]]
    return sorted(changes + [f"left behind: {after[key][0]}" for key in after if key not in before])

class Checker:
    def __init__(self, image, docker, docker_host, root):
        self.image, self.docker, self.docker_host, self.root = image, docker, docker_host, Path(root)
        self.failed = 0
        self.runs = set()
        self.ids = set()
        self.admin = self.box("admin")

    def box(self, state, **options):
        box = DockerSandbox(self.image, PROGRAMS, self.root / "state" / state, docker=self.docker,
                            **{"docker_host": self.docker_host, **options})
        self.runs.add(box.run_id)
        return box

    def check(self, name, ok, detail=""):
        self.failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail != "" else ""), flush=True)
        return ok

    def containers(self):
        code, out, _ = self.admin._admin(["ps", "-a", "--no-trunc", "--format={{.ID}} {{.Names}} {{.State}}"])
        if code != 0:
            raise Stop("docker ps failed")
        return parse_ps(out.decode("utf-8", "replace"))

    def starts(self, identities):
        """Lần khởi động gần nhất của từng container: phát hiện việc bị khởi động lại giữa chừng. None: không đọc được."""
        result = {}
        for identity in identities:
            data = self.admin._inspect(identity)[1]
            result[identity] = ((data.get("State") or {}).get("StartedAt"), data.get("RestartCount")) if data else None
        return result

    def ledger_names(self):
        """Mọi tên container mà các sandbox của lần chạy này đã ghi vào sổ."""
        names = set()
        for path in self.root.rglob("sandbox-ledger.jsonl"):
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    names.add(json.loads(line)["name"])
        return names

    def image_ok(self):
        code, out, _ = self.admin._admin(["image", "inspect", self.image])
        data = json.loads(out)[0] if code == 0 else {}
        config = data.get("Config") or {}
        same = self.check("image id matches", data.get("Id") == self.image)
        return self.check("image has no volumes and runs as 65534", not config.get("Volumes") and config.get("User") == "65534:65534") and same

    def cancel_when_running(self, before, event):
        """Đặt `event` 3 giây sau khi có container mới đang chạy (tối đa chờ 20 giây), không tính thời gian `create`."""
        def wait():
            try:
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline and not any(
                        key not in before and entry[1] == "running" for key, entry in self.containers().items()):
                    time.sleep(0.1)
                time.sleep(3)
            finally:
                event.set()
        thread = threading.Thread(target=wait)
        thread.start()
        return thread

    def source(self, name, files):
        folder = self.root / "src" / name
        folder.mkdir(parents=True)
        for path, text in files.items():
            (folder / path).write_text(text, encoding="utf-8")
        return folder

    def outcome(self, box, program, args, source, cancel=None):
        """Chạy một lần. Trả về (kết quả hoặc None, lỗi hoặc None)."""
        try:
            return box.run(program, args, source, cancel=cancel), None
        except SandboxError as exc:
            return None, exc

    def settled(self, name, box, before):
        """Sau một lần chạy: sổ hết mục chờ và danh sách container y như trước."""
        changes = foreign_changes(before, self.containers())
        self.check(f"{name}: container removed, ledger clean", not changes and box.pending() == [], "; ".join(changes))

    def seed(self, box, *, record=None, args=("-c", "import time; time.sleep(600)"), labelled=True):
        """Tạo và chạy một container bỏ dở. `record(tên)` ghi sổ trước khi tạo, đúng thứ tự của harness."""
        name = "harness-sbx-" + secrets.token_hex(8)
        if record:
            record(name)
        argv = box._create_args(name, os.path.realpath(self.root / "src/empty"), PYTHON, list(args))
        if not labelled:
            argv = [arg for arg in argv if not arg.startswith("--label=")]
        code, out, _ = box._admin(argv)
        if code != 0:
            raise Stop("a test container could not be created")
        identity = out.decode("ascii", "replace").strip()
        if not _ID.fullmatch(identity) or self.containers().get(identity, ("",))[0] != name:
            raise Stop("the new test container cannot be identified")
        self.ids.add(identity)
        if box._admin(["start", identity])[0] != 0:
            raise Stop("a test container could not be started")
        return name

    def state(self, name):
        """Trạng thái của container tên `name`, hoặc None nếu không còn."""
        return next((entry[1] for entry in self.containers().values() if entry[0] == name), None)

    def running(self, name):
        return self.state(name) == "running"

    def owned(self, identity):
        """Container này do script tạo: ID đã ghi lại, hoặc mang nhãn của lần chạy này và tên có trong sổ của nó."""
        if identity in self.ids:
            return True
        kind, data = self.admin._inspect(identity)
        try:
            labels = data["Config"]["Labels"] or {}
            name = data["Name"].lstrip("/")
        except (TypeError, KeyError):
            return False
        return kind == "exists" and labels.get("harness-sandbox") == "1" and labels.get("harness-run") in self.runs \
            and name in self.ledger_names()

    def clean(self, before):
        """Xóa container còn sót, chỉ khi chưa có trước lúc chạy và đúng là do script tạo."""
        for identity in self.containers():
            if identity not in before and self.owned(identity):
                self.admin._admin(["rm", "-f", identity])

    # ---------- các nhóm ----------

    def preflight(self):
        try:
            self.admin.check_backend()
            self.check("backend answers through docker_host", True)
        except SandboxError as exc:
            self.check("backend answers through docker_host", False, exc.code)
        source = self.source("offline", {})
        _, error = self.outcome(self.box("offline", docker_host=f"unix://{self.root}/no.sock"), "python", ["-V"], source)
        self.check("a socket that does not exist is sandbox_unavailable", error is not None and error.code == "sandbox_unavailable")
        _, error = self.outcome(self.box("no-image"), "python", ["-V"], self.root / "missing")
        self.check("a missing input directory is refused", error is not None and error.code == "bad_config", error and error.code)

    def isolation(self):
        before = self.containers()
        box = self.box("isolation")
        result, error = self.outcome(box, "python", ["/work/probe.py"], self.source("isolation", {"probe.py": PROBE}))
        self.settled("isolation", box, before)
        if not self.check("the probe ran", error is None and result.exit_code == 0, error.code if error else result.output[-600:] if result.exit_code else ""):
            return
        data = json.loads(result.output)
        status, mounts = data["status"], data["mounts"]
        if not self.check("no unexpected mounts and /tmp is a tmpfs", data["unknown_mounts"] == [] and data["tmp_kind"] == "tmpfs", (data["unknown_mounts"], data["tmp_kind"])):
            return
        self.check("uid, gid and groups are 65534 only", set((status["Uid"] + " " + status["Gid"] + " " + status["Groups"]).split()) == {"65534"}, status["Groups"])
        caps = [status[key] for key in ("CapEff", "CapPrm", "CapInh", "CapBnd", "CapAmb")]
        self.check("no capabilities at all", all(int(value, 16) == 0 for value in caps))
        self.check("no_new_privs and seccomp are on", status["NoNewPrivs"] == "1" and status["Seccomp"] == "2")
        self.check("environment holds only the fixed names", data["environ"] == ["HOME", "PATH", "PYTHONDONTWRITEBYTECODE"], data["environ"])
        self.check("root and /work are mounted read-only", "ro" in mounts["/"] and "ro" in mounts["/work"])
        self.check("docker's own init program is mounted read-only", "ro" in mounts.get("/usr/sbin/docker-init", []))
        self.check("writing /work fails", data["work_write"] in ("EROFS", "EACCES"), data["work_write"])
        # Docker vẫn gắn `/dev/mqueue` dù `--ipc=none`: người dùng chấp nhận (2026-12-22) khi nó đúng loại, bị khóa và trống.
        self.check("only /tmp and /dev/mqueue are writable", data["writable"] in (["/tmp"], ["/dev/mqueue", "/tmp"]), data["writable"])
        if "/dev/mqueue" in mounts:
            self.check("/dev/mqueue is an empty noexec, nosuid, nodev queue mount", data["mqueue"] == ["mqueue", []]
                       and {"noexec", "nosuid", "nodev"} <= set(mounts["/dev/mqueue"]), data["mqueue"])
        self.check("/tmp is noexec, nosuid, nodev", {"noexec", "nosuid", "nodev"} <= set(mounts["/tmp"]))
        self.check("a program in /tmp cannot run", data["tmp_exec"] == "EACCES", data["tmp_exec"])
        self.check("/tmp has a size limit", data["tmp_fill"] == "ENOSPC", data["tmp_fill"])
        self.check("only loopback is up and there are no routes", data["up"] in ([], ["lo"]) and data["routes"] == 0, f"{data['interfaces']} up={data['up']}")
        self.check("an outside address is unreachable", data["connect"] == "ENETUNREACH", data["connect"])
        self.check("no host folders or docker socket", data["host_paths"] == [], data["host_paths"])
        self.check("the process list is private", data["pids"] <= 5, data["pids"])
        self.check("nofile and core limits", data["nofile"] == [256, 256] and data["core"] == [0, 0])
        cgroup = data["cgroup"]
        if self.check("cgroup v2 limits are readable", None not in cgroup.values(), cgroup):
            quota, period = cgroup["cpu.max"].split()
            self.check("cgroup limits", cgroup["memory.max"] == str(box._memory) and cgroup["memory.swap.max"] == "0"
                       and cgroup["pids.max"] == str(box._pids) and quota != "max" and int(quota) == box._cpus * int(period))

    def limits(self):
        empty = self.source("limits", {"forks.py": FORKS})
        before = self.containers()
        box = self.box("memory", memory_bytes=64 * MIB)
        result, error = self.outcome(box, "python", ["-c", "x = b'x' * (300 * 1024 * 1024); print(len(x))"], empty)
        self.check("too much memory is an OOM kill", error is None and result.oom_killed and result.exit_code == 137, error.code if error else (result.exit_code, result.oom_killed))
        self.settled("memory", box, before)
        box = self.box("limits", max_output=4096)
        result, error = self.outcome(box, "python", ["-c", "raise SystemExit(137)"], empty)
        self.check("exit 137 without OOM is not reported as OOM", error is None and result.exit_code == 137 and not result.oom_killed)
        result, error = self.outcome(box, "python", ["/work/forks.py"], empty)
        words = [] if error else result.output.split()
        self.check("the process limit stops a fork loop", words[:1] == ["EAGAIN"] and int(words[1]) < box._pids, error.code if error else result.output[-200:])
        for stream in ("stdout", "stderr"):
            code = f"import sys; sys.{stream}.write('a' * 4092 + 'TAIL')"
            result, error = self.outcome(box, "python", ["-c", code], empty)
            self.check(f"{stream} exactly at the limit is kept whole", error is None and len(result.output) == 4096 and result.output.endswith("TAIL"), error.code if error else len(result.output))
            _, error = self.outcome(box, "python", ["-c", code + f"; sys.{stream}.write('b')"], empty)
            self.check(f"{stream} one byte over is output_limit", error is not None and error.code == "output_limit" and error.truncated and len(error.output) == 4096, error and error.code)
        both = "import sys\nfor _ in range(300):\n    sys.stdout.write('o' * 5)\n    sys.stderr.write('e' * 5)"
        result, error = self.outcome(box, "python", ["-c", both], empty)
        self.check("both streams are collected in full", error is None and (result.output.count("o"), result.output.count("e")) == (1500, 1500), error and error.code)
        flood = "import sys\nwhile True:\n    sys.stdout.write('o' * 999)\n    sys.stderr.write('e' * 999)"
        started = time.monotonic()
        _, error = self.outcome(box, "python", ["-c", flood], empty)
        self.check("an endless flood is stopped quickly", error is not None and error.code == "output_limit" and time.monotonic() - started < 30, error and error.code)
        self.settled("limits", box, before)

    def lifecycle(self):
        empty = self.source("lifecycle", {})
        before = self.containers()
        box = self.box("lifecycle")
        result, error = self.outcome(box, "python", ["-c", "print('hello')"], empty)
        self.check("exit 0 with its output", error is None and (result.exit_code, result.output) == (0, "hello\n"), error and error.code)
        result, error = self.outcome(box, "python", ["-c", "raise SystemExit(3)"], empty)
        self.check("exit 3 is reported", error is None and result.exit_code == 3, error and error.code)
        result, error = self.outcome(box, "absent", [], empty)
        self.check("a program missing from the image exits 127", error is None and result.exit_code == 127, error.code if error else result.exit_code)
        self.settled("normal exits", box, before)
        code = "import time; print('partial', flush=True); time.sleep(120)"
        slow = self.box("timeout", timeout=10)
        started = time.monotonic()
        _, error = self.outcome(slow, "python", ["-c", code], empty)
        self.check("timeout keeps the partial output", error is not None and (error.code, error.output) == ("timeout", "partial\n") and time.monotonic() - started < 30, error and error.code)
        self.settled("timeout", slow, before)
        event = threading.Event()
        waiter = self.cancel_when_running(before, event)
        _, error = self.outcome(box, "python", ["-c", code], empty, cancel=event)
        waiter.join()
        self.check("cancel keeps the partial output", error is not None and (error.code, error.output) == ("cancelled", "partial\n"), error and error.code)
        self.settled("cancel", box, before)

    def project(self, name, host=None):
        """Một workspace mới với policy và `sandbox.yaml` ở ngoài. Trả về (đường dẫn policy, workspace)."""
        folder = self.root / "projects" / name
        workspace = folder / "ws"
        workspace.mkdir(parents=True)
        policy = folder / "policy.yaml"
        shutil.copyfile(ROOT / "policy/dev-review.yaml", policy)
        config = folder / "sandbox.yaml"
        config.touch(mode=0o600)
        config.write_text(f"image: {self.image}\nprograms: {{pytest: /usr/local/bin/pytest}}\ndocker: {self.docker}\n"
                          f"docker_host: {host or self.docker_host}\n", encoding="utf-8")
        return policy, workspace

    def load(self, policy, workspace):
        box = load_sandbox(policy, workspace, load_policy(policy).forbidden_paths)
        self.runs.add(box.run_id)
        return box

    def command(self, name, policy, workspace, *flags):
        proc = subprocess.run([sys.executable, "-B", "-m", "harness", name, str(policy), "--workspace", str(workspace), *flags],
                              cwd=policy.parent, env={**os.environ, "PYTHONPATH": str(ROOT)}, capture_output=True, text=True, timeout=120)
        return proc.returncode, proc.stdout.split(), proc.stderr

    def recover(self):
        self.source("empty", {})
        earlier = self.admin.strays()
        code, words, _ = self.command("sandbox-status", *self.project("fresh"))
        self.check("status of a clean workspace", code == 0 and words == ["same", "0", "other", "0", "unknown", "0", "strays", str(len(earlier)), *earlier], " ".join(words))

        paths = self.project("same")
        box = self.load(*paths)
        name = self.seed(box, record=lambda n: box._append(n, "creating"))
        code, words, _ = self.command("sandbox-status", *paths)
        self.check("status lists the unfinished container", code == 0 and words[:3] == ["same", "1", name], " ".join(words))
        _, error = self.outcome(self.load(*paths), "pytest", ["--version"], self.root / "src/empty")
        self.check("a run is refused while it is pending", error is not None and error.code == "cleanup_pending", error and error.code)
        code, words, _ = self.command("sandbox-recover", *paths)
        self.check("recover removes it", code == 0 and words[:2] == ["resolved", "1"] and self.state(name) is None, " ".join(words))
        self.check("the recover log is intact", verify(paths[0].parent / "audit/sandbox-recover.log") == 2)

        paths = self.project("label")
        box, other = self.load(*paths), self.box("label-owner")
        name = self.seed(other, record=lambda n: box._append(n, "creating"))
        code, _, err = self.command("sandbox-recover", *paths)
        self.check("a container with another run label is kept", code == 1 and "cleanup_pending" in err and self.running(name))

        paths = self.project("other")
        away = self.box("other-writer", docker_host=f"unix://{self.root}/other.sock")
        box = self.load(*paths)
        away._state, away.run_id = box._state, box.run_id
        name = self.seed(box, record=lambda n: away._append(n, "creating"))
        code, words, _ = self.command("sandbox-recover", *paths, "--include-unknown")
        self.check("an entry of another endpoint is never touched", code == 1 and words[-4:] == ["other", "1", "unknown", "0"] and self.running(name), " ".join(words))

        paths = self.project("unknown")
        box = self.load(*paths)
        def without_host(value):
            line = json.dumps({"name": value, "run": box.run_id, "state": "creating"})
            box._ledger_path().write_text(line + "\n", encoding="utf-8")
        name = self.seed(box, record=without_host)
        code, _, _ = self.command("sandbox-recover", *paths)
        kept = code == 1 and self.running(name)
        code, _, _ = self.command("sandbox-recover", *paths, "--include-unknown")
        self.check("an entry without an endpoint needs --include-unknown", kept and code == 0 and self.state(name) is None)

        paths = self.project("strays")
        labelled, plain = self.seed(self.box("stray")), self.seed(self.box("plain"), labelled=False)
        code, words, _ = self.command("sandbox-status", *paths)
        self.check("strays lists only labelled containers", code == 0 and labelled in words and plain not in words, " ".join(words))
        code, words, _ = self.command("sandbox-recover", *paths)
        self.check("recover never removes strays", code == 0 and self.running(labelled) and self.running(plain))

        paths = self.project("offline", host=f"unix://{self.root}/no.sock")
        self.load(*paths)._append("harness-sbx-offline", "creating")
        code, words, _ = self.command("sandbox-status", *paths)
        self.check("status works while docker is unreachable", code == 0 and words[:2] == ["same", "1"] and words[-1] == "unavailable", " ".join(words))
        code, words, err = self.command("sandbox-recover", *paths)
        self.check("recover fails and keeps the entry while docker is unreachable", code == 1 and "sandbox_unavailable" in err and words[:4] == ["resolved", "0", "same", "1"], " ".join(words))

    def gateway(self):
        policy_path, workspace = self.project("gateway")
        files = {"workspace/src/calc.py": "X = 1\n", "workspace/tests/test_good.py": PASSING_TEST,
                 "workspace/tests/test_bad.py": "def test_bad():\n    assert 1 == 2\n",
                 "workspace/tests/test_slow.py": "import time\n\ndef test_slow():\n    time.sleep(120)\n",
                 "secrets/key.txt": "SECRET\n", "workspace/.git/config": "SECRET\n", "notes.txt": "outside\n"}
        for path, text in files.items():
            (workspace / path).parent.mkdir(parents=True, exist_ok=True)
            (workspace / path).write_text(text, encoding="utf-8")
        policy = load_policy(policy_path)
        box = self.load(policy_path, workspace)
        log_path = policy_path.parent / "run.log"
        log = AuditLog(log_path)
        gateway = ToolGateway(policy, workspace, ApprovalQueue(log, workspace), log, sandbox=box)
        context = EngineContext(agent_id="coder_1", role=Role.CODER, task_id="task_1", agents={"coder_1": Role.CODER})
        before = self.containers()

        def execute(name, cancel=None):
            action = AgentAction(action="shell.run", args={"command": ["pytest", "-q", f"workspace/tests/{name}"]})
            return gateway.execute(context, action, cancel)

        result = execute("test_good.py")
        data = json.loads(result.data) if result.data else {}
        self.check("pytest passes and sees only the allowed files", result.status.value == "executed" and data.get("exit_code") == 0, result.error or data.get("output", "")[-500:])
        result = execute("test_bad.py")
        data = json.loads(result.data) if result.data else {}
        self.check("a failing test is exit 1 with its message", data.get("exit_code") == 1 and "assert 1 == 2" in data.get("output", ""), result.error or "")
        event = threading.Event()
        waiter = self.cancel_when_running(before, event)
        result = execute("test_slow.py", event)
        waiter.join()
        self.check("a cancelled turn is reported", result.status.value == "failed" and result.error == "cancelled", result.error)
        self.settled("gateway", box, before)
        self.check("no snapshot is left", os.listdir(workspace / ".harness/sandbox/inputs") == [])
        self.check("the workspace files are unchanged", all((workspace / path).read_text(encoding="utf-8") == text for path, text in files.items()))
        self.check("the audit log is intact", verify(log_path) > 0)

GROUPS = ("preflight", "isolation", "limits", "lifecycle", "recover", "gateway")

def new_run_folder(root):
    """Thư mục con mới trong `root`. `root` phải chưa có, hoặc do script này tạo (có tệp đánh dấu)."""
    root = Path(root)
    if not root.exists():
        root.mkdir(mode=0o700)
        (root / MARKER).touch()
    elif root.is_symlink() or not (root / MARKER).is_file():
        raise Stop("the root folder exists and was not made by this script")
    return Path(os.path.realpath(tempfile.mkdtemp(prefix="run-", dir=root)))

def run(checker, groups):
    before = checker.containers()
    print(f"containers before: {sorted(entry[0] for entry in before.values())}")
    starts = checker.starts(before)
    try:
        if not checker.image_ok():
            raise Stop("this is not the expected image")
        for group in groups:
            print(f"== {group}", flush=True)
            failed = checker.failed
            getattr(checker, group)()
            if group in ("preflight", "isolation") and checker.failed != failed:
                print(f"STOP: {group} failed")
                break
    except Exception as exc:
        checker.check(f"stopped early: {type(exc).__name__}", False, str(exc)[:200])
    finally:
        checker.clean(before)
        changes = foreign_changes(before, checker.containers())
        checker.check("containers are the same as before", not changes, "; ".join(changes))
        checker.check("no earlier container was restarted", None not in starts.values() and checker.starts(before) == starts)
    return 1 if checker.failed else 0

def main(argv):
    parser = argparse.ArgumentParser(prog="python -m tools.sandbox_check")
    parser.add_argument("--image", required=True)
    parser.add_argument("--docker-host", required=True)
    parser.add_argument("--root", required=True)
    parser.add_argument("--docker", default="/usr/local/bin/docker", help="the group recover needs another program to be the first docker on PATH")
    parser.add_argument("groups", nargs="*")
    options = parser.parse_args(argv)
    if not set(options.groups) <= set(GROUPS):
        parser.error("unknown group")
    try:
        folder = new_run_folder(options.root)
        print(f"folder: {folder}")
        return run(Checker(options.image, options.docker, options.docker_host, folder), options.groups or GROUPS)
    except (Stop, SandboxError, OSError) as exc:
        print(f"stopped: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
