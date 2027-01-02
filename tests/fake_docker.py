import json
import os
import stat
import sys
from pathlib import Path

_SCRIPT = """#!PYTHON
import base64, hashlib, json, os, subprocess, sys, time
here = os.path.dirname(os.path.abspath(__file__))

def load(name, default):
    path = os.path.join(here, name)
    return json.load(open(path)) if os.path.exists(path) else default

def save_state(state):
    path = os.path.join(here, "state.json")
    with open(path + ".tmp", "w") as handle:
        json.dump(state, handle)
    os.replace(path + ".tmp", path)

cfg = load("config.json", {})
argv = sys.argv[1:]
ledger = cfg.get("ledger")
config_dir = os.environ.get("DOCKER_CONFIG")
entry = {
    "argv": argv, "env": dict(os.environ), "pid": os.getpid(),
    "ledger": open(ledger).read() if ledger and os.path.exists(ledger) else None,
    "config_listing": sorted(os.listdir(config_dir)) if config_dir and os.path.isdir(config_dir) else None,
}
with open(os.path.join(here, "calls.jsonl"), "a") as handle:
    handle.write(json.dumps(entry) + "\\n")

def fail(message, code=1):
    sys.stderr.write(message + "\\n")
    sys.exit(code)

def killed(name):
    return load("state.json", {"containers": {}})["containers"].get(name, {}).get("killed", False)

def wait_killed(name):
    deadline = time.time() + 30
    while time.time() < deadline and not killed(name):
        time.sleep(0.02)
    sys.exit(137)

def missing_inspect(name, style):
    # Lời của `docker inspect` khi không có đối tượng. `real` là Docker 29.8 đã đo: stdout `[]`, stderr chữ thường, mã 1.
    base = "error: no such object: "
    cases = {
        "real": ("[]\\n", base + name + "\\n", 1),
        "legacy": ("", "Error: No such object: " + name + "\\n", 1),
        "mixed_case": ("[]\\n", "ERROR: No Such Object: " + name + "\\n", 1),
        "crlf": ("[]\\r\\n", base + name + "\\r\\n", 1),
        "no_newline": ("[]", base + name, 1),
        "wrong_name": ("[]\\n", base + name + "-other\\n", 1),
        "name_upper": ("[]\\n", base + name.upper() + "\\n", 1),
        "name_prefix": ("[]\\n", base + name[:-1] + "\\n", 1),
        "trailing_text": ("[]\\n", base + name + " extra\\n", 1),
        "daemon_phrase": ("", "Cannot connect to the Docker daemon (" + base + name + ")\\n", 1),
        "multiline": ("[]\\n", "warning: something\\n" + base + name + "\\n", 1),
        "extra_line_after": ("[]\\n", base + name + "\\nwarning: something\\n", 1),
        "exit_2": ("[]\\n", base + name + "\\n", 2),
        "stdout_junk": ('{"x": 1}\\n', base + name + "\\n", 1),
        "stdout_vt": ("[]\\x0b\\n", base + name + "\\n", 1),
        "lone_cr": ("[]\\n", base + name + "\\r", 1),
        "vt_end": ("[]\\n", base + name + "\\x0b\\n", 1),
        "u2028_end": ("[]\\n", base + name + "\\u2028\\n", 1),
        "double_newline": ("[]\\n", base + name + "\\n\\n", 1),
    }
    out, err, code = cases[style]
    sys.stdout.write(out)
    sys.stdout.flush()
    sys.stderr.write(err)
    sys.stderr.flush()
    sys.exit(code)

def emit(stream, data):
    stream.buffer.write(data)
    stream.buffer.flush()

if cfg.get("require_host") and os.environ.get("DOCKER_HOST") != cfg["require_host"]:
    fail("failed to connect to the docker API at unix:///var/run/docker.sock; check if the path is correct and if the daemon is running")

cmd = argv[0] if argv else ""
state = load("state.json", {"containers": {}})
containers = state["containers"]
if cmd == "info":
    if cfg.get("info_hang"):
        time.sleep(30)
    if cfg.get("info_exit"):
        fail("MARKER daemon is not running", cfg["info_exit"])
    print("27.0")
elif cmd == "image":
    if cfg.get("image_missing"):
        fail("MARKER no such image")
    print(json.dumps([{"Id": cfg.get("image_id", "sha256:" + "c" * 64), "Config": {"Volumes": cfg.get("volumes"), "User": cfg.get("user", "")}}]))
elif cmd == "create":
    if cfg.get("create_sleep"):
        time.sleep(cfg["create_sleep"])
    if cfg.get("create_exit"):
        fail("MARKER create failed", cfg["create_exit"])
    name = next(token[len("--name="):] for token in argv if token.startswith("--name="))
    labels = dict(token[len("--label="):].split("=", 1) for token in argv if token.startswith("--label="))
    if cfg.get("create_late_register"):
        code = ("import json, os, sys, time\\nhere, name, labels, delay = sys.argv[1:5]\\ntime.sleep(float(delay))\\n"
                "path = os.path.join(here, 'state.json')\\nstate = json.load(open(path)) if os.path.exists(path) else {'containers': {}}\\n"
                "state['containers'][name] = {'started': False, 'killed': False, 'labels': json.loads(labels)}\\n"
                "open(path + '.tmp', 'w').write(json.dumps(state))\\nos.replace(path + '.tmp', path)\\n")
        subprocess.Popen([sys.executable, "-c", code, here, name, json.dumps(labels), str(cfg["create_late_register"])],
                         start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(30)
    mounts = [dict(part.split("=", 1) for part in token[len("--mount="):].split(",") if "=" in part) for token in argv if token.startswith("--mount=")]
    containers[name] = {"started": False, "killed": False, "labels": labels, "mounts": {mount["dst"]: mount["src"] for mount in mounts}}
    save_state(state)
    print(cfg.get("create_output", hashlib.sha256(name.encode()).hexdigest()))
    if cfg.get("create_exit_after"):
        sys.stdout.flush()
        sys.exit(cfg["create_exit_after"])
elif cmd == "start":
    name = argv[-1]
    if name not in containers:
        fail("No such container")
    mode = cfg.get("start_mode", "ok")
    if mode == "docker_error":
        fail("MARKER docker could not start the container", 125)
    containers[name]["started"] = True
    save_state(state)
    if cfg.get("script"):
        # Việc mà chương trình trong container làm: `mounts` là nơi thật trên máy của từng đích mount.
        exec(cfg["script"], {"mounts": containers[name]["mounts"], "killed": lambda: killed(name), "os": os, "time": time})
    out = base64.b64decode(cfg.get("stdout_b64", ""))
    err = base64.b64decode(cfg.get("stderr_b64", ""))
    if mode == "ok":
        emit(sys.stdout, out)
        emit(sys.stderr, err)
        sys.exit(cfg.get("cli_exit", 0))
    if mode == "hang":
        emit(sys.stdout, out)
        wait_killed(name)
    if mode in ("flood", "flood_both"):
        chunk = b"x" * 4096
        deadline = time.time() + 20
        index = 0
        while time.time() < deadline and not killed(name):
            try:
                emit(sys.stderr if mode == "flood_both" and index % 2 else sys.stdout, chunk)
            except BrokenPipeError:
                sys.exit(141)
            index += 1
        sys.exit(137)
elif cmd == "inspect":
    name = argv[-1]
    if cfg.get("inspect_error"):
        fail("MARKER cannot connect to the Docker daemon")
    if name not in containers:
        missing_inspect(name, cfg.get("missing_style", "real"))
    box = containers[name]
    status = cfg.get("status", "exited" if box["started"] else "created")
    code = 137 if box["killed"] else cfg.get("exit_code", 0)
    labels = dict(box.get("labels", {}))
    if cfg.get("label_run"):
        labels["harness-run"] = cfg["label_run"]
    if cfg.get("label_sandbox"):
        labels["harness-sandbox"] = cfg["label_sandbox"]
    print(json.dumps([{"Name": "/" + name, "Id": hashlib.sha256(name.encode()).hexdigest(), "Config": {"Labels": labels}, "State": {
        "StartedAt": box.get("started_at"), "Status": status, "ExitCode": code, "OOMKilled": cfg.get("oom", False), "Error": "", "Running": False}}]))
elif cmd == "kill":
    if cfg.get("kill_hang"):
        time.sleep(30)
    if cfg.get("kill_exit"):
        fail("MARKER kill failed", cfg["kill_exit"])
    name = argv[-1]
    if name not in containers:
        fail("No such container")
    containers[name]["killed"] = True
    save_state(state)
elif cmd == "rm":
    name = argv[-1]
    if cfg.get("rm_exit"):
        fail("MARKER rm failed", cfg["rm_exit"])
    if cfg.get("rm_noop"):
        sys.exit(0)
    if name not in containers:
        fail("No such container")
    del containers[name]
    save_state(state)
elif argv == ["ps", "-a", "--no-trunc", "--format={{.ID}} {{.Names}} {{.State}}"]:
    # Chỉ `tools/sandbox_check.py` hỏi dạng này: mọi container, kể cả không có nhãn của harness.
    for name, box in containers.items():
        print(hashlib.sha256(name.encode()).hexdigest(), name, "exited" if box["killed"] else "running" if box["started"] else "created")
elif cmd == "ps":
    if argv != ["ps", "-a", "--filter=label=harness-sandbox=1", "--format={{.Names}}"]:
        fail("unexpected ps arguments", 2)
    for name, box in containers.items():
        if box.get("labels", {}).get("harness-sandbox") == "1":
            print(name)
    for name in cfg.get("extra_names", []):
        print(name)
elif cmd == "run":
    fail("the harness must never call docker run", 99)
else:
    fail("unknown command", 2)
"""

class FakeDocker:
    """Chương trình `docker` giả: ghi lại mọi lần gọi, giữ trạng thái container trong `state.json`."""

    def __init__(self, directory):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "docker"
        self.path.write_text(_SCRIPT.replace("PYTHON", sys.executable, 1), encoding="utf-8")
        self.path.chmod(self.path.stat().st_mode | stat.S_IXUSR)
        self._config = {}
        self.configure()

    def configure(self, **config):
        self._config.update(config)
        (self.dir / "config.json").write_text(json.dumps(self._config), encoding="utf-8")

    def calls(self):
        path = self.dir / "calls.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def argvs(self):
        return [call["argv"] for call in self.calls()]

    def subcommands(self):
        return [" ".join(argv[:2]) if argv[0] == "image" else argv[0] for argv in self.argvs()]

    def containers(self):
        path = self.dir / "state.json"
        return sorted(json.loads(path.read_text(encoding="utf-8"))["containers"]) if path.exists() else []
