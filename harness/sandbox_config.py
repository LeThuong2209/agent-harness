"""Nạp cấu hình sandbox của chủ dự án (Giai đoạn 3, bước D3).

File `sandbox.yaml` nằm **cạnh file policy** và do chủ dự án viết: `image` (ghim digest hoặc id), `programs` (tên -> đường
dẫn tuyệt đối trong container), `docker` (tùy chọn, đường dẫn tuyệt đối; phải đúng là chương trình `docker` của máy) và `dependencies`
(tùy chọn, dấu của danh sách thư viện lúc `harness setup-tests` dựng image). Thư mục chứa
nó phải ngoài tầm với của agent: ngoài workspace, hoặc (sau khi giải symlink) trong vùng `forbidden_paths` của policy, và
**chính hai file** (policy và `sandbox.yaml`) phải khớp một mẫu vùng cấm. Mọi lỗi là `SandboxError("bad_config")` với câu cố
định, không chép nội dung file. Thiếu hoặc sai thì không dựng sandbox: không bao giờ chạy lệnh trực tiếp trên máy.
"""

import os
import shutil
import stat
import yaml
from harness.normalize import in_zone
from harness.policy import _StrictLoader
from harness.sandbox import DockerSandbox, SandboxError, check_docker_host

CONFIG_NAME = "sandbox.yaml"
MAX_CONFIG_BYTES = 64 * 1024
DEFAULT_DOCKER = "/usr/local/bin/docker"
_KEYS = frozenset({"image", "programs", "docker", "docker_host", "dependencies"})
_MODES = (0o400, 0o600)
_STATE = os.path.join(".harness", "sandbox", "state")

def _fail(detail):
    raise SandboxError("bad_config", detail)

def _read_config(path):
    """Mở một lần rồi kiểm tra trên chính descriptor đó: tệp thường, một liên kết, của người chạy, chỉ chủ sở hữu."""
    try:
        # O_NOFOLLOW: symlink cuối bị từ chối; O_NONBLOCK: FIFO không có bên ghi không làm treo.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        _fail("the sandbox configuration cannot be opened")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            _fail("the sandbox configuration must be a regular file with one link")
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) not in _MODES:
            _fail("the sandbox configuration must belong to the user and be private (mode 0600 or 0400)")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError:
        _fail("the sandbox configuration cannot be read")
    finally:
        os.close(fd)
    if len(raw) > MAX_CONFIG_BYTES:
        _fail("the sandbox configuration is too large")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        _fail("the sandbox configuration is not valid UTF-8")

def _relative_to(path, root):
    """Đường dẫn tương đối của `path` trong `root` (so bằng inode: macOS không phân biệt hoa thường), hoặc None nếu ngoài."""
    parts, current = [], path
    while True:
        try:
            if os.path.samefile(current, root):
                return "/".join(reversed(parts))
        except (FileNotFoundError, NotADirectoryError):
            # Đường dẫn chưa tồn tại (ví dụ `sandbox.yaml` còn thiếu): leo lên thư mục cha. Lỗi khác là chưa xác định, nên từ chối.
            pass
        except OSError:
            _fail("the location of the sandbox configuration cannot be checked")
        parent = os.path.dirname(current)
        if parent == current:
            return None
        parts.append(os.path.basename(current))
        current = parent

def _out_of_reach(path, workspace, forbidden):
    """Ngoài workspace thì agent không với tới qua Gateway; trong workspace thì `path` phải nằm trong vùng cấm."""
    relative = _relative_to(path, workspace)
    if relative is None:
        return True
    return in_zone(forbidden, relative)

def _check_socket(host, root, forbidden):
    """Socket của `docker_host` phải ngoài tầm agent; nếu đã có thì phải là socket của người chạy (chưa có thì để `check_backend` báo)."""
    if host is None:
        _fail("docker_host must not be empty")
    path = os.path.realpath(check_docker_host(host))
    if not _out_of_reach(path, root, forbidden):
        _fail("the docker socket must be out of the agents' reach")
    try:
        info = os.stat(path)
    except FileNotFoundError:
        return
    except OSError:
        _fail("the docker socket cannot be checked")
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
        _fail("the docker socket must be a socket that belongs to the user")

def find_docker(root):
    """Chương trình `docker` của máy, theo `PATH`; None nếu không có, hoặc nếu `PATH` dẫn vào chính dự án `root`."""
    found = shutil.which("docker")
    if found is None or not os.path.isabs(found) or any(_relative_to(path, root) is not None for path in (found, os.path.realpath(found))):
        return None
    return found

def _parse(text):
    try:
        data = yaml.load(text, Loader=_StrictLoader)
    except (yaml.YAMLError, RecursionError):
        _fail("the sandbox configuration is not valid YAML")
    if not isinstance(data, dict) or not all(isinstance(key, str) for key in data):
        _fail("the sandbox configuration must be a mapping")
    if not {"image", "programs"} <= data.keys() or not data.keys() <= _KEYS:
        _fail("the sandbox configuration must have image and programs, and no other keys except docker, docker_host and dependencies")
    return data

def load_sandbox(policy_path, workspace, forbidden):
    """Dựng `DockerSandbox` từ `sandbox.yaml` cạnh `policy_path`; `state_dir` nằm trong `<workspace>/.harness/sandbox/state`."""
    try:
        return _load(policy_path, workspace, forbidden)
    except SandboxError:
        raise
    except (ValueError, OSError, RecursionError):
        # Lỗi lạ (số hay ngày sai, NUL trong đường dẫn...): luôn là `bad_config`, không bao giờ là traceback.
        _fail("the sandbox configuration cannot be used")

def _load(policy_path, workspace, forbidden):
    root = os.path.realpath(workspace)
    if not os.path.isdir(root):
        _fail("the workspace is not a directory")
    directory = os.path.realpath(os.path.dirname(os.path.abspath(policy_path)))
    config_path = os.path.join(directory, CONFIG_NAME)
    # Policy có thể là symlink: kiểm tra đích thật của nó, không chỉ tên trong thư mục.
    policy_file = os.path.realpath(policy_path)
    if not (_out_of_reach(config_path, root, forbidden) and _out_of_reach(policy_file, root, forbidden)):
        _fail("the sandbox configuration must be out of the agents' reach")
    data = _parse(_read_config(config_path))
    docker = data.get("docker", DEFAULT_DOCKER)
    if not isinstance(docker, str) or not os.path.isabs(docker):
        _fail("docker must be an absolute path")
    if not _out_of_reach(os.path.realpath(docker), root, forbidden):
        _fail("the docker program must be out of the agents' reach")
    if docker != DEFAULT_DOCKER:
        # Tệp này có thể đi cùng một dự án tải về, nên nó không được chọn chương trình nào sẽ chạy trên máy.
        found = find_docker(root)
        if found is None or os.path.realpath(found) != os.path.realpath(docker):
            _fail("the docker program is not the one of this computer")
        docker = found
    host = data.get("docker_host")
    if "docker_host" in data:
        _check_socket(host, root, forbidden)
    return DockerSandbox(data["image"], data["programs"], os.path.join(root, _STATE), docker=docker, docker_host=host)
