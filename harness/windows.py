"""Lệnh `harness` trên Windows: chạy harness trong Docker, với đúng thư mục dự án đang đứng.

Chỉ dùng thư viện chuẩn có trên Windows: phần còn lại của harness cần `fcntl` và `dir_fd`, chỉ chạy trong container. Đường dẫn xử lý
bằng `ntpath` để kiểm thử được trên mọi hệ điều hành.
"""

import hashlib
import ntpath
import os
import re
import shutil
import signal
import subprocess
import sys
from pathlib import Path

_PACKAGE = Path(__file__).resolve().parent
_IMAGE = "agent-harness"
_VOLUME = "agent-harness-home"
# Hai phím để tách khỏi container. Mặc định của Docker là `ctrl-p,ctrl-q`, làm Ctrl-P của giao diện chỉ tới sau phím kế tiếp.
_DETACH_KEYS = "ctrl-],ctrl-q"
_NO_PROJECT = ("login", "--help", "-h")

class _Stop(Exception):
    """Lý do dừng, in cho người dùng."""

def _key(folder):
    """Dạng so sánh được của một thư mục: không phân biệt hoa thường, luôn kết thúc bằng một dấu gạch."""
    return ntpath.normcase(folder).rstrip("\\") + "\\"

def find_project(start, home, exists):
    """Thư mục có `harness.yaml`, hoặc gốc kho git; không có thì chính `start`. Không bao giờ tới thư mục của người dùng."""
    folder = start
    while ntpath.dirname(folder) != folder and _key(folder) != _key(home):
        if exists(ntpath.join(folder, "harness.yaml")) or exists(ntpath.join(folder, ".git")):
            return folder
        folder = ntpath.dirname(folder)
    return start

def too_wide(folder, home, package):
    """Cả ổ đĩa, thư mục của người dùng hay thư mục bao quanh nó, hoặc nơi có mã của chính harness."""
    return (ntpath.dirname(folder) == folder or _key(home).startswith(_key(folder))
            or _key(package).startswith(_key(folder)) or _key(folder).startswith(_key(package)))

def _container_path(folder):
    """`C:\\code\\app` thành `/c/code/app`. Mỗi dự án giữ đường dẫn riêng, nên "luôn cho phép" chỉ được nhớ cho một dự án."""
    drive, rest = ntpath.splitdrive(folder)
    return f"/{drive[0].lower()}{rest.replace(chr(92), '/')}".rstrip("/")

def image_tag(package):
    """Mã băm của mã nguồn và Dockerfile: cập nhật harness thì tag đổi và image được dựng lại."""
    digest = hashlib.sha256()
    for path in sorted(path for path in Path(package).rglob("*") if path.is_file() and "__pycache__" not in path.parts):
        digest.update(f"{path.relative_to(package).as_posix()}\0{hashlib.sha256(path.read_bytes()).hexdigest()}\n".encode())
    return digest.hexdigest()[:16]

def docker_arguments(image, project, start, args, terminal):
    mounted = [] if project is None else ["-v", f"{project}:{_container_path(project)}", "-w", _container_path(start)]
    tty = ["-it", "--detach-keys", _DETACH_KEYS] if terminal else ["-i"]
    return ["run", "--rm", *tty, "--init", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--security-opt", f"seccomp={_PACKAGE / 'docker' / 'seccomp.json'}", "-v", f"{_VOLUME}:/home/node", *mounted, image, *args]

def _place(args):
    """(thư mục dự án, thư mục đang đứng); `None` cho lệnh không cần dự án."""
    if args and args[0] in _NO_PROJECT:
        return None, None
    start, home = os.getcwd(), os.path.expanduser("~")
    if not re.match(r"[A-Za-z]:\\", start):
        raise _Stop("open a folder on a drive such as C: first")
    project = find_project(start, home, os.path.lexists)
    if too_wide(project, home, str(_PACKAGE)):
        raise _Stop("go into the folder of one project first, for example: cd C:\\code\\my-app")
    return project, start

def _find_docker(project):
    # Mặc định Windows tìm chương trình trong thư mục đang đứng trước: một `docker.exe` trong dự án sẽ được chạy ngoài container.
    os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
    docker = shutil.which("docker")
    if docker is None:
        raise _Stop("install Docker Desktop first: https://www.docker.com/products/docker-desktop/")
    if not ntpath.isabs(docker) or (project is not None and _key(docker).startswith(_key(project))):
        raise _Stop("the docker program must not come from the project")
    return docker

def _prepare_image(docker):
    """Tên image khớp bản harness đang cài; dựng nếu chưa có, rồi bỏ các bản cũ."""
    tag = image_tag(_PACKAGE)
    listed = subprocess.run([docker, "image", "ls", _IMAGE, "--format", "{{.Tag}}"], capture_output=True, text=True).stdout.split()
    if tag not in listed:
        print("Preparing the harness in Docker. The first time this downloads about 500 MB.", flush=True)
        if subprocess.run([docker, "build", "-t", f"{_IMAGE}:{tag}", "-f", str(_PACKAGE / "docker" / "Dockerfile"), str(_PACKAGE)]).returncode != 0:
            raise _Stop("the image could not be built; check the internet connection and try again")
        for old in listed:
            if old != "<none>":
                subprocess.run([docker, "image", "rm", f"{_IMAGE}:{old}"], capture_output=True)
    return f"{_IMAGE}:{tag}"

def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        project, start = _place(args)
        docker = _find_docker(project)
        if subprocess.run([docker, "version"], capture_output=True).returncode != 0:
            raise _Stop("Docker is not running; start Docker Desktop, wait until it is ready, and try again")
        image = _prepare_image(docker)
    except _Stop as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    os.environ["DOCKER_CLI_HINTS"] = "false"
    # Ctrl-C là của chương trình trong container.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    return subprocess.run([docker, *docker_arguments(image, project, start, args, sys.stdin.isatty() and sys.stdout.isatty())]).returncode
