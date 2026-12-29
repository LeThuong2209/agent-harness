"""Ổ đĩa không giữ quyền tệp (ổ `C:` gắn vào container hay WSL): mọi tệp ở đó đều hiện là ai cũng ghi được.

Trên ổ như vậy harness không kiểm được ai có thể sửa cấu hình, nên hỏi chủ dự án. Câu trả lời "luôn luôn" được nhớ theo từng thư mục
trong thư mục nhà, ngoài mọi dự án: agent hay một dự án tải về không tự cấp được cho mình.
"""

import contextlib
import json
import os
import secrets
import stat
from pathlib import Path

_OTHERS_WRITE = stat.S_IWGRP | stat.S_IWOTH
_MAX_BYTES = 1_000_000

def _memory():
    return Path(os.path.expanduser("~")) / ".config" / "harness" / "trusted.json"

def open_to_others(path):
    return bool(os.stat(path).st_mode & _OTHERS_WRITE)

def keeps_permissions(folder):
    """Tạo thử một tệp riêng tư rồi xóa. Không thử được thì coi là ổ thường, tức vẫn từ chối như cũ."""
    path = Path(folder) / f".harness-check-{secrets.token_hex(8)}"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except OSError:
        return True
    try:
        return not os.fstat(fd).st_mode & _OTHERS_WRITE
    finally:
        os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(path)

def _load():
    """Các thư mục đã nhớ. Tệp mà người khác có thể đã ghi, hay không đọc được, thì coi như chưa nhớ gì."""
    try:
        fd = os.open(_memory(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & _OTHERS_WRITE:
                return []
            data = json.loads(handle.read(_MAX_BYTES))
    except (OSError, ValueError, RecursionError):
        return []
    return [item for item in data if isinstance(item, str)] if isinstance(data, list) else []

def is_trusted(folder):
    return os.path.realpath(folder) in _load()

def remember(folder):
    path = _memory()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.with_name(f"trusted-{secrets.token_hex(8)}")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(sorted({*_load(), os.path.realpath(folder)}), handle)
    os.replace(temp, path)
