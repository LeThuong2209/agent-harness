"""Hiện thay đổi của một bản nháp cho chủ dự án (Giai đoạn 3, bước F).

Nội dung và đường dẫn là của agent: mọi ký tự điều khiển bị escape, mỗi dòng nội dung có tiền tố riêng nên không giả được dòng của
harness. Dòng có ký tự bị escape được đánh dấu `|!` và gấp đôi dấu gạch chéo ngược, nên hai nội dung khác nhau không bao giờ hiện
giống nhau. Không bao giờ cắt bớt trong im lặng: tệp không hiện được trọn vẹn thì nói rõ và được đánh dấu.
"""

import difflib
import re
from harness.text import sanitize

MAX_FILE_LINES = 2000
MAX_LINE_CHARS = 2000
_PREFIX = "  | "
_ESCAPED = "  |!"
_TEST_FOLDERS = frozenset({"test", "tests", "spec", "specs", "__tests__"})
_TEST_FILE = re.compile(r"conftest\.py|test_.*\.py|.*_(test|spec)\.[a-z]+|.*\.(test|spec)\.[a-z]+")

def _mode(value):
    return f"{value:04o}"

def _lines(data):
    """Các dòng của tệp, hoặc None nếu không phải chữ. Tách đúng ở `\\n` để thiếu dấu xuống dòng cuối cũng thấy được."""
    if not data:
        return []
    try:
        return data.decode("utf-8").split("\n")
    except UnicodeDecodeError:
        return None

def exact(text):
    """(chữ in được, có escape không). Có escape thì mọi dấu gạch chéo ngược cũng được gấp đôi để đọc ngược lại được."""
    if text.isprintable():
        return text, False
    text = text.replace("\\", "\\\\")
    return sanitize(text, 12 * len(text)), True

def quoted(line):
    text, escaped = exact(line)
    return (_ESCAPED if escaped else _PREFIX) + text

def _title(change):
    """Đường dẫn đứng cuối, nên tên tệp không giả được phần quyền. `path!=` nghĩa là đường dẫn có ký tự bị escape."""
    path, escaped = exact(change.path)
    mode = ""
    if change.old_mode is None:
        mode = f"mode={_mode(change.new_mode)} "
    elif change.new_mode is not None and change.new_mode != change.old_mode:
        mode = f"mode={_mode(change.old_mode)}->{_mode(change.new_mode)} "
    return f"{change.kind} {mode}{'path!=' if escaped else 'path='}{path}"

def is_test(path):
    """Tệp test theo tên thư mục hoặc tên tệp thông dụng. Không phân biệt hoa thường, vì hệ thống file của macOS cũng vậy."""
    *folders, name = path.casefold().split("/")
    return not _TEST_FOLDERS.isdisjoint(folders) or _TEST_FILE.fullmatch(name) is not None

def is_escaped(line):
    return line.startswith(_ESCAPED)

def _hidden(change, reason):
    return f"{_PREFIX}{reason}, not shown (old sha256 {change.old_sha256 or '-'}, new sha256 {change.new_sha256 or '-'})"

def _too_long(before, after):
    return max(len(before), len(after)) > MAX_FILE_LINES or any(len(line) > MAX_LINE_CHARS for line in (*before, *after))

def for_agent(change, old, new):
    """(tiêu đề, diff) của một tệp cho agent. Dòng nội dung nào cũng có ` `, `+`, `-` hay `@` ở đầu, nên không giả được tiêu đề."""
    title = _title(change)
    before, after = _lines(old), _lines(new)
    if before is None or after is None or _too_long(before, after):
        return title, f"{title} (not shown here: too long or not text)"
    return title, "\n".join([title, *list(difflib.unified_diff(before, after, lineterm=""))[2:]])

def render(change, old, new):
    """(các dòng để in, có phần bị giấu không) của một tệp."""
    title = _title(change)
    before, after = _lines(old), _lines(new)
    if before is None or after is None:
        return [title, _hidden(change, f"not text, {len(old or b'')} -> {len(new or b'')} bytes")], True
    if _too_long(before, after):
        return [title, _hidden(change, f"too long, {len(before)} -> {len(after)} lines")], True
    # Hai dòng đầu của unified_diff là tên tệp, đã có trong tiêu đề.
    body = list(difflib.unified_diff(before, after, lineterm=""))[2:]
    return [title, *map(quoted, body)], False
