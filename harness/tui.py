"""Giao diện chia ô trong terminal (`run --tui`, 3.68).

Nửa đầu chỉ tính toán: `Screen` nhận tin và phím, trả về các dòng cần vẽ. Nửa sau nối với phiên chạy: lõi (`TuiConsole.serve`, tức mọi
việc chạm Bus và Gateway) ở một luồng riêng, còn `run` là luồng duy nhất chạm terminal; hai bên chỉ trao đổi qua hàng đợi.

Chữ đưa vào đã được console làm sạch. Dòng dài thì xuống dòng, phần nối luôn có dấu riêng ở đầu, nên chữ của agent không bao giờ
đứng ở đầu dòng như một thông báo của harness.
"""
import contextlib
import curses
import locale
import queue
import re
import shutil
import sys
import threading
import time
import unicodedata
from collections import Counter
from dataclasses import dataclass
from harness.bus import HARNESS_ID, HUMAN_ID, MAX_TASK_TOKENS
from harness.console import DEFAULT_TOKENS, Console, ConsoleError, _tokens, line_limit, parse_command, render_args
from harness.gateway import Status
from harness.review import quoted
from harness.style import Activity, Style
from harness.text import MAX_SHOW, sanitize

MIN_ROWS, MIN_COLS = 24, 80
# Hội thoại chỉ giữ chừng này dòng trên màn hình; log vẫn đủ. Ô kết quả không có trần: diff phải đọc được hết.
MAX_CHAT = 5000
_MIN_SIDE = 30
_MIN_LIMITS = 4
# Lệnh gõ trong giao diện này phải bắt đầu bằng dấu này. Nó được bỏ đi trước khi gửi, nên lõi nhận đúng lệnh như ở CLI thường.
MARK = "/"
# Dư một ký tự: dòng quá dài thì lõi từ chối (`line_too_long`), thay vì bị cắt đuôi rồi vẫn được gửi.
def _typed_limit(text):
    return line_limit(text.removeprefix(MARK)) + len(MARK) + 1
_MORE = "    "
_MORE_QUOTED = "  |>"
_QUOTED = ("  | ", "  |!")
_DOT_SECONDS = 0.4
_CYAN, _BOLD, _DIM, _YELLOW = "\x1b[36m", "\x1b[1m", "\x1b[2m", "\x1b[33m"
# Mọi hàng chữ của agent bắt đầu bằng vạch này; không dòng nào của harness có nó, nên agent không giả được tiêu đề hay thông báo.
_BAR = "▌"
_MORE_SAID = "▌ "
_RULE = "━━ "
_BANNER = "\x1b[1;7m"
# Không có đỏ và vàng: hai màu đó dành cho lỗi và cảnh báo.
_AGENT_COLORS = ("\x1b[36m", "\x1b[35m", "\x1b[34m", "\x1b[32m")
_WORK = {"read": "đọc", "write": "ghi"}
_MAX_NAMES = 4
_MIN_RESULT = 3
_HELP = " Tab đổi ô · PgUp/PgDn hoặc Ctrl-B/F cuộn · ↑↓ lệnh cũ · /help, /quit "

# ---------- chữ ----------

def _cell(char):
    if unicodedata.combining(char):
        return 0
    return 2 if unicodedata.east_asian_width(char) in "WF" else 1

def cells(text):
    """Số ô terminal mà chữ chiếm: dấu rời chiếm 0, chữ Hán chiếm 2."""
    return sum(map(_cell, text))

def _cut(text, width):
    """Số ký tự đầu tiên vừa `width` ô (không tách dấu khỏi chữ của nó)."""
    used = 0
    for index, char in enumerate(text):
        used += _cell(char)
        if used > width:
            return index
    return len(text)

def fit(text, width):
    text = text[:_cut(text, width)]
    return text + " " * (width - cells(text))

def _break(text, width):
    """Chỗ cắt một hàng: sau khoảng trắng cuối cùng nếu nó ở nửa sau của hàng, không thì ngay khi đầy."""
    end = _cut(text, width)
    space = text.rfind(" ", 0, end) + 1
    return space if end < len(text) and space > width // 2 else end

def wrap(text, width):
    """Cắt một dòng thành nhiều hàng. Bỏ dấu ở đầu các hàng sau (bốn ký tự, hai với lời của agent) rồi nối lại thì được đúng dòng gốc."""
    end = _break(text, width)
    rows, rest = [text[:end]], text[end:]
    mark = _MORE_SAID if text.startswith(_BAR) else _MORE_QUOTED if text.startswith(_QUOTED) else _MORE
    while rest:
        end = max(_break(rest, width - len(mark)), 1)
        rows.append(mark + rest[:end])
        rest = rest[end:]
    return rows

# ---------- ô có cuộn ----------

class Pane:
    """Các dòng của một ô. `follow`: tự bám dòng mới nhất, trừ khi người dùng đã cuộn lên."""
    def __init__(self, follow=False, limit=None):
        self._follow = follow
        self._limit = limit
        self.clear()

    def clear(self):
        self._lines, self._rows, self._counts = [], [], []
        self._width = None
        self._height = 0
        self._top = 0
        self._dropped = 0
        self._at_end = self._follow
        self.seen_end = False

    def add(self, text, kind=None):
        self.put(text, _YELLOW if kind == "alert" else Style.code(text, kind))

    def put(self, text, color):
        """`color`: mã màu của cả dòng, hoặc cặp `(màu của vạch, màu của phần chữ)`."""
        line = (text, color)
        self._lines.append(line)
        self.seen_end = False
        if self._width is not None:
            self._wrap(line)
        if self._limit is not None and len(self._lines) > self._limit:
            self._drop()

    def replace(self, text, color=None):
        """Thay dòng cuối."""
        del self._lines[-1]
        if self._width is not None:
            del self._rows[len(self._rows) - self._counts.pop():]
        self.put(text, color)

    def empty(self):
        return not self._lines

    def _wrap(self, line):
        text, color = line
        rows = wrap(text, self._width)
        if text.startswith(_RULE):
            rows[-1] += "━" * (self._width - cells(rows[-1]))
        rows = [(row, color) for row in rows]
        self._rows += rows
        self._counts.append(len(rows))

    def _drop(self):
        del self._lines[0]
        self._dropped += 1
        if self._width is not None:
            gone = self._counts.pop(0)
            del self._rows[:gone]
            # Dòng báo "đã bỏ" vừa xuất hiện thì đẩy mọi thứ xuống một hàng.
            self._top = max(self._top - gone + (self._dropped == 1), 0)

    def _note(self):
        return [(f"({self._dropped} older lines are only in the log)", _DIM)] if self._dropped else []

    def _total(self):
        return len(self._rows) + bool(self._dropped)

    def _rewrap(self, width):
        """Đổi bề rộng: giữ nguyên dòng đang ở trên cùng."""
        first, passed = 0, bool(self._dropped)
        for count in self._counts:
            if passed + count > self._top:
                break
            passed += count
            first += 1
        self._width, self._rows, self._counts = width, [], []
        for line in self._lines:
            self._wrap(line)
        if self._top:
            self._top = bool(self._dropped) + sum(self._counts[:first])

    def height_at(self, width):
        """Số hàng cần để hiện hết ở bề rộng này."""
        if width != self._width:
            self._rewrap(width)
        return self._total()

    def _last_top(self):
        return max(self._total() - self._height, 0)

    def scroll(self, delta):
        self._top = min(max(self._top + delta, 0), self._last_top())
        self._at_end = self._follow and self._top == self._last_top()

    def view(self, width, height):
        """Các hàng đang hiện `(chữ, mã màu)`. Đây cũng là lúc duy nhất ghi nhận dòng cuối đã lên màn hình."""
        if width != self._width:
            self._rewrap(width)
        self._height = height
        last = self._last_top()
        self._top = last if self._at_end else min(self._top, last)
        if self._lines and height > 0 and self._top == last:
            self.seen_end = True
        return (self._note() + self._rows)[self._top:self._top + height]

    def position(self):
        total = self._total()
        return "" if total <= self._height else f"{self._top + 1}-{self._top + self._height}/{total}"

# ---------- ô gõ lệnh ----------

class Editor:
    def __init__(self):
        self.text = ""
        self.cursor = 0
        self._old = []
        self._at = 0
        self._draft = ""

    def key(self, key):
        """Xử lý một phím; trả về cả dòng khi là `enter`, còn lại `None`. Phím lạ và ký tự điều khiển bị bỏ qua."""
        if key == "enter":
            return self._enter()
        if key == "backspace" and self.cursor:
            self._replace(self.cursor - 1, self.cursor, "")
        elif key == "delete":
            self._replace(self.cursor, self.cursor + 1, "")
        elif key == "left":
            self.cursor = max(self.cursor - 1, 0)
        elif key == "right":
            self.cursor = min(self.cursor + 1, len(self.text))
        elif key == "home":
            self.cursor = 0
        elif key == "end":
            self.cursor = len(self.text)
        elif key in ("up", "down"):
            self._walk(-1 if key == "up" else 1)
        elif len(key) == 1 and key.isprintable() and len(self.text) < _typed_limit(self.text):
            self._replace(self.cursor, self.cursor, key)
        return None

    def _replace(self, start, end, text):
        self.text = self.text[:start] + text + self.text[end:]
        self.cursor = start + len(text)

    def _enter(self):
        line = self.text
        if line and self._old[-1:] != [line]:
            self._old.append(line)
        self.text, self.cursor, self._draft = "", 0, ""
        self._at = len(self._old)
        return line

    def _walk(self, step):
        target = self._at + step
        if not 0 <= target <= len(self._old):
            return
        if self._at == len(self._old):
            self._draft = self.text
        self._at = target
        self.text = self._draft if target == len(self._old) else self._old[target]
        self.cursor = len(self.text)

    def view(self, width):
        """(phần chữ hiện được, ô của con trỏ): trượt ngang để con trỏ luôn ở trong khung."""
        start = 0
        while cells(self.text[start:self.cursor]) > width - 1:
            start += 1
        text = self.text[start:]
        return text[:_cut(text, width)], cells(self.text[start:self.cursor])

# ---------- đang suy luận ----------

class Busy:
    def __init__(self):
        self._agent = None
        self._since = 0.0

    def start(self, agent, now):
        self._agent, self._since = agent, now

    def stop(self):
        self._agent = None

    def text(self, now, waiting=0):
        if self._agent is not None:
            spent = max(now - self._since, 0.0)
            # Cộng một chút vì phép trừ số thực có thể ra 0,7999 thay vì 0,8.
            dots = "." * (1 + int(spent / _DOT_SECONDS + 1e-6) % 3)
            return f"{self._agent} đang suy luận{dots:<3} {int(spent + 1e-6)}s"
        return f"{waiting} yêu cầu đang chờ bạn duyệt" if waiting else ""

# ---------- hỏi nâng trần token ----------

_ASK_WIDTH = 58
# Cửa sổ vừa hiện thì bỏ qua phím chừng này giây, và tính lại từ đầu nếu người dùng vẫn đang gõ: họ gõ lệnh chứ không trả lời.
_ASK_GUARD = 0.5
_MAX_DIGITS = 12
# Trong khoảng bỏ qua, các phím này không phải là đang gõ lệnh; chuỗi rỗng là phím không có tên, như khi đổi cỡ cửa sổ.
_ASK_KEYS = ("enter", "esc", "up", "down", "")

class Ask:
    """Câu hỏi khi một task hết token. Do harness viết, không có chữ nào của agent. `stop`: (task, đã dùng, trần, số lần gọi)."""
    def __init__(self, stop):
        self.stop = stop
        self.task, self._used, self._limit, self._calls = stop
        # Lựa chọn đang sáng; None là người dùng vừa gõ phím lạ, phải chọn lại thì Enter mới có tác dụng.
        self._choice = 0
        # Số đang nhập; None là đang ở danh sách lựa chọn.
        self._digits = None
        self._error = False

    def wait(self, now):
        self._ready = now + _ASK_GUARD

    def key(self, key, now):
        """Trả về số token được thêm, 0 nếu để sau, `None` nếu chưa trả lời."""
        if now < self._ready:
            if key not in _ASK_KEYS:
                self._choice = None
            self.wait(now)
            return None
        return self._choose(key, now) if self._digits is None else self._type(key)

    def _choose(self, key, now):
        if key in ("up", "down"):
            self._choice = (0 if key == "down" else 2) if self._choice is None else (self._choice + (1 if key == "down" else -1)) % 3
        elif key in ("1", "2", "3"):
            self._choice = int(key) - 1
        elif key == "esc":
            return 0
        elif key == "enter":
            if self._choice == 1:
                self._digits = ""
            elif self._choice is not None:
                return self._default() if self._choice == 0 else 0
        elif key:
            self._choice = None
            self.wait(now)
        return None

    def _default(self):
        return min(DEFAULT_TOKENS, self._room())

    def _room(self):
        return MAX_TASK_TOKENS - self._used

    def _type(self, key):
        self._error = False
        if key == "esc":
            self._digits = None
        elif key == "backspace":
            self._digits = self._digits[:-1]
        elif key == "enter":
            count = int(self._digits or 0)
            if 1 <= count <= self._room():
                return count
            self._error = True
        elif key.isascii() and key.isdigit() and len(self._digits) < _MAX_DIGITS:
            self._digits += key
        return None

    def view(self):
        """(tiêu đề, các dòng `(chữ, mã màu)`, con trỏ `(hàng, ô)` hoặc None)."""
        after = f" sau {self._calls} lần gọi" if self._calls else ""
        lines = [(f"Đã dùng {self._used:,}/{self._limit:,} token{after}.", None), ("Việc đang tạm dừng, chưa mất gì.", None), ("", None)]
        cursor = None
        if self._digits is None:
            # Đủ số lần gọi để dùng hết phần thêm, nếu mỗi lần tốn như trung bình tới giờ; lần cuối được phép vượt.
            count = self._default()
            calls = -(-count * self._calls // self._used) if self._used else 0
            about = f" (khoảng {calls} lần gọi)" if calls else ""
            options = (f"Thêm {count:,} token{about}", "Nhập số khác...", "Để sau (task vẫn tạm dừng)")
            lines += [(f"{'❯' if at == self._choice else ' '} {at + 1}. {text}", _BOLD + _CYAN if at == self._choice else None) for at, text in enumerate(options)]
            note = "Chữ bạn vừa gõ chưa được gửi. Chọn một mục trước đã." if self._choice is None else ""
            keys = "↑↓ chọn · Enter xác nhận · Esc để sau"
        else:
            typed = f"> {int(self._digits):,}" if self._digits else "> "
            cursor = len(lines) + 1, cells(typed)
            lines += [("Thêm bao nhiêu token?", None), (typed, _BOLD), (f"Cần một số từ 1 tới {self._room():,}." if self._error else "", _YELLOW)]
            note, keys = "", "Enter xác nhận · Esc quay lại"
        return f"Hết token · {self.task}", [*lines, (note, _YELLOW), (keys, _DIM)], cursor

def _span(row, start, stop):
    """Phần từ ô `start` tới trước ô `stop` của một hàng `(chữ, mã màu)`. Chữ rộng hai ô bị cắt đôi thì thay bằng khoảng trắng."""
    found, at, whole = [], 0, False
    for text, color in row:
        kept = ""
        for char in text:
            end = at + _cell(char)
            if end > at:
                whole = start <= at and end <= stop
            # Dấu rời (không chiếm ô nào) đi theo chữ đứng trước nó.
            kept += char if whole else " " * (min(end, stop) - max(at, start))
            at = end
        if kept:
            found.append((kept, color))
    return found

# ---------- cả màn hình ----------

@dataclass(frozen=True)
class Areas:
    """Bề rộng và chiều cao bên trong các ô, không tính viền."""
    left: int
    right: int
    top: int
    bottom: int
    pending: int
    limits: int

def layout(rows, cols, wanted=None):
    """`wanted`: số hàng ô Kết quả cần; ô chỉ cao chừng đó (tối đa nửa cửa sổ), phần còn lại dành cho Hội thoại."""
    if rows < MIN_ROWS or cols < MIN_COLS:
        return None
    right = max(_MIN_SIDE, (cols - 3) * 2 // 5)
    bottom = rows - 5 - (rows - 5) // 2
    if wanted is not None:
        bottom = min(bottom, max(wanted, _MIN_RESULT))
    top = rows - 5 - bottom
    limits = max(_MIN_LIMITS, (top - 1) // 3)
    return Areas(cols - 3 - right, right, top, bottom, top - 1 - limits, limits)

class Screen:
    """Trạng thái cả màn hình. Chỉ luồng vẽ dùng: `event` nhận tin từ luồng lõi, `key` nhận phím, `render` trả các dòng cần vẽ."""
    _ORDER = ("result", "chat", "pending", "limits")

    def __init__(self):
        self._panes = {"chat": Pane(follow=True, limit=MAX_CHAT), "pending": Pane(), "limits": Pane(), "result": Pane()}
        self._shown = {"pending": [], "limits": []}
        self._waiting = 0
        self._focus = "result"
        self._editor = Editor()
        self._busy = Busy()
        # Task có phần thay đổi đã hiện tới dòng cuối; `_asked` đếm các lệnh `changes` đã gõ mà lõi chưa chạy tới.
        self._read = set()
        self._asked = Counter()
        self._changes_of = None
        self._done = False
        self._colors = {}
        # Các việc đọc hoặc ghi liền nhau đang được gộp trong dòng cuối của Hội thoại: (agent, việc, {đích: None}).
        self._work = None
        # Các task đang dừng vì hết token, câu hỏi đang mở (có thể bị ẩn khi cửa sổ quá nhỏ) và các lần dừng đã trả lời.
        self._stops = []
        self._ask = None
        self._asking = False
        self._answered = set()
        self._now = 0.0

    def event(self, name, *args):
        if name == "work":
            self._join(*args)
        elif name in ("chat", "message", "answer"):
            self._work = None
            getattr(self, f"_{name}")(*args)
        elif name == "result":
            self._panes[name].add(*args)
        elif name == "pending":
            # Một yêu cầu chiếm nhiều dòng, nên số yêu cầu đi kèm riêng.
            lines, self._waiting = args
            self._show(name, lines)
        elif name == "limits":
            self._show(name, *args)
        elif name == "busy":
            self._busy.start(*args)
        elif name == "idle":
            self._busy.stop()
        elif name == "command":
            self._begin(*args)
        elif name == "done":
            self._done = True
        elif name == "stops":
            self._stops = args[0]
            if self._ask is not None and self._ask.stop not in self._stops:
                self._ask, self._asking = None, False

    def _chat(self, text, kind=None):
        self._panes["chat"].add(text, kind)

    def _color(self, agent):
        if agent == HUMAN_ID:
            return _BOLD
        return self._colors.setdefault(agent, _AGENT_COLORS[len(self._colors) % len(_AGENT_COLORS)])

    def _message(self, from_, to, type_, task, lines):
        self._speak(f"{from_} → {to} · {type_} · {task}", _BOLD + self._color(from_), from_, lines)

    def _answer(self, task, agent, lines):
        self._speak(f"{_RULE}TRẢ LỜI CHO BẠN · {agent} · {task} ", _BANNER + self._color(agent), agent, lines)
        self._panes["chat"].put("(lời của agent, harness chưa kiểm chứng; gõ /answer để xem lại)", _DIM)

    def _speak(self, title, color, agent, lines):
        pane = self._panes["chat"]
        if not pane.empty():
            pane.put("", None)
        pane.put(title, color)
        for line in lines:
            pane.put(line, (self._color(agent), None))

    def _join(self, agent, verb, target):
        joined = self._work is not None and self._work[:2] == (agent, verb)
        if not joined:
            self._work = agent, verb, {}
        names = self._work[2]
        names[target] = None
        what = target
        if len(names) > 1:
            shown = [name.rsplit("/", 1)[-1] for name in names]
            what = f"{len(names)} tệp: {', '.join(shown[:_MAX_NAMES])}" + (f", +{len(shown) - _MAX_NAMES}" if len(shown) > _MAX_NAMES else "")
        pane = self._panes["chat"]
        (pane.replace if joined else pane.put)(f"· {agent} {_WORK[verb]} {what}", _DIM)

    def _show(self, name, lines):
        # Danh sách không đổi thì để yên, kẻo mất chỗ đang đọc.
        if lines != self._shown[name]:
            self._shown[name] = list(lines)
            self._panes[name].clear()
            for line in lines:
                self._panes[name].add(line)

    @staticmethod
    def _parse(line):
        try:
            return parse_command(line)
        except ConsoleError:
            return None

    def _begin(self, line):
        self._panes["result"].clear()
        self._done = False
        command = self._parse(line)
        self._changes_of = command.args[0] if command is not None and command.name == "changes" else None
        if self._changes_of is not None:
            self._asked[self._changes_of] -= 1

    def key(self, key):
        """Trả về một dòng lệnh khi người dùng gõ xong và dòng đó được gửi đi, còn lại `None`."""
        if self._asking:
            return self._reply(self._ask.key(key, self._now))
        pane = self._panes[self._focus]
        if key == "tab":
            self._focus = self._ORDER[(self._ORDER.index(self._focus) + 1) % len(self._ORDER)]
        elif key in ("pgup", "pgdn"):
            pane.scroll((1 if key == "pgdn" else -1) * max(pane._height - 1, 1))
        elif key in ("home", "end") and not self._editor.text:
            pane.scroll(pane._total() if key == "end" else -pane._total())
        else:
            line = self._editor.key(key)
            if line and line.strip():
                return self._command(line.strip())
        return None

    def _reply(self, count):
        if count is None:
            return None
        task = self._ask.task
        self._answered.add(self._ask.stop)
        self._ask, self._asking = None, False
        if count:
            # Kết quả của lệnh này sắp thay phần thay đổi đang nằm dưới cửa sổ: thoáng thấy một khung hình không phải là đã xem.
            self._changes_of = None
            return f"raise-tokens {task} {count}"
        self.event("chat", f"next: {task} vẫn tạm dừng; gõ {MARK}raise-tokens {task} để thêm {DEFAULT_TOKENS:,} token, hoặc {MARK}raise-tokens {task} <n>")
        return None

    def _open(self, now):
        """Mở câu hỏi kế tiếp, nhưng không chen vào dòng đang gõ."""
        if self._asking or self._editor.text:
            return
        if self._ask is None:
            stop = next((stop for stop in self._stops if stop not in self._answered), None)
            if stop is None:
                return
            self._ask = Ask(stop)
        self._ask.wait(now)
        self._asking = True

    def _over(self, grid, cols):
        """Vẽ câu hỏi đè lên giữa màn hình; trả về con trỏ."""
        title, lines, cursor = self._ask.view()
        inner = _ASK_WIDTH - 4
        top, left = (len(grid) - len(lines) - 2) // 2, (cols - _ASK_WIDTH) // 2
        frame = _YELLOW
        box = [[("┌" + fit(f"─ {title} " + "─" * _ASK_WIDTH, _ASK_WIDTH - 2) + "┐", frame)],
               *([("│ ", frame), (fit(text, inner), color), (" │", frame)] for text, color in lines),
               [("└" + "─" * (_ASK_WIDTH - 2) + "┘", frame)]]
        for y, middle in enumerate(box, start=top):
            grid[y] = [*_span(grid[y], 0, left), *middle, *_span(grid[y], left + _ASK_WIDTH, cols)]
        return None if cursor is None else (top + 1 + cursor[0], left + 2 + cursor[1])

    def _command(self, line):
        if line.startswith(MARK) and line[len(MARK):].strip():
            return self._submit(line[len(MARK):])
        self.event("chat", "warning: chưa gửi gì: lệnh phải bắt đầu bằng /, ví dụ /help hoặc /quit (phím ↑ lấy lại dòng vừa gõ)")
        return None

    def _submit(self, line):
        command = self._parse(line)
        if command is not None and command.name == "changes":
            self._read.discard(command.args[0])
            self._asked[command.args[0]] += 1
        elif command is not None and command.name == "apply" and len(command.args) == 1:
            task = command.args[0]
            if task not in self._read:
                self.event("chat", f"warning: chưa apply {task}: gõ /changes {task} rồi cuộn tới cuối phần thay đổi trước đã")
                return None
            self._read.discard(task)
        return line

    def render(self, rows, cols, now):
        """(các dòng, con trỏ). Mỗi dòng là danh sách `(chữ, mã màu hoặc None)`, rộng đúng `cols` ô."""
        self._now = now
        areas = layout(rows, cols, self._panes["result"].height_at(cols - 2) if cols >= MIN_COLS else None)
        if areas is None:
            self._asking = False
            return self._small(rows, cols), None
        self._open(now)
        views = {
            "chat": self._panes["chat"].view(areas.left, areas.top - 1), "pending": self._panes["pending"].view(areas.right, areas.pending),
            "limits": self._panes["limits"].view(areas.right, areas.limits), "result": self._panes["result"].view(cols - 2, areas.bottom),
        }
        if self._asking:
            # Cửa sổ hỏi đang che: những gì ở dưới chưa tính là đã xem.
            self._panes["result"].seen_end = False
        if self._changes_of is not None and self._done and self._panes["result"].seen_end and self._asked[self._changes_of] <= 0:
            self._read.add(self._changes_of)
        left = self._pad(views["chat"], areas.top - 1) + [(self._busy.text(now, self._waiting), _CYAN)]
        right = self._pad(views["pending"], areas.pending) + [None] + self._pad(views["limits"], areas.limits)
        grid = [[("┌", None), self._title("chat", "Hội thoại", areas.left), ("┬", None), self._title("pending", "Chờ duyệt", areas.right), ("┐", None)]]
        for (text, color), side in zip(left, right):
            row = [("│", None), *self._painted(text, areas.left, color)]
            if side is None:
                row += [("├", None), self._title("limits", "Hạn mức", areas.right), ("┤", None)]
            else:
                row += [("│", None), (fit(side[0], areas.right), side[1]), ("│", None)]
            grid.append(row)
        grid.append([("├", None), self._title("result", "Kết quả", areas.left), ("┴" + "─" * areas.right + "┤", None)])
        for text, color in self._pad(views["result"], areas.bottom):
            grid.append([("│", None), (fit(text, cols - 2), color), ("│", None)])
        typed, at = self._editor.view(cols - 4)
        grid.append([("├" + "─" * (cols - 2) + "┤", None)])
        grid.append([("│> " + fit(typed, cols - 4) + "│", None)])
        grid.append([("└" + fit(_HELP + "─" * cols, cols - 2) + "┘", None)])
        return grid, self._over(grid, cols) if self._asking else (rows - 2, 3 + at)

    @staticmethod
    def _painted(text, width, color):
        text = fit(text, width)
        return [(text[:1], color[0]), (text[1:], color[1])] if isinstance(color, tuple) else [(text, color)]

    @staticmethod
    def _pad(view, height):
        return view + [("", None)] * (height - len(view))

    def _title(self, name, title, width):
        text = f"{title} {self._panes[name].position()}".rstrip()
        focused = name == self._focus
        return fit("─" + (f"[{text}]" if focused else f" {text} ") + "─" * width, width), _BOLD if focused else None

    def _small(self, rows, cols):
        lines = [f"Cửa sổ nhỏ quá, cần ít nhất {MIN_COLS}x{MIN_ROWS}. Vẫn gõ lệnh được, /quit để thoát."] + [""] * (rows - 1)
        if rows > 1:
            lines[-1] = "> " + self._editor.view(max(cols - 2, 2))[0]
        return [[(fit(line, cols), None)] for line in lines]

# ---------- lõi gửi tin sang màn hình ----------

# Đặt vào hàng đợi lệnh khi người dùng bấm Ctrl-C (tín hiệu chỉ tới luồng vẽ) hoặc khi màn hình hỏng.
INTERRUPT = object()
_BORDERS = 2
_MAX_REQUEST = 100_000
_MAX_STRAY = 2000

class _Quiet(Style):
    """Lời chào để `run` in sau khi đã trả lại terminal."""
    def goodbye(self, out, **kwargs):
        pass

def _said(body):
    """Các dòng của agent, đã làm sạch, mỗi dòng có vạch riêng (`▌!` nếu có ký tự bị escape)."""
    return [_BAR + quoted(line)[len(_BAR) + 2:] for line in body.split("\n")]

class TuiConsole(Console):
    """`Console` gửi từng dòng sang màn hình: kết quả của lệnh đang chạy vào ô Kết quả, mọi thứ khác vào ô Hội thoại."""
    mark = MARK

    def __init__(self, bus, gateway, log, adapters=None, turns=None, *, post):
        super().__init__(bus, gateway, log, None, adapters, turns=turns, style=_Quiet(False))
        self._post = post
        self._in_command = False
        self._closing = False
        self._told = 0
        self._sent = {}
        # Các lần dừng vì hết token đã báo: {task: (đã dùng, trần)}.
        self._stops = {}
        # Các dòng lúc kết thúc phiên, để in lại ở màn hình thường.
        self.last = []

    def serve(self, lines, idle=1.0):
        # Việc đã giao trong scenario phải hiện trước những gì nó gây ra.
        self._publish()
        return super().serve(lines, idle)

    def handle(self, line):
        if line is INTERRUPT:
            self._closing = True
            raise KeyboardInterrupt
        self._post("command", line)
        self._in_command = True
        try:
            return super().handle(line)
        finally:
            self._in_command = False
            self._post("done")
            self._publish()

    def _step(self):
        super()._step()
        self._publish()

    def _out_of_tokens(self, task_id, used, limit):
        self._stops[task_id] = used, limit

    def _show_reports(self):
        # Tin nhắn có trước báo cáo cuối thì phải hiện trước.
        self._publish()
        super()._show_reports()

    def _announce(self, task_id, agent_id, body, dropped):
        self._post("answer", sanitize(task_id), sanitize(agent_id), _said(body))

    def _finish(self, reason, code):
        self._closing = True
        return super()._finish(reason, code)

    def _columns(self):
        return super()._columns() - _BORDERS

    def _say(self, text, kind=None):
        if self._closing or text.startswith("fatal "):
            self.last.append(text)
        self._post("result" if self._in_command else "chat", text, kind)

    def _publish(self):
        history = self._bus.history
        for message in history[self._told:]:
            # Kết quả của từng việc đã có dòng `* agent ...`; nội dung tệp đọc được thì quá dài để hiện ở đây.
            if message.from_ != HARNESS_ID:
                self._post("message", sanitize(message.from_), sanitize(message.to), message.type.value, sanitize(message.task_id), _said(message.body))
        self._told = len(history)
        requests = [lines for action_id in self._bus.pending_approvals() if (lines := self._request(action_id))]
        self._send("pending", [line for lines in requests for line in lines], len(requests))
        self._send("limits", self._limits())
        self._send("stops", self._still_stopped())

    def _send(self, name, lines, *more):
        if self._sent.get(name, []) != lines:
            self._sent[name] = lines
            self._post(name, lines, *more)

    def _still_stopped(self):
        """Các task còn dừng vì hết token: đã nới, đã hủy hay đã xong thì không hỏi nữa."""
        if not self._stops:
            return []
        tokens = {task_id: (used, limit) for task_id, used, limit in self._bus.task_tokens()}
        calls = {task_id: used for task_id, used, _ in self._bus.task_calls()}
        self._stops = {task_id: stop for task_id, stop in self._stops.items()
                       if tokens.get(task_id) == stop and self._bus.task_state(task_id).startswith("paused")}
        return [(sanitize(task_id), *stop, calls.get(task_id, 0)) for task_id, stop in self._stops.items()]

    def _request(self, action_id):
        request = self._gateway.request(action_id)
        if request is None:
            return []
        return [f"{sanitize(action_id)} {sanitize(request.action)} agent={sanitize(request.agent_id)} task={sanitize(request.task_id)}",
                "  " + render_args(request.args, _MAX_REQUEST)]

    def _limits(self):
        tokens = {task_id: (used, limit) for task_id, used, limit in self._bus.task_tokens()}
        models = {}
        for task_id, model, _, _, taken, given, guessed in self._used():
            total, some = models.setdefault(task_id, {}).get(model, (0, False))
            models[task_id][model] = total + taken + given, some or guessed
        lines = []
        for task_id, used, limit in self._bus.task_calls():
            spent, most = tokens.get(task_id, (0, None))
            lines += [f"{sanitize(task_id)}  {self._bus.task_state(task_id)}", f"  {used if limit is None else f'{used}/{limit}'} lần gọi",
                      f"  {spent:,} token" if most is None else f"  {spent:,}/{most:,} token ({spent * 100 // most}%)"]
            lines += [f"    {_tokens(total, guessed)} {sanitize(model)}" for model, (total, guessed) in sorted(models.get(task_id, {}).items())]
        return lines

_FILE_WORK = {"fs.read": "read", "fs.write": "write"}
_TROUBLE = (Status.DENIED, Status.FAILED, Status.PAUSED)

class ScreenActivity(Activity):
    """Như `Activity`, nhưng lúc agent bắt đầu thì chạy dấu chấm thay vì in một dòng."""
    def __init__(self, post, clock=time.monotonic):
        super().__init__(lambda text: post("chat", text, self._kind), clock)
        self._post = post
        self._kind = None

    def started(self, agent_id, task_id):
        now = self._clock()
        self._post("busy", sanitize(agent_id), now)
        return now

    def finished(self, agent_id, started):
        self._post("idle")

    def action(self, agent_id, action, result):
        if result.status is Status.EXECUTED and action.action in _FILE_WORK:
            path = action.args.get("path")
            if isinstance(path, str):
                self._post("work", sanitize(agent_id), _FILE_WORK[action.action], sanitize(path, MAX_SHOW))
            return
        self._kind = "alert" if result.status in _TROUBLE else None
        super().action(agent_id, action, result)

class Lines:
    """Thay stdout và stderr khi màn hình đang vẽ: mỗi dòng in lạc thành một dòng sạch trong ô Hội thoại."""
    def __init__(self, post):
        self._post = post
        self._rest = ""

    def write(self, text):
        *lines, self._rest = (self._rest + text).split("\n")
        for line in lines:
            self._post("chat", sanitize(line, _MAX_STRAY))
        return len(text)

    def flush(self):
        pass

    def isatty(self):
        return False

# ---------- terminal ----------

_WAIT_MS = 100
_MAX_KEYS = 500
_JOIN_SECONDS = 10
_KEYS = {
    "\n": "enter", "\r": "enter", curses.KEY_ENTER: "enter", "\t": "tab", "\x7f": "backspace", "\b": "backspace",
    curses.KEY_BACKSPACE: "backspace", curses.KEY_DC: "delete", curses.KEY_LEFT: "left", curses.KEY_RIGHT: "right",
    curses.KEY_UP: "up", curses.KEY_DOWN: "down", curses.KEY_HOME: "home", curses.KEY_END: "end", "\x01": "home", "\x05": "end",
    # Terminal của macOS giữ PgUp/PgDn cho riêng nó, nên có thêm Ctrl-B và Ctrl-F.
    curses.KEY_PPAGE: "pgup", curses.KEY_NPAGE: "pgdn", "\x02": "pgup", "\x06": "pgdn", "\x1b": "esc",
}

def key_name(raw):
    return _KEYS.get(raw, raw if isinstance(raw, str) else "")

def usable():
    """Có terminal thật ở cả hai đầu và terminal đó di chuyển được con trỏ không."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return False
    try:
        curses.setupterm()
        return curses.tigetstr("cup") is not None
    except curses.error:
        return False

def _in_terminal(call, color):
    """Như `curses.wrapper`, nhưng chỉ bật màu khi được phép và luôn giữ màu nền của terminal."""
    window = curses.initscr()
    try:
        curses.noecho()
        curses.cbreak()
        window.keypad(True)
        curses.set_escdelay(25)
        # Hỏi tới màu khi chưa bật thì curses báo lỗi, và dòng đó sẽ không được vẽ.
        color = color and curses.has_colors()
        if color:
            curses.start_color()
            curses.use_default_colors()
            for number in range(1, 8):
                curses.init_pair(number, number, -1)
        return call(window, color)
    finally:
        window.keypad(False)
        curses.echo()
        curses.nocbreak()
        curses.endwin()

def _attribute(code, color):
    """Mã màu của `Style` đổi sang thuộc tính curses."""
    result = 0
    for number in map(int, re.findall(r"\d+", code or "")):
        if number == 1:
            result |= curses.A_BOLD
        elif number == 2:
            result |= curses.A_DIM
        elif number == 7:
            result |= curses.A_REVERSE
        elif color:
            result |= curses.color_pair(number - 30)
    return result

def _draw(window, screen, color):
    grid, cursor = screen.render(*window.getmaxyx(), time.monotonic())
    window.erase()
    for y, row in enumerate(grid):
        x = 0
        # curses báo lỗi sau khi đã vẽ ô cuối cùng của màn hình, và khi cửa sổ vừa bị thu nhỏ: khung hình sau sẽ đúng.
        with contextlib.suppress(curses.error):
            for text, code in row:
                window.addstr(y, x, text, _attribute(code, color))
                x += cells(text)
    with contextlib.suppress(curses.error):
        curses.curs_set(0 if cursor is None else 1)
    if cursor is not None:
        with contextlib.suppress(curses.error):
            window.move(*cursor)
    window.refresh()

def _read_keys(window):
    """Chờ phím đầu tiên một lát, rồi lấy luôn các phím đã có sẵn (dán cả đoạn)."""
    keys = []
    window.timeout(_WAIT_MS)
    with contextlib.suppress(curses.error):
        while len(keys) < _MAX_KEYS:
            keys.append(key_name(window.get_wch()))
            window.timeout(0)
    return keys

class _App:
    def __init__(self, session, events):
        self._session = session
        self._events = events
        self._lines = queue.Queue()
        self._screen = Screen()
        self._core = threading.Thread(target=self._serve, daemon=True)
        self._code = None
        self.milestones = []
        self.failure = None

    def _serve(self):
        code = 1
        try:
            code = self._session.serve(self._lines)
        except Exception as exc:
            # Chỉ tên loại lỗi: nội dung lỗi có thể chứa chữ của agent.
            self.failure = f"error: the session failed ({type(exc).__name__})"
        finally:
            self._events.put(("end", code))

    def _take(self):
        while True:
            try:
                name, *args = self._events.get_nowait()
            except queue.Empty:
                return
            if name == "end":
                self._code = args[0]
                continue
            if name == "chat" and args[0].startswith("milestone "):
                self.milestones.append(args[0])
            self._screen.event(name, *args)

    def loop(self, window, color):
        self._core.start()
        stopping = False
        while True:
            try:
                self._take()
                if self._code is not None:
                    return self._code
                _draw(window, self._screen, color)
                for key in _read_keys(window):
                    line = self._screen.key(key)
                    if line is not None:
                        # Như luồng đọc stdin của CLI: `kill` và `quit` cắt ngay lần gọi model đang chặn lõi.
                        self._session.urgent(line)
                        self._lines.put(line)
            except KeyboardInterrupt:
                if stopping:
                    return 130
                stopping = True
                self._interrupt()

    def _interrupt(self):
        self._session.urgent("quit")
        self._lines.put(INTERRUPT)

    def close(self):
        """Màn hình hỏng: vẫn để lõi khép phiên (ghi log, in neo)."""
        self._interrupt()
        if self._core.ident is None:
            self._core.start()
        self._core.join(_JOIN_SECONDS)
        self._take()

def _use_utf8():
    """curses bỏ mất chữ có dấu khi locale không phải UTF-8 (thiếu locale, `LC_ALL=C`): đổi sang một locale UTF-8 có trên máy."""
    for name in ("C.UTF-8", "UTF-8", "en_US.UTF-8"):
        if locale.nl_langinfo(locale.CODESET).upper() == "UTF-8":
            return
        with contextlib.suppress(locale.Error):
            locale.setlocale(locale.LC_CTYPE, name)

def run(session, events, out, color):
    """Chạy phiên trong màn hình chia ô rồi trả lại terminal. Trả về mã thoát như `Console.serve`; 1 nếu giao diện hỏng."""
    app = _App(session, events)
    stray = Lines(lambda *event: events.put(event))
    with contextlib.redirect_stdout(stray), contextlib.redirect_stderr(stray):
        try:
            _use_utf8()
            code = _in_terminal(app.loop, color)
        except KeyboardInterrupt:
            code = 130
            app.close()
        except Exception as exc:
            app.close()
            code, app.failure = 1, f"error: the interface failed ({type(exc).__name__})"
    style = Style(color)
    for line in [*app.milestones, *([app.failure] if app.failure else []), *session.last]:
        out.write(style.paint(line) + "\n")
    out.flush()
    if code == 0:
        style.goodbye(out, width=shutil.get_terminal_size().columns)
    return code
