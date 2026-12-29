"""Giao diện chia ô trong terminal (3.68). Phần này chỉ tính toán: nhận tin và phím, trả về các dòng cần vẽ; không chạm terminal.

Chữ đưa vào đã được console làm sạch. Dòng dài thì xuống dòng, phần nối luôn có dấu riêng ở đầu, nên chữ của agent không bao giờ
đứng ở đầu dòng như một thông báo của harness.
"""
import unicodedata
from collections import Counter
from dataclasses import dataclass
from harness.console import MAX_LINE, ConsoleError, parse_command
from harness.style import Style

MIN_ROWS, MIN_COLS = 24, 80
# Hội thoại chỉ giữ chừng này dòng trên màn hình; log vẫn đủ. Ô kết quả không có trần: diff phải đọc được hết.
MAX_CHAT = 5000
_MIN_SIDE = 30
_MIN_LIMITS = 4
_MORE = "    "
_MORE_QUOTED = "  |>"
_QUOTED = ("  | ", "  |!")
_DOT_SECONDS = 0.4
_CYAN, _BOLD, _DIM = "\x1b[36m", "\x1b[1m", "\x1b[2m"
_HELP = " Tab đổi ô · PgUp/PgDn cuộn · ↑↓ lệnh cũ · gõ help để xem lệnh "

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

def wrap(text, width):
    """Cắt một dòng thành nhiều hàng. Bỏ bốn ký tự đầu của các hàng sau rồi nối lại thì được đúng dòng gốc."""
    end = _cut(text, width)
    rows, rest = [text[:end]], text[end:]
    mark = _MORE_QUOTED if text.startswith(_QUOTED) else _MORE
    while rest:
        end = max(_cut(rest, width - len(mark)), 1)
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
        line = (text, Style.code(text, kind))
        self._lines.append(line)
        self.seen_end = False
        if self._width is not None:
            self._wrap(line)
        if self._limit is not None and len(self._lines) > self._limit:
            self._drop()

    def _wrap(self, line):
        text, color = line
        rows = [(row, color) for row in wrap(text, self._width)]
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
        elif len(key) == 1 and key.isprintable() and len(self.text) < MAX_LINE:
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

def layout(rows, cols):
    if rows < MIN_ROWS or cols < MIN_COLS:
        return None
    right = max(_MIN_SIDE, (cols - 3) * 2 // 5)
    top = (rows - 5) // 2
    limits = max(_MIN_LIMITS, (top - 1) // 3)
    return Areas(cols - 3 - right, right, top, rows - 5 - top, top - 1 - limits, limits)

class Screen:
    """Trạng thái cả màn hình. Chỉ luồng vẽ dùng: `event` nhận tin từ luồng lõi, `key` nhận phím, `render` trả các dòng cần vẽ."""
    _ORDER = ("result", "chat", "pending")

    def __init__(self):
        self._panes = {"chat": Pane(follow=True, limit=MAX_CHAT), "pending": Pane(), "limits": Pane(), "result": Pane()}
        self._shown = {"pending": [], "limits": []}
        self._focus = "result"
        self._editor = Editor()
        self._busy = Busy()
        # Task có phần thay đổi đã hiện tới dòng cuối; `_asked` đếm các lệnh `changes` đã gõ mà lõi chưa chạy tới.
        self._read = set()
        self._asked = Counter()
        self._changes_of = None
        self._done = False

    def event(self, name, *args):
        if name in ("chat", "result"):
            self._panes[name].add(*args)
        elif name in self._shown:
            self._show(name, *args)
        elif name == "busy":
            self._busy.start(*args)
        elif name == "idle":
            self._busy.stop()
        elif name == "command":
            self._begin(*args)
        elif name == "done":
            self._done = True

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
        pane = self._panes[self._focus]
        if key == "tab":
            self._focus = self._ORDER[(self._ORDER.index(self._focus) + 1) % len(self._ORDER)]
        elif key in ("pgup", "pgdn"):
            pane.scroll((1 if key == "pgdn" else -1) * max(pane._height - 1, 1))
        elif key in ("home", "end") and not self._editor.text:
            pane.scroll(pane._total() if key == "end" else -pane._total())
        else:
            line = self._editor.key(key)
            if line:
                return self._submit(line)
        return None

    def _submit(self, line):
        command = self._parse(line)
        if command is not None and command.name == "changes":
            self._read.discard(command.args[0])
            self._asked[command.args[0]] += 1
        elif command is not None and command.name == "apply" and len(command.args) == 1:
            task = command.args[0]
            if task not in self._read:
                self.event("chat", f"warning: chưa apply {task}: gõ changes {task} rồi cuộn tới cuối phần thay đổi trước đã")
                return None
            self._read.discard(task)
        return line

    def render(self, rows, cols, now):
        """(các dòng, con trỏ). Mỗi dòng là danh sách `(chữ, mã màu hoặc None)`, rộng đúng `cols` ô."""
        areas = layout(rows, cols)
        if areas is None:
            return self._small(rows, cols), None
        views = {
            "chat": self._panes["chat"].view(areas.left, areas.top - 1), "pending": self._panes["pending"].view(areas.right, areas.pending),
            "limits": self._panes["limits"].view(areas.right, areas.limits), "result": self._panes["result"].view(cols - 2, areas.bottom),
        }
        if self._changes_of is not None and self._done and self._panes["result"].seen_end and self._asked[self._changes_of] <= 0:
            self._read.add(self._changes_of)
        left = self._pad(views["chat"], areas.top - 1) + [(self._busy.text(now, len(self._shown["pending"])), _CYAN)]
        right = self._pad(views["pending"], areas.pending) + [None] + self._pad(views["limits"], areas.limits)
        grid = [[("┌", None), self._title("chat", "Hội thoại", areas.left), ("┬", None), self._title("pending", "Chờ duyệt", areas.right), ("┐", None)]]
        for (text, color), side in zip(left, right):
            row = [("│", None), (fit(text, areas.left), color)]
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
        return grid, (rows - 2, 3 + at)

    @staticmethod
    def _pad(view, height):
        return view + [("", None)] * (height - len(view))

    def _title(self, name, title, width):
        text = f"{title} {self._panes[name].position()}".rstrip()
        focused = name == self._focus
        return fit("─" + (f"[{text}]" if focused else f" {text} ") + "─" * width, width), _BOLD if focused else None

    def _small(self, rows, cols):
        lines = [f"Cửa sổ nhỏ quá, cần ít nhất {MIN_COLS}x{MIN_ROWS}. Vẫn gõ lệnh được."] + [""] * (rows - 1)
        if rows > 1:
            lines[-1] = "> " + self._editor.view(max(cols - 2, 2))[0]
        return [[(fit(line, cols), None)] for line in lines]
