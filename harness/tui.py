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
from harness.bus import HARNESS_ID, HUMAN_ID, MAX_TASK_CALLS, MAX_TASK_SECONDS, MAX_TASK_TOKENS
from harness.console import DEFAULT_TOKENS, MAX_GOAL, ON_DRAFT, SHORT, Console, ConsoleError, command_names, line_limit, parse_command, render_args, test_words
from harness.gateway import Status
from harness.llm import EFFORTS
from harness.review import quoted
from harness.roles import Role
from harness.style import Activity, Style
from harness.text import MAX_SHOW, sanitize

MIN_ROWS, MIN_COLS = 24, 80
# Hội thoại chỉ giữ chừng này dòng trên màn hình; log vẫn đủ. Ô kết quả không có trần: diff phải đọc được hết.
MAX_CHAT = 5000
_MIN_SIDE = 30
# Không có yêu cầu chờ thì cột phải không rộng hơn mức này: vừa đủ cho các dòng thường gặp của ô Limits.
_IDLE_SIDE = 36
_MIN_LIMITS = 3
# Lệnh gõ trong giao diện này phải bắt đầu bằng dấu này; chữ khác là lời nói với agent. Nó được bỏ đi trước khi gửi, nên lõi nhận đúng lệnh như ở CLI thường.
MARK = "/"
_TALK = "chat"
# Dư một ký tự: dòng quá dài thì lõi từ chối (`line_too_long`), thay vì bị cắt đuôi rồi vẫn được gửi.
def _typed_limit(text):
    if not text.lstrip().startswith(MARK):
        return MAX_GOAL + 1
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
_WORK = {"read": "read", "write": "wrote", "edit": "edited"}
_MAX_NAMES = 3
# Ô gõ cao tối đa chừng này hàng; tin của chủ dự án hiện lại tối đa chừng này dòng.
_MAX_TYPED = 6
_MAX_OWN = 8
_MIN_RESULT = 3
# Lúc đọc diff, hai ô trên chỉ giữ chừng này hàng.
_MIN_TOP = 4
# Danh sách gợi ý hiện tối đa chừng này hàng; các lệnh hay dùng đứng đầu.
_MAX_OFFERS = 6
_USED_MOST = ("changes", "apply", "discard", "new", "usage", "pending", "help", "quit")
_HELP = " Tab next pane · PgUp/PgDn or Ctrl-B/F scroll · ↑↓ old lines · /help, /quit "
_HELP_OFFERS = " Tab fills in a name, again for the next one · Enter sends the line "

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

def _clip(text, width):
    """Cắt cho vừa `width` ô; `…` cho biết còn chữ."""
    return text if cells(text) <= width else text[:_cut(text, width - 1)] + "…"

def _clip_start(text, width):
    """Như `_clip`, nhưng giữ phần cuối: tên tệp quan trọng hơn thư mục."""
    if cells(text) <= width:
        return text
    while text and cells(text) > width - 1:
        text = text[1:]
    return "…" + text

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

# Phần trước đường dẫn trong dòng tiêu đề của một tệp (`review.render`).
_FILE_TITLE = re.compile(r"\A\w+ (?:mode=\S+ )?path!?=")

# ---------- ô có cuộn ----------

class Pane:
    """Các dòng của một ô. `follow`: tự bám dòng mới nhất, trừ khi người dùng đã cuộn lên."""
    def __init__(self, follow=False, limit=None):
        self._follow = follow
        self._limit = limit
        self.clear()

    def clear(self):
        self._lines, self._rows, self._counts = [], [], []
        # Tệp của phần thay đổi: `(số thứ tự dòng tiêu đề, đường dẫn)`, và hàng của từng tiêu đề. `_jumped`: tệp vừa nhảy tới, tới khi cuộn.
        self._files, self._file_rows = [], []
        self._jumped = None
        self._width = None
        self._height = 0
        self._top = 0
        self._dropped = 0
        self._at_end = self._follow
        self.seen_end = False

    def add(self, text, kind=None):
        if kind == "file":
            self._files.append((len(self._lines), _FILE_TITLE.sub("", text)))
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
        if len(self._file_rows) < len(self._files) and self._files[len(self._file_rows)][0] == len(self._counts):
            self._file_rows.append(len(self._rows))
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
        self._width, self._rows, self._counts, self._file_rows = width, [], [], []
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

    def _file_top(self, index):
        # Tệp đầu tiên đi cùng các cảnh báo đứng trên nó.
        return min(self._file_rows[index], self._last_top()) if index else 0

    def _file(self):
        """Tệp đang đọc: tệp vừa nhảy tới, tệp cuối nếu đang ở cuối, không thì tệp của hàng trên cùng."""
        if self._jumped is not None:
            return self._jumped
        if self._top == self._last_top():
            return len(self._files) - 1
        return max(sum(row <= self._top for row in self._file_rows) - 1, 0)

    def jump(self, step):
        """Sang tệp kế tiếp hoặc tệp trước; hết thì ở nguyên."""
        self._jumped = min(max(self._file() + step, 0), len(self._files) - 1)
        self._top = self._file_top(self._jumped)

    def files(self):
        """`(tệp đang đọc, tính từ 1, số tệp, đường dẫn)`; `None` khi không có tệp nào hoặc mọi hàng đều vừa màn hình."""
        if not self._files or self._total() <= self._height:
            return None
        at = self._file()
        return at + 1, len(self._files), self._files[at][1]

    def scroll(self, delta):
        self._jumped = None
        self._top = min(max(self._top + delta, 0), self._last_top())
        self._at_end = self._follow and self._top == self._last_top()

    def view(self, width, height):
        """Các hàng đang hiện `(chữ, mã màu)`. Đây cũng là lúc duy nhất ghi nhận dòng cuối đã lên màn hình."""
        if width != self._width:
            self._rewrap(width)
        self._height = height
        last = self._last_top()
        self._top = last if self._at_end else min(self._top, last) if self._jumped is None else self._file_top(self._jumped)
        if self._lines and height > 0 and self._top == last:
            self.seen_end = True
        return (self._note() + self._rows)[self._top:self._top + height]

    def position(self):
        total = self._total()
        return "" if total <= self._height else f"{self._top + 1}-{self._top + self._height}/{total}"

    def percent(self):
        """Hàng cuối đang hiện nằm ở bao nhiêu phần trăm; 0 khi mọi hàng đều vừa màn hình."""
        total = self._total()
        return 0 if total <= self._height else (self._top + self._height) * 100 // total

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

    def fill(self, text):
        """Thay cả dòng đang gõ."""
        self.text, self.cursor = text, len(text)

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

    def rows(self, width, limit):
        """(các hàng, con trỏ `(hàng, ô)`, còn hàng ở trên, còn hàng ở dưới): tối đa `limit` hàng quanh con trỏ, nối lại thì được đúng chữ đã gõ."""
        found, starts, at = [], [], 0
        while at < len(self.text) or not found:
            # Chừa một ô cho con trỏ. Mỗi hàng chỉ xét một đoạn ngắn, nên dòng dài không làm chậm mỗi lần vẽ.
            piece = self.text[at:at + 4 * width]
            end = max(_break(piece, max(width - 1, 1)), 1) if piece else 0
            found.append(piece[:end])
            starts.append(at)
            at += end
        row = max(index for index, start in enumerate(starts) if start <= self.cursor)
        first = min(max(row - limit + 1, 0), max(len(found) - limit, 0))
        return found[first:first + limit], (row - first, cells(self.text[starts[row]:self.cursor])), first > 0, first + limit < len(found)

# ---------- đang suy luận ----------

def _count(number, word):
    return f"{number:,} {word}{'' if number == 1 else 's'}"

class Busy:
    def __init__(self):
        self._agent = None
        self._since = 0.0

    def start(self, agent, now):
        self._agent, self._since = agent, now

    def stop(self):
        self._agent = None

    @property
    def agent(self):
        return self._agent

    def text(self, now):
        if self._agent is None:
            return ""
        spent = max(now - self._since, 0.0)
        # Cộng một chút vì phép trừ số thực có thể ra 0,7999 thay vì 0,8.
        dots = "." * (1 + int(spent / _DOT_SECONDS + 1e-6) % 3)
        return f"{self._agent} is thinking{dots:<3} {int(spent + 1e-6)}s"

# ---------- lời chào và gợi ý ----------

def welcome(project, drafts):
    """Các dòng đầu tiên của một phiên có dự án mà chưa có việc nào. `drafts`: agent làm trên bản nháp."""
    other = next((agent.agent_id for agent in project.scenario.agents if agent.agent_id != project.to), None)
    lines = [f"Write what you want in your own words; it goes to {sanitize(project.to)}. For example:", "", "    Add a delete button to the form"]
    if other is not None:
        lines.append(f"    @{sanitize(other)} why did you write it this way?")
    if drafts:
        ending = f"Agents work on a draft. Nothing changes in your project until you type {MARK}apply."
    else:
        ending = "warning: drafts are off: agents write straight into your project"
    return [*lines, "", f"For the commands, type {MARK}", ending]

def _offered_commands():
    """`(chữ được điền, cách gõ, ý nghĩa)` của mọi lệnh. Dấu cách ở cuối: lệnh còn cần đối số."""
    order = {name: at for at, name in enumerate(_USED_MOST)}
    found = sorted(command_names(), key=lambda command: order.get(command[0], len(order)))
    return tuple((f"{MARK}{name}{' ' if more else ''}", MARK + usage, meaning) for name, usage, meaning, more in found)

_COMMAND_OFFERS = _offered_commands()
# Chỉ có tác dụng trong phiên có dự án.
_PROJECT_ONLY = tuple(MARK + name for name in (_TALK, "new"))

_EFFORT = f"{MARK}effort "

def _effort_offers(typed, agents):
    """Sau `/effort `: tên agent, rồi các mức."""
    chosen = [f"{_EFFORT}{name} " for name, _ in agents if typed.startswith(f"{_EFFORT}{name} ")]
    if chosen:
        return [(chosen[0] + level, chosen[0] + level, "") for level in EFFORTS]
    return [(f"{_EFFORT}{name} ", _EFFORT + name, f"{role}: {', '.join(EFFORTS)}") for name, role in agents]

def _offer_title(offer):
    if offer.startswith(_EFFORT):
        return "agents" if offer.endswith(" ") else "levels"
    return "commands" if offer.startswith(MARK) else "agents"

# Cách gọi chủ dự án trong Chat.
_OWNER = "You"

def _names(agents):
    """Tên theo role (`Lead`, `Doc Reader`) của từng agent. Role có hai agent, hoặc tên trùng id của agent khác, thì agent giữ id của nó;
    id dễ nhầm với chủ dự án hay với một role khác thì có role của nó đi kèm."""
    labels = {agent: role.replace("_", " ").title() for agent, role in agents}
    used, owners = Counter(labels.values()), {agent.lower(): agent for agent in labels}
    misleading = {_OWNER.lower(), *(role.value for role in Role)}
    names = {agent: label for agent, label in labels.items() if used[label] == 1 and owners.get(label.lower(), agent) == agent}
    names.update({agent: f"{agent} ({role.replace('_', ' ')})" for agent, role in agents if agent not in names and agent.lower() in misleading - {role}})
    return names

# ---------- hỏi nâng trần token ----------

_ASK_WIDTH = 58
# Cửa sổ vừa hiện thì bỏ qua phím chừng này giây, và tính lại từ đầu nếu người dùng vẫn đang gõ: họ gõ lệnh chứ không trả lời.
_ASK_GUARD = 0.5
_MAX_DIGITS = 12
# Lựa chọn đầu tiên khi hết số lần gọi.
_DEFAULT_CALLS = 10
# Như trên cho ba trần còn lại. Bus không đặt mức cao nhất cho hai loại sau, nên chỉ chặn số gõ nhầm.
_DEFAULT_MINUTES, _DEFAULT_HOPS, _DEFAULT_ACTIONS = 10, 10, 50
_MAX_MORE_HOPS, _MAX_MORE_ACTIONS = 100, 1000
# Một yêu cầu xin phép dài hơn chừng này hàng thì không cho phép được ngay trong cửa sổ.
_MAX_ASKED = 8
# Trong khoảng bỏ qua, các phím này không phải là đang gõ lệnh; chuỗi rỗng là phím không có tên, như khi đổi cỡ cửa sổ.
_ASK_KEYS = ("enter", "esc", "up", "down", "")

class Question:
    """Phần chung của các cửa sổ hỏi. `stop`: điều đang hỏi, để biết nó còn đúng không. `_choice`: lựa chọn đang sáng, `None` là phải chọn lại."""
    def wait(self, now):
        self._ready = now + _ASK_GUARD

    def key(self, key, now):
        """Trả về câu trả lời: 0 nếu để sau, `None` nếu chưa trả lời."""
        if now < self._ready:
            if key not in _ASK_KEYS:
                self._choice = None
            self.wait(now)
            return None
        return self._press(key, now)

class Permission(Question):
    """Câu hỏi khi một agent xin phép. `stop`: (action_id, agent, hành động, task, tham số đã làm sạch, câu trả lời có dùng tới hết câu đang hỏi không).

    Enter ngay lúc mở là để sau: cho phép luôn cần ít nhất hai phím. Chỉ cho phép được ở đây khi thấy trọn yêu cầu."""
    def __init__(self, stop):
        self.stop = stop
        self._id, agent, action, task, args, *more = stop
        reading = any(more)
        self._who = wrap(f"{agent} wants to read files in {task}" if reading else f"{agent} wants to run {action} in {task}", _ASK_WIDTH - 4)
        self._args = wrap(f"{_BAR} {args}", _ASK_WIDTH - 4)
        self._whole = len(self._args) <= _MAX_ASKED
        self._options = [*([("approve", "Allow reading until it answers you" if reading else "Allow once")] if self._whole else []),
                         ("deny", "Do not allow" if reading else "Deny"), (0, "Later (the request keeps waiting)")]
        self._choice = len(self._options) - 1

    def _press(self, key, now):
        count = len(self._options)
        if key in ("up", "down"):
            step = 1 if key == "down" else -1
            self._choice = (0 if step == 1 else count - 1) if self._choice is None else (self._choice + step) % count
        elif key.isascii() and key.isdigit() and 1 <= int(key) <= count:
            self._choice = int(key) - 1
        elif key == "esc":
            return 0
        elif key == "enter":
            return None if self._choice is None else self._options[self._choice][0]
        elif key:
            self._choice = None
            self.wait(now)
        return None

    def command(self, answer):
        return f"{answer} {self._id}"

    def later(self):
        return f"next: {self._id} still waits; {MARK}approve {self._id} or {MARK}deny {self._id}"

    def view(self):
        lines = [(text, None) for text in self._who]
        if self._whole:
            lines += [(text, _BOLD) for text in self._args]
        else:
            lines += [(text, _YELLOW) for text in ("Too long to show here. To allow it, choose Later, read all", f"of it in Requests (Tab, PgDn), then {MARK}approve it.")]
        lines += [("", None), *((_option(at, text, at == self._choice)) for at, (_, text) in enumerate(self._options))]
        note = "What you typed was not sent. Choose an answer first." if self._choice is None else ""
        return f"Permission · {self._id}", [*lines, (note, _YELLOW), (f"↑↓ or number, then Enter · Esc later · {MARK} command", _DIM)], None

def _option(at, text, chosen):
    return f"{'❯' if chosen else ' '} {at + 1}. {text}", _BOLD + _CYAN if chosen else None

class Ask(Question):
    """Câu hỏi khi một task hết token. Do harness viết, không có chữ nào của agent. `stop`: (task, đã dùng, trần, số lần gọi)."""
    _WORD, _COMMAND, _STEP = "token", "raise-tokens", DEFAULT_TOKENS
    _TITLE = None

    def __init__(self, stop):
        self.stop = stop
        self.task, self._used, self._limit, *rest = stop
        self._calls = rest[0] if rest else 0
        # Lựa chọn đang sáng; None là người dùng vừa gõ phím lạ, phải chọn lại thì Enter mới có tác dụng.
        self._choice = 0
        # Số đang nhập; None là đang ở danh sách lựa chọn.
        self._digits = None
        self._error = False

    def _press(self, key, now):
        """Trả về số được thêm, 0 nếu để sau, `None` nếu chưa trả lời."""
        return self._choose(key, now) if self._digits is None else self._type(key)

    def command(self, answer):
        return f"{self._COMMAND} {self.task} {answer}"

    def later(self):
        return f"next: {self.task} is paused; {MARK}raise-tokens {self.task} adds {DEFAULT_TOKENS:,} tokens, {MARK}raise-tokens {self.task} <n> another number"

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
        return min(self._STEP, self._room())

    def _room(self):
        return MAX_TASK_TOKENS - self._used

    def _what(self, after):
        return f"Used {self._used:,}/{self._limit:,} {self._WORD}s{after}."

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
        after = f" after {_count(self._calls, 'call')}" if self._calls else ""
        lines = [(self._what(after), None), ("The task is paused; nothing is lost.", None), ("", None)]
        cursor = None
        if self._digits is None:
            # Đủ số lần gọi để dùng hết phần thêm, nếu mỗi lần tốn như trung bình tới giờ; lần cuối được phép vượt.
            count = self._default()
            calls = -(-count * self._calls // self._used) if self._used else 0
            about = f" (about {_count(calls, 'call')})" if calls else ""
            options = (f"Add {_count(count, self._WORD)}{about}", "Another number...", "Later (the task stays paused)")
            lines += [_option(at, text, at == self._choice) for at, text in enumerate(options)]
            note = "What you typed was not sent. Choose an answer first." if self._choice is None else ""
            keys = "↑↓ choose · Enter confirm · Esc commands · Ctrl-C quit"
        else:
            typed = f"> {int(self._digits):,}" if self._digits else "> "
            cursor = len(lines) + 1, cells(typed)
            lines += [(f"How many more {self._WORD}s?", None), (typed, _BOLD), (f"Enter a number from 1 to {self._room():,}." if self._error else "", _YELLOW)]
            note, keys = "", "Enter confirm · Esc back · Ctrl-C quit"
        return f"Out of {self._TITLE or self._WORD + 's'} · {self.task}", [*lines, (note, _YELLOW), (keys, _DIM)], cursor

class AskCalls(Ask):
    """Câu hỏi khi một task hết số lần gọi. `stop`: (task, đã gọi, trần)."""
    _WORD, _COMMAND, _STEP = "call", "raise-calls", _DEFAULT_CALLS

    def later(self):
        return f"next: {self.task} is paused; {MARK}raise-calls {self.task} {_DEFAULT_CALLS} adds {_DEFAULT_CALLS} calls"

    def _room(self):
        return MAX_TASK_CALLS - self._limit

class AskOther(Ask):
    """Phần chung của ba trần còn lại. `stop`: xem `Console._out_of_other`."""
    def __init__(self, stop):
        super().__init__(stop[1:4])
        self.stop = stop

    def later(self):
        count = self._default()
        return f"next: {self.task} is paused; {MARK}{self.command(count)} adds {_count(count, self._WORD)}"

class AskTime(AskOther):
    _WORD, _COMMAND, _STEP, _TITLE = "minute", "extend", _DEFAULT_MINUTES, "time"

    def command(self, answer):
        return super().command(answer * 60)

    def _room(self):
        return (MAX_TASK_SECONDS - self._limit) // 60

    def _what(self, after):
        return f"Used all {_count(self._limit, 'second') if self._limit % 60 else _count(self._limit // 60, 'minute')}."

class AskHops(AskOther):
    _WORD, _COMMAND, _STEP = "message", "resume-task", _DEFAULT_HOPS

    def _room(self):
        return _MAX_MORE_HOPS

    def _what(self, after):
        return f"Messages in a row: {self._used:,}, the limit is {self._limit:,}."

class AskActions(AskOther):
    _WORD, _STEP = "action", _DEFAULT_ACTIONS

    def __init__(self, stop):
        super().__init__(stop)
        self._role = stop[4]

    def command(self, answer):
        return f"raise-budget {self._role} {self.task} {answer}"

    def _room(self):
        return _MAX_MORE_ACTIONS

    def _what(self, after):
        return f"{self._role} used {self._used:,}/{self._limit:,} actions."

_OTHER = {"time": AskTime, "hop": AskHops, "tool": AskActions}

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

def layout(rows, cols, wanted=None, *, waiting=False, reading=False, typed=1):
    """`wanted`: số hàng ô Result cần (0: ô và tiêu đề của nó không hiện); ô chỉ cao chừng đó (tối đa nửa cửa sổ), phần còn lại dành cho Chat.
    `waiting`: có yêu cầu chờ duyệt; không có thì ô Requests chỉ chiếm một hàng và cột phải hẹp lại.
    `reading`: đang đọc diff; ô Result được lấy gần hết cửa sổ nếu cần. `typed`: số hàng của ô gõ lệnh."""
    if rows < MIN_ROWS or cols < MIN_COLS:
        return None
    rows -= typed - 1
    right = max(_MIN_SIDE, (cols - 3) * 2 // 5)
    if not waiting:
        right = min(right, _IDLE_SIDE)
    bottom = rows - 6 - _MIN_TOP if reading else rows - 5 - (rows - 5) // 2
    if wanted is not None:
        bottom = min(bottom, max(wanted, _MIN_RESULT))
    top = rows - 6 - bottom
    if wanted == 0:
        top, bottom = rows - 5, 0
    limits = min(max(_MIN_LIMITS, (top - 1) // 3), top - 2) if waiting else top - 2
    return Areas(cols - 3 - right, right, top, bottom, top - 1 - limits, limits)

class Screen:
    """Trạng thái cả màn hình. Chỉ luồng vẽ dùng: `event` nhận tin từ luồng lõi, `key` nhận phím, `render` trả các dòng cần vẽ."""
    _ORDER = ("result", "chat", "pending", "limits")

    def __init__(self):
        self._panes = {"chat": Pane(follow=True, limit=MAX_CHAT), "pending": Pane(), "limits": Pane(), "result": Pane()}
        self._shown = {"pending": [], "limits": []}
        self._waiting = 0
        # `(task, tình trạng, lệnh cho chạy tiếp)` do lõi gửi; tình trạng là `ready`, `paused` hoặc `draft`.
        self._tasks = []
        # Tên mọi nháp đang có thay đổi, để lệnh không ghi task vẫn gửi đi tên mà người dùng thấy lúc bấm Enter.
        self._drafts = []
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
        # Task của tiêu đề gần nhất: các tin sau trong cùng task không ghi lại nó.
        self._named = None
        # Các task đang dừng vì hết token, câu hỏi đang mở (có thể bị ẩn khi cửa sổ quá nhỏ) và các lần dừng đã trả lời.
        self._stops = []
        self._call_stops = []
        self._limit_stops = []
        # Các yêu cầu chờ duyệt, để hỏi trong cửa sổ: xem `Permission.stop`.
        self._requests = []
        # `(agent nhận lời thường, task đang trò chuyện hoặc chuỗi rỗng)`; `None` là phiên không có dự án.
        self._talk = None
        # `(tên, role)` của các agent trong dự án, để gợi ý sau dấu `@`.
        self._agents = []
        self._names = {}
        # Chữ đã gõ lúc bấm Tab lần đầu, và gợi ý đang được điền: Tab nữa thì sang gợi ý kế tiếp của cùng chữ đó.
        self._stem = None
        self._picked = 0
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
        elif name == "tasks":
            # Task đang chờ mà lại chạy tiếp thì nháp có thể đổi: phần đã xem không còn đúng.
            again = {task for task, state, _ in self._tasks if state == "ready"} - {task for task, state, _ in args[0] if state == "ready"}
            self._read -= again
            if self._changes_of in again:
                # Diff cũ còn nằm trên màn hình, nhưng hiện nó thêm nữa cũng không tính là đã xem.
                self._done = False
            self._tasks = args[0]
        elif name == "drafts":
            self._drafts = args[0]
        elif name == "talk":
            self._talk = args[0]
        elif name == "agents":
            self._agents = args[0]
            self._names = _names(args[0])
        elif name in ("stops", "call_stops", "limit_stops", "asks"):
            setattr(self, {"stops": "_stops", "call_stops": "_call_stops", "limit_stops": "_limit_stops", "asks": "_requests"}[name], args[0])
            if self._ask is not None and self._ask.stop not in (*self._requests, *self._call_stops, *self._stops, *self._limit_stops):
                self._ask, self._asking = None, False

    def _chat(self, text, kind=None):
        self._panes["chat"].add(text, kind)

    def _color(self, agent):
        if agent == HUMAN_ID:
            return _BOLD
        return self._colors.setdefault(agent, _AGENT_COLORS[len(self._colors) % len(_AGENT_COLORS)])

    def _name(self, agent):
        """Tên để đọc trong Chat; lệnh, thông báo và log vẫn dùng id."""
        if agent == HUMAN_ID:
            return _OWNER
        return self._names.get(agent, f"{agent} (agent)" if agent.lower() == _OWNER.lower() else agent)

    def _message(self, from_, to, type_, task, lines):
        where = "" if task == self._named else f" · {task}"
        self._named = task
        self._speak(f"{self._name(from_)} → {self._name(to)}{where}", _BOLD + self._color(from_), from_, lines)

    def _answer(self, task, agent, lines):
        self._named = task
        self._speak(f"{_RULE}ANSWER FOR YOU · {self._name(agent)} · {task} ", _BANNER + self._color(agent), agent, lines)
        self._panes["chat"].put("(the words of the agent, not checked by the harness; /answer shows them again)", _DIM)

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
            what = f"{len(names)} files: {', '.join(shown[:_MAX_NAMES])}" + (f", +{len(shown) - _MAX_NAMES}" if len(shown) > _MAX_NAMES else "")
        pane = self._panes["chat"]
        (pane.replace if joined else pane.put)(f"· {self._name(agent)} {_WORK[verb]} {what}", _DIM)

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
            self._focus = "result"

    def key(self, key):
        """Trả về một dòng lệnh khi người dùng gõ xong và dòng đó được gửi đi, còn lại `None`."""
        if self._asking and key == MARK and isinstance(self._ask, Permission):
            # Đang gõ một lệnh, như `/approve act_001`: không nuốt mất nó.
            self._reply(0)
        if self._asking:
            return self._reply(self._ask.key(key, self._now))
        if key == "tab" and (offers := self._offers()):
            self._stem, self._picked = (self._editor.text, 0) if self._stem is None else (self._stem, (self._picked + 1) % len(offers))
            self._editor.fill(offers[self._picked][0])
            return None
        if key:
            # Phím không có tên, như khi đổi cỡ cửa sổ, không phải là gõ thêm.
            self._stem = None
        pane = self._panes[self._focused()]
        if key == "tab":
            self._next_pane()
        elif key in ("next", "prev"):
            if self._panes["result"].files() is not None:
                self._panes["result"].jump(1 if key == "next" else -1)
                self._focus = "result"
        elif key in ("pgup", "pgdn"):
            pane.scroll((1 if key == "pgdn" else -1) * max(pane._height - 1, 1))
        elif key in ("home", "end") and not self._editor.text:
            pane.scroll(pane._total() if key == "end" else -pane._total())
        else:
            line = self._editor.key(key)
            if line and line.strip():
                return self._command(line.strip())
        return None

    def _focused(self):
        """Ô nhận phím cuộn. Ô Result chưa có gì thì không hiện: Chat nhận thay, và Result nhận lại ngay khi có dòng đầu tiên."""
        return "chat" if self._focus == "result" and self._panes["result"].empty() else self._focus

    def _next_pane(self):
        order, at = self._ORDER, self._focus
        if self._panes["result"].empty():
            order, at = [name for name in order if name != "chat"], "result" if at == "chat" else at
        self._focus = order[(order.index(at) + 1) % len(order)]

    def _offers(self):
        """Các gợi ý `(chữ được điền, cách gõ, ý nghĩa)` cho tên lệnh, tên agent đang gõ ở đầu dòng, hay phần sau `/effort`. Chỉ để điền chữ: Enter luôn gửi đúng chữ trong ô gõ."""
        typed = self._editor.text if self._stem is None else self._stem
        if typed.startswith(_EFFORT):
            offers = _effort_offers(typed, self._agents)
        elif typed.startswith(MARK):
            offers = [offer for offer in _COMMAND_OFFERS if self._talk is not None or offer[0].rstrip() not in _PROJECT_ONLY]
        elif typed.startswith("@"):
            offers = [(f"@{name} ", f"@{name}", role) for name, role in self._agents]
        else:
            return []
        return [offer for offer in offers if offer[0].rstrip().startswith(typed)]

    def _reply(self, answer):
        if answer is None:
            return None
        asked, self._ask, self._asking = self._ask, None, False
        self._answered.add(asked.stop)
        if answer:
            # Kết quả của lệnh này sắp thay phần thay đổi đang nằm dưới cửa sổ: thoáng thấy một khung hình không phải là đã xem.
            self._changes_of = None
            return asked.command(answer)
        self.event("chat", asked.later())
        return None

    def _open(self, now):
        """Mở câu hỏi kế tiếp, nhưng không chen vào dòng đang gõ."""
        if self._asking or self._editor.text:
            return
        if self._ask is None:
            waiting = [(kind, stop) for kind, stops in ((Permission, self._requests), (AskCalls, self._call_stops), (Ask, self._stops)) for stop in stops if stop not in self._answered]
            waiting += [(_OTHER[stop[0]], stop) for stop in self._limit_stops if stop not in self._answered]
            if not waiting:
                return
            kind, stop = waiting[0]
            self._ask = kind(stop)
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

    def _under(self, grid, cols, offers):
        """Vẽ danh sách gợi ý đè lên các hàng cuối của `grid`, ngay trên ô gõ."""
        first = max(self._picked - _MAX_OFFERS + 1, 0) if self._stem is not None else 0
        shown = offers[first:first + _MAX_OFFERS]
        what = _offer_title(offers[0][0])
        many = f" {first + 1}-{first + len(shown)} of {len(offers)} ─" if len(offers) > len(shown) else ""
        rows = [[("├" + fit(f"─ {what} ─{many}" + "─" * cols, cols - 2) + "┤", None)]]
        left = max(cells(usage) for _, usage, _ in shown)
        for at, (_, usage, meaning) in enumerate(shown, start=first):
            chosen = self._stem is not None and at == self._picked
            text = _clip(f"{'❯' if chosen else ' '} {usage}{' ' * (left - cells(usage))}  {meaning}", cols - 2)
            rows.append([("│", None), (fit(text, cols - 2), _BOLD + _CYAN if chosen else None), ("│", None)])
        grid[-len(rows):] = rows

    def _command(self, line):
        if line.startswith(MARK) and line[len(MARK):].strip():
            return self._submit(line[len(MARK):])
        if self._talk is not None and not line.startswith(MARK):
            return self._words(line)
        self.event("chat", "warning: nothing was sent: a command starts with /, like /help or /quit (the ↑ key brings the line back)")
        return None

    def _words(self, line):
        """Lời thường cho agent. Gõ đúng một lệnh mà quên dấu `/` thì nhắc, không gửi: mỗi lời là một lần gọi model."""
        command = self._parse(line)
        if command is not None and line.split()[0] not in SHORT and (command.name not in ("chat", "new", "say", "task") or not command.args):
            self.event("chat", f"warning: nothing was sent; for the command type {MARK}{command.name} (the ↑ key brings the line back)")
            return None
        if self._busy.agent is not None:
            self.event("chat", f"note: your message waits until {self._busy.agent} finishes this step")
        return f"{_TALK} {line}"

    def _where(self):
        """Lời đang gõ sẽ tới ai."""
        if self._talk is None:
            return ""
        typed = self._editor.text.lstrip()
        if typed.startswith(MARK):
            return "─ command "
        to, task = self._talk
        if typed.startswith("@"):
            to = typed[1:].split(None, 1)[0] if typed[1:2].strip() else "?"
        return f"─ to {to} · {task or 'new task'} ── @<agent> talks to another · {MARK}new starts over "

    def _submit(self, line):
        command = self._parse(line)
        if command is not None and command.name in ON_DRAFT and not command.args:
            if len(self._drafts) != 1:
                which = f"which one: {', '.join(self._drafts)}" if self._drafts else "there is no draft with changes"
                self.event("chat", f"warning: nothing was sent, {which}")
                return None
            line = f"{command.name} {self._drafts[0]}"
            command = self._parse(line)
        if command is not None and command.name == "changes":
            self._read.discard(command.args[0])
            self._asked[command.args[0]] += 1
        elif command is not None and command.name == "apply" and len(command.args) == 1:
            task = command.args[0]
            if task not in self._read:
                self.event("chat", f"warning: {task} was not applied: first type /changes {task} and scroll to the end of the changes")
                return None
            self._read.discard(task)
        return line

    def _reading(self):
        """Đang đọc diff: ô Result có diff và đang được chọn. Tab sang ô khác thì các ô trở lại cỡ thường."""
        return self._changes_of is not None and self._focus == "result"

    def _next(self):
        """Việc kế tiếp của chủ dự án. Chỉ là chữ do harness viết: không phím nào biến nó thành lệnh."""
        if self._waiting:
            return f"{_count(self._waiting, 'request')} waiting for you · {MARK}pending"
        if self._reading() and self._done and self._changes_of not in self._read:
            files = self._panes["result"].files()
            if files is not None and files[1] > 1:
                return "PgDn or Ctrl-F shows more · Ctrl-N next file · Ctrl-P file before"
            return f"PgDn or Ctrl-F shows more of {self._changes_of}, End goes to its end"
        # Task đang dừng đứng trước task đã xong; `sorted` giữ thứ tự trong mỗi nhóm.
        tasks = sorted((item for item in self._tasks if item[1] != "draft"), key=lambda item: item[1] != "paused")
        if not tasks:
            return ""
        task, state, way = tasks[0]
        if state == "paused":
            text = f"{task} is paused · {MARK}{way or f'state {task}'}"
        elif task in self._read:
            text = f"{task} is read · {MARK}apply {task} or {MARK}discard {task}"
        else:
            text = f"{task} is ready · {f'{way} · ' if way else ''}{MARK}changes {task}"
        return text + (f" · {len(tasks) - 1} more, see Limits" if len(tasks) > 1 else "")

    def render(self, rows, cols, now):
        """(các dòng, con trỏ). Mỗi dòng là danh sách `(chữ, mã màu hoặc None)`, rộng đúng `cols` ô."""
        self._now = now
        typed, (down, at), above, below = self._editor.rows(max(cols - 4, 2), _MAX_TYPED)
        areas = layout(rows, cols, self._panes["result"].height_at(cols - 2) if cols >= MIN_COLS else None, waiting=self._waiting > 0, reading=self._reading(), typed=len(typed))
        if areas is None:
            self._asking = False
            return self._small(rows, cols), None
        self._open(now)
        views = {
            "chat": self._panes["chat"].view(areas.left, areas.top), "pending": self._panes["pending"].view(areas.right, areas.pending),
            "limits": self._panes["limits"].view(areas.right, areas.limits), "result": self._panes["result"].view(cols - 2, areas.bottom),
        }
        if not self._waiting:
            views["pending"] = [("nothing waits for you", _DIM)]
        if self._panes["limits"].empty():
            views["limits"] = [("no task yet", _DIM)]
        offers = self._offers()
        if self._asking or offers:
            # Cửa sổ hỏi hay danh sách gợi ý đang che: những gì ở dưới chưa tính là đã xem.
            self._panes["result"].seen_end = False
        if self._changes_of is not None and self._done and self._panes["result"].seen_end and self._asked[self._changes_of] <= 0:
            self._read.add(self._changes_of)
        left = self._pad(views["chat"], areas.top)
        right = self._pad(views["pending"], areas.pending) + [None] + self._pad(views["limits"], areas.limits)
        grid = [[("┌", None), self._title("chat", "Chat", areas.left), ("┬", None), self._title("pending", "Requests", areas.right), ("┐", None)]]
        for (text, color), side in zip(left, right):
            row = [("│", None), *self._painted(text, areas.left, color)]
            if side is None:
                row += [("├", None), self._title("limits", "Limits", areas.right), ("┤", None)]
            else:
                row += [("│", None), (fit(side[0], areas.right), side[1]), ("│", None)]
            grid.append(row)
        if areas.bottom:
            grid.append([("├", None), self._title("result", "Result", areas.left), ("┴" + "─" * areas.right + "┤", None)])
        for text, color in self._pad(views["result"], areas.bottom):
            grid.append([("│", None), (fit(text, cols - 2), color), ("│", None)])
        status = " · ".join(filter(None, (self._busy.text(now), self._next())))
        if offers:
            self._under(grid, cols, offers)
        where = "├" + fit(self._where() + "─" * cols, cols - 2) + "┤"
        joint = areas.left + 1
        if not areas.bottom and not offers and cells(where[:joint]) == joint and where[joint] == "─":
            where = where[:joint] + "┴" + where[joint + 1:]
        grid.append([(where, None)])
        grid.append([("│", None), (fit(status, cols - 2), _CYAN), ("│", None)])
        marks = ["> ", *["  "] * (len(typed) - 1)]
        if below:
            marks[-1] = "↓ "
        if above:
            marks[0] = "↑ "
        grid += [[("│" + mark + fit(text, cols - 4) + "│", None)] for mark, text in zip(marks, typed)]
        grid.append([("└" + fit((_HELP_OFFERS if offers else _HELP) + "─" * cols, cols - 2) + "┘", None)])
        return grid, self._over(grid, cols) if self._asking else (rows - 1 - len(typed) + down, 3 + at)

    @staticmethod
    def _painted(text, width, color):
        text = fit(text, width)
        return [(text[:1], color[0]), (text[1:], color[1])] if isinstance(color, tuple) else [(text, color)]

    @staticmethod
    def _pad(view, height):
        return view + [("", None)] * (height - len(view))

    def _title(self, name, title, width):
        files = self._panes[name].files()
        text = title if files else f"{title} {self._panes[name].position()}".rstrip()
        if files:
            text += f" · file {files[0]}/{files[1]}"
        if name == "result" and self._reading() and (percent := self._panes[name].percent()):
            text += " · read" if self._changes_of in self._read else f" · {percent}%"
        if files:
            # Đường dẫn do agent đặt nên đứng cuối: nó không giả được phần nói đã xem tới đâu.
            text += f" · {_clip_start(files[2], width - cells(text) - 6)}"
        focused = name == self._focused()
        return fit("─" + (f"[{text}]" if focused else f" {text} ") + "─" * width, width), _BOLD if focused else None

    def _small(self, rows, cols):
        lines = [f"Too small, at least {MIN_COLS}x{MIN_ROWS} is needed. Commands still work, /quit leaves."] + [""] * (rows - 1)
        if rows > 1:
            lines[-1] = "> " + self._editor.rows(max(cols - 2, 2), 1)[0][0]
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
        # Như trên, cho các lần dừng vì hết số lần gọi.
        self._call_stops = {}
        # Ba trần còn lại: {(lý do, task): xem `Console._out_of_other`}.
        self._limit_stops = {}
        # Lệnh cho từng task đang dừng chạy tiếp: {task: {lý do: lệnh}}, thông báo mới nhất đứng cuối.
        self._ways = {}
        # Kết quả test lúc task báo xong, bằng lời.
        self._tests = {}
        # Các dòng lúc kết thúc phiên, để in lại ở màn hình thường.
        self.last = []
        for _, adapter in self._model_adapters():
            adapter.on_live = self._show_live

    def serve(self, lines, idle=1.0):
        # Việc đã giao trong scenario phải hiện trước những gì nó gây ra.
        self._publish()
        return super().serve(lines, idle)

    def handle(self, line):
        if line is INTERRUPT:
            self._closing = True
            raise KeyboardInterrupt
        if line.split(None, 1)[:1] == [_TALK]:
            # Lời nói với agent không phải lệnh: để yên ô Result, mọi lỗi hiện trong Hội thoại.
            try:
                return super().handle(line)
            finally:
                self._publish()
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

    def _stopped(self, task_id, reason, why, way):
        super()._stopped(task_id, reason, why, way)
        ways = self._ways.setdefault(task_id, {})
        ways.pop(reason, None)
        ways[reason] = way

    def _way(self, task_id):
        """Lệnh nới trần được báo gần nhất trong các trần còn đang chặn task."""
        still = self._bus.pause_reasons(task_id)
        return next((way for reason, way in reversed(self._ways.get(task_id, {}).items()) if reason in still), "")

    def _out_of_tokens(self, task_id, used, limit):
        self._stops[task_id] = used, limit

    def _out_of_calls(self, task_id, used, limit):
        self._call_stops[task_id] = used, limit

    def _out_of_other(self, stop):
        # Còn chưa tới một phút thì không có lựa chọn nào trong cửa sổ dùng được.
        if stop[0] != "time" or stop[3] + 60 <= MAX_TASK_SECONDS:
            self._limit_stops[stop[:2]] = stop

    def _show_reports(self):
        # Tin nhắn có trước báo cáo cuối thì phải hiện trước.
        self._publish()
        super()._show_reports()

    def _announce(self, task_id, agent_id, body, dropped):
        self._post("answer", sanitize(task_id), sanitize(agent_id), _said(body))

    def _finish(self, reason, code):
        self._closing = True
        return super()._finish(reason, code)

    def _show_replies(self):
        # Chính tin đó đã nằm trong Hội thoại (`_publish`); chỉ còn lời của harness về nó.
        self._publish()
        super()._show_replies()

    def _show_reply(self, task_id, agent_id, body):
        pass

    def _say_sent(self, text):
        if self._in_command:
            super()._say_sent(text)

    def _shown_lines(self, message):
        """(các dòng để hiện, số dòng của chủ dự án không hiện, số dòng do harness thêm). Chỉ tin của chủ dự án bị rút gọn: danh sách tệp và quy trình do harness thêm vào rất dài."""
        lines = _said(message.body)
        if message.from_ != HUMAN_ID:
            return lines, 0, 0
        own = len(self._own.split("\n")) if self._own is not None and message.body.startswith(self._own) else len(lines)
        kept = lines[:min(own, _MAX_OWN)]
        return kept, min(own, len(lines)) - len(kept), max(len(lines) - own, 0)

    def _columns(self):
        return super()._columns() - _BORDERS

    def _say(self, text, kind=None):
        if self._closing or text.startswith("fatal "):
            self.last.append(text)
        self._post("result" if self._in_command else "chat", text, kind)

    def _publish(self):
        if self.project is not None:
            # Trước mọi tin nhắn: tiêu đề của chúng dùng các tên này.
            self._send("agents", [(sanitize(agent.agent_id), agent.role.value) for agent in self.project.scenario.agents])
        history = self._bus.history
        for message in history[self._told:]:
            # Kết quả của từng việc đã có dòng `* agent ...`; nội dung tệp đọc được thì quá dài để hiện ở đây.
            if message.from_ != HARNESS_ID:
                lines, more, added = self._shown_lines(message)
                self._post("message", sanitize(message.from_), sanitize(message.to), message.type.value, sanitize(message.task_id), lines)
                if more:
                    self._post("chat", f"note: {_count(more, 'more line')} {'was' if more == 1 else 'were'} sent with this message", None)
                if added:
                    self._post("chat", f"+ {_count(added, 'line')} from the harness", "note")
        self._told = len(history)
        requests = [lines for action_id in self._bus.pending_approvals() if (lines := self._request(action_id))]
        self._send("pending", [line for lines in requests for line in lines], len(requests))
        self._send("limits", self._limits())
        self._send("tasks", self._needs())
        self._send("drafts", [sanitize(task_id) for task_id, _ in self._gateway.unapplied()])
        self._send("stops", self._still_stopped())
        self._send("call_stops", self._still_out_of_calls())
        self._send("limit_stops", self._still_limited())
        self._send("asks", self._asks())
        if self.project is not None:
            self._send("talk", [self.project.to, "" if self._talk_over() else sanitize(self.talk)])

    def _asks(self):
        """Mỗi yêu cầu một cửa sổ; các tệp Lead xin đọc cho cùng câu hỏi thì chung một cửa sổ, vì chung một câu trả lời."""
        found = [(action_id, self._gateway.request(action_id)) for action_id in self._bus.pending_approvals()]
        asks, reading = [], {}
        for action_id, request in found:
            if request is None:
                continue
            together = getattr(request, "for_question", False)
            if together:
                paths = reading.setdefault((request.agent_id, request.task_id), [])
                paths.append(f"all files it may read, for the words: {', '.join(request.args['find'])}" if request.action == "fs.search" else request.args["path"])
                if len(paths) > 1:
                    continue
            asks.append((action_id, request, paths if together else request.args, together))
        return [(sanitize(action_id), sanitize(request.agent_id), sanitize(request.action), sanitize(request.task_id), render_args(args, _MAX_REQUEST), together)
                for action_id, request, args, together in asks]

    def _show_live(self):
        """Gọi trong lúc luồng lõi đang chờ model, có thể từ luồng đọc đầu ra: chỉ đọc, và chỉ gửi ô Limits."""
        self._send("limits", self._limits())

    def _send(self, name, lines, *more):
        if self._sent.get(name, []) != lines:
            self._sent[name] = lines
            self._post(name, lines, *more)

    def _needs(self):
        """Task cần chủ dự án (đang dừng, hoặc xong và có nháp) và các nháp còn lại, theo tên."""
        states = {task_id: self._bus.task_state(task_id) for task_id, _, _ in self._bus.task_calls()}
        found = {task_id: ("ready", self._tests.get(task_id, "")) if states.get(task_id) == "awaiting_merge" else ("draft", "") for task_id, _ in self._gateway.unapplied()}
        found |= {task_id: ("paused", self._way(task_id)) for task_id, state in states.items() if state.startswith("paused")}
        return [(sanitize(task_id), *found[task_id]) for task_id in sorted(found)]

    def _checked(self, task_id):
        runs = super()._checked(task_id)
        self._tests[task_id] = test_words(runs) or ""
        return runs

    def _still_stopped(self):
        """Các task còn dừng vì hết token: đã nới, đã hủy hay đã xong thì không hỏi nữa."""
        if not self._stops:
            return []
        tokens = {task_id: (used, limit) for task_id, used, limit in self._bus.task_tokens()}
        calls = {task_id: used for task_id, used, _ in self._bus.task_calls()}
        self._stops = {task_id: stop for task_id, stop in self._stops.items()
                       if tokens.get(task_id) == stop and self._bus.task_state(task_id).startswith("paused")}
        return [(sanitize(task_id), *stop, calls.get(task_id, 0)) for task_id, stop in self._stops.items()]

    def _still_out_of_calls(self):
        calls = {task_id: (used, limit) for task_id, used, limit in self._bus.task_calls()} if self._call_stops else {}
        self._call_stops = {task_id: stop for task_id, stop in self._call_stops.items()
                            if calls.get(task_id) == stop and self._bus.task_state(task_id).startswith("paused")}
        return [(sanitize(task_id), *stop) for task_id, stop in self._call_stops.items()]

    def _still_limited(self):
        self._limit_stops = {(reason, task_id): stop for (reason, task_id), stop in self._limit_stops.items()
                             if reason in self._bus.pause_reasons(task_id) and self._bus.task_state(task_id).startswith("paused")}
        return [(reason, sanitize(task_id), *stop[2:]) for (reason, task_id), stop in self._limit_stops.items()]

    def _request(self, action_id):
        request = self._gateway.request(action_id)
        if request is None:
            return []
        return [f"{sanitize(action_id)} {sanitize(request.action)} agent={sanitize(request.agent_id)} task={sanitize(request.task_id)}",
                "  " + render_args(request.args, _MAX_REQUEST)]

    def _limits(self):
        """Hai dòng mỗi task; task đang chạy đứng đầu, rồi task đang dừng, và mới trước cũ. Task đứng đầu và task đang gọi model có thêm
        một dòng mỗi model. Lần gọi đang chạy được cộng số tạm; chi tiết từng agent ở `usage`."""
        tokens = {task_id: (used, limit) for task_id, used, limit in self._bus.task_tokens()}
        lives = [live for _, adapter in self._model_adapters() if (live := adapter.live) is not None]
        used_up = [(task_id, model, taken + given, guess) for task_id, model, _, _, taken, given, guess in self._used()]
        used_up += [(task_id, model, taken + given, True) for task_id, model, taken, given in lives]
        guessed = {task_id for task_id, _, _, guess in used_up if guess}
        running = {(task_id, model) for task_id, model, _, _ in lives}
        tasks = [(task_id, self._bus.task_state(task_id), used, limit) for task_id, used, limit in self._bus.task_calls()]
        lines = []
        for task_id, _, used, limit in sorted(reversed(tasks), key=lambda task: _rank(task[1])):
            spent, most = tokens.get(task_id, (0, None))
            spent += sum(taken + given for name, _, taken, given in lives if name == task_id)
            calls, total = _of(used, limit), ("~" if task_id in guessed else "") + _of(spent, most, _short)
            lines += [f"{sanitize(task_id)}  {self._state_words(task_id)}", f"  {calls} calls · {total} tokens"]
            if len(lines) == 2 or any(name == task_id for name, _ in running):
                lines += _by_model([(model, count, guess, (task_id, model) in running) for name, model, count, guess in used_up if name == task_id])
        return lines

def _by_model(items):
    """Một dòng mỗi model, theo tên; `▲` là model đang trả lời. `items`: `(model, số token, có phần ước lượng, đang chạy)`."""
    sums = {}
    for model, count, guess, busy in items:
        total, guessed, _ = sums.get(model, (0, False, False))
        sums[model] = total + count, guessed or guess, busy
    names = {model: sanitize(model) for model in sums}
    width = max(map(len, names.values()), default=0)
    return [f"  {names[model].ljust(width)}  {'~' if guess else ''}{_finer(total)}{' ▲' if busy else ''}" for model, (total, guess, busy) in sorted(sums.items())]

def _rank(state):
    if state in ("running", "waiting_approval"):
        return 0
    return 1 if state.startswith("paused") else 2 if state == "awaiting_merge" else 3

def _of(used, limit, show=str):
    return show(used) if limit is None else f"{show(used)}/{show(limit)}"

def _short(number):
    """Từ 10.000 thì tính theo nghìn, làm tròn xuống: ô này chỉ rộng 30 ở cửa sổ nhỏ nhất."""
    return f"{number:,}" if number < 10_000 else f"{number // 1000:,}k"

def _finer(number):
    """Như `_short` nhưng thêm một số lẻ, để thấy được số đang chạy."""
    return f"{number:,}" if number < 10_000 else f"{number // 1000:,}.{number % 1000 // 100}k"

_FILE_WORK = {"fs.read": "read", "fs.write": "write", "fs.edit": "edit"}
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
    curses.KEY_PPAGE: "pgup", curses.KEY_NPAGE: "pgdn", "\x02": "pgup", "\x06": "pgdn", "\x1b": "esc", "\x0e": "next", "\x10": "prev",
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
