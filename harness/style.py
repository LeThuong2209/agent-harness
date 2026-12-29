"""Phần hiện cho người dùng khi đầu ra là terminal thật: màu, bảng, và dòng cho biết agent đang làm gì (3.67).

Màu chỉ bọc quanh cả dòng sau khi chữ đã được làm sạch, nên chữ của agent không tự tô màu được. Đầu ra qua ống không dùng tệp này.
"""
import re
import shlex
import time
from harness.bus import TurnCancels
from harness.gateway import Status, ToolGateway
from harness.text import MAX_SHOW, sanitize

_RESET = "\x1b[0m"
_RED, _GREEN, _YELLOW, _CYAN = "\x1b[31m", "\x1b[32m", "\x1b[33m", "\x1b[36m"
_BOLD, _DIM, _ALERT = "\x1b[1m", "\x1b[2m", "\x1b[1;33m"
# Theo đầu dòng của harness. Dòng chứa chữ của agent luôn có tiền tố `  |` nên không khớp dòng nào ở đây.
_STARTS = (
    (re.compile(r"error |fatal "), _RED),
    (re.compile(r"approval needed: "), _ALERT),
    (re.compile(r"warning: |task \S+ stopped: |agent \S+ in task "), _YELLOW),
    (re.compile(r"ok "), _GREEN),
    (re.compile(r"next: |to apply: "), _CYAN),
    (re.compile(r"report "), _BOLD),
    (re.compile(r"note: |\* "), _DIM),
)
_KINDS = {"title": _BOLD, "quote": None}
# Ký tự đứng ngay sau tiền tố bốn ký tự (`  | ` hoặc `  |!`) của một dòng diff.
_SIGNS = {"+": _GREEN, "-": _RED, "@": _CYAN}
_SIGN_AT = 4
_VERBS = {"fs.write": "wrote", "fs.read": "read", "fs.delete": "deleted", "net.fetch": "fetched", "shell.run": "ran"}
_TARGETS = {"net.fetch": "url", "shell.run": "command"}

class Style:
    def __init__(self, color):
        self._color = color

    def paint(self, text, kind=None):
        """`kind`: `diff`, `title`, `quote` (chữ của agent, không tô), hoặc `None` là nhìn đầu dòng."""
        code = self._code(text, kind) if self._color else None
        return text if code is None else f"{code}{text}{_RESET}"

    @staticmethod
    def _code(text, kind):
        if kind == "diff":
            return _SIGNS.get(text[_SIGN_AT:_SIGN_AT + 1])
        if kind is not None:
            return _KINDS[kind]
        return next((code for pattern, code in _STARTS if pattern.match(text)), None)

def style_for(stream, env):
    """`None` khi `stream` không phải terminal: đầu ra giữ nguyên dạng cũ cho script đọc."""
    if not stream.isatty():
        return None
    return Style(not env.get("NO_COLOR") and env.get("TERM") != "dumb")

def table(rows):
    widths = [max(map(len, column)) for column in zip(*rows)]
    return ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in rows]

def _target(action):
    """Đường dẫn, URL hoặc lệnh mà agent đưa ra; chữ rỗng nếu sai kiểu."""
    args = action.args if isinstance(action.args, dict) else {}
    value = args.get(_TARGETS.get(action.action, "path"))
    if isinstance(value, (list, tuple)) and all(isinstance(item, str) for item in value):
        value = shlex.join(value)
    return sanitize(value, MAX_SHOW) if isinstance(value, str) else ""

class Activity:
    """In một dòng mỗi khi agent bắt đầu, làm một việc, hoặc xong lượt. In hỏng thì bỏ qua: không được làm hỏng lượt của agent."""
    def __init__(self, say, clock=time.monotonic):
        self._say = say
        self._clock = clock

    def started(self, agent_id, task_id):
        self._show(f"{sanitize(agent_id)} is working on {sanitize(task_id)}...")
        return self._clock()

    def finished(self, agent_id, started):
        self._show(f"{sanitize(agent_id)} finished after {self._clock() - started:.0f}s")

    def action(self, agent_id, action, result):
        what = f"{sanitize(action.action)} {_target(action)}".rstrip()
        reason = result.error or (result.rule.value if result.rule else None)
        why = f" ({sanitize(reason)})" if reason else ""
        if result.status is Status.EXECUTED:
            text = f"{_VERBS[action.action]} {_target(action)}" if action.action in _VERBS else f"did {what}"
        elif result.status is Status.STUBBED:
            text = f"asked for {what} (stub, nothing ran)"
        elif result.status is Status.DENIED:
            text = f"was refused: {what}{why}"
        elif result.status is Status.FAILED:
            text = f"failed: {what}{why}"
        elif result.status is Status.PAUSED:
            text = f"is on hold: {what}"
        else:
            # Chờ duyệt và báo cáo cuối đã có dòng riêng của console.
            return
        self._show(f"{sanitize(agent_id)} {text}")

    def _show(self, text):
        try:
            self._say(f"* {text}")
        except Exception:
            pass

class WatchedTurns(TurnCancels):
    """`TurnCancels` báo thêm lúc mỗi lượt bắt đầu và kết thúc."""
    def __init__(self, watch):
        super().__init__()
        self._watch = watch
        self._started = {}

    def begin(self, agent_id, task_id):
        event = super().begin(agent_id, task_id)
        self._started[event] = agent_id, self._watch.started(agent_id, task_id)
        return event

    def end(self, event):
        super().end(event)
        started = self._started.pop(event, None)
        if started is not None:
            self._watch.finished(*started)

class WatchedGateway(ToolGateway):
    """`ToolGateway` báo thêm kết quả của từng việc; không đổi quyết định hay kết quả nào."""
    def __init__(self, *args, watch, **kwargs):
        super().__init__(*args, **kwargs)
        self.watch = watch

    def execute(self, context, action, **kwargs):
        result = super().execute(context, action, **kwargs)
        try:
            self.watch.action(context.agent_id, action, result)
        except Exception:
            # Dữ liệu lạ của agent không được làm mất kết quả vừa có.
            pass
        return result
