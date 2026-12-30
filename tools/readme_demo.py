"""Dựng ảnh động của README: `python -m tools.readme_demo docs/images/demo.gif`. Cần `rsvg-convert` và `ffmpeg`.

Phiên chạy là thật (bus, policy, bản nháp, giao diện chia ô) trong một thư mục tạm; chỉ câu trả lời và số token của model là
kịch bản viết sẵn. Không gọi model, không ra mạng. Đồng hồ cũng giả, nên mỗi lần dựng cho cùng một ảnh.
"""

import contextlib
import html
import io
import json
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from harness import __main__ as cli
from harness import init
from harness.llm import Completion, LlmAdapter
from harness.project import load_project
from harness.tui import Screen, ScreenActivity, TuiConsole, cells, welcome

ROWS, COLS = 32, 104
_SIZE, _WIDE, _HIGH, _PAD, _BAR = 15, 9.03, 18, 16, 34
_FONT = "Menlo, 'DejaVu Sans Mono', monospace"
_BACK, _TEXT = "#0d1117", "#d1d7e0"
_COLORS = {"31": "#ff7b72", "32": "#56d364", "33": "#e3b341", "34": "#79c0ff", "35": "#d2a8ff", "36": "#56d4dd"}
_PARALLEL = 4
# Mỗi ký tự kẻ khung có nét đi về những phía nào.
_LEFT, _RIGHT, _UP, _DOWN = "─┐┘┬┴┤", "─┌└┬┴├", "│└┘┴├┤", "│┌┐┬├┤"
_DRAWN = frozenset("─│┌┐└┘├┤┬┴━▌")
_LINE = "#484f58"

_CODE = '''"""Small helpers for lists of numbers."""

def mean(values):
    return sum(values) / len(values)
'''
_FIXED = _CODE.replace("    return sum", "    if not values:\n        return 0\n    return sum")
_TEST = '''from stats import mean

def test_the_mean_of_nothing_is_zero():
    assert mean([]) == 0
'''

def _say(to, body, type_="report"):
    return {"kind": "message", "to": to, "type": type_, "body": body}

def _do(action, **args):
    return {"kind": "action", "action": action, "args_json": json.dumps(args)}

# Mỗi agent: các câu trả lời lần lượt, `(token vào, token ra, đề xuất)`.
_ANSWERS = {
    "lead_1": [
        (2328, 126, [_say("coder_1", "1. mean([]) returns 0. 2. Other results stay the same.\n3. Add a test for the empty list.", "task")]),
        (2967, 49, [_do("fs.read", path="src/stats.py"), _do("fs.read", path="tests/test_stats.py")]),
        (3410, 111, [_do("task.report", body="Done: mean([]) now returns 0, everything else is unchanged.\nI read both files; the new test has not run yet.")]),
    ],
    "coder_1": [
        (2193, 109, [_do("fs.read", path="src/stats.py")]),
        (3895, 387, [_do("fs.write", path="src/stats.py", content=_FIXED), _do("fs.write", path="tests/test_stats.py", content=_TEST)]),
        (4579, 166, [_say("lead_1", "Both files are written. I have not run anything.")]),
        (4702, 233, [_say("human", "You asked for 0, so callers can keep doing arithmetic.\nNone would be safer if an empty list means missing data.")]),
    ],
}

class _Clock:
    now = 100.0

    def __call__(self):
        return self.now

class _Scripted(LlmAdapter):
    def __init__(self, spec, film, *, log, actions, zones):
        super().__init__(agent_id=spec.agent_id, role=spec.role, kind=spec.kind, clock=film.clock,
                         model=spec.options["model"], effort=spec.options["effort"], log=log, actions=tuple(sorted(actions)), zones=zones)
        self._film = film
        self._answers = iter(_ANSWERS[spec.agent_id])

    def _complete(self, system, messages, model, effort, timeout):
        taken, given, outputs = next(self._answers)
        for part in range(1, 5):
            self._progress(taken, given * part // 4)
            self._film.shoot(0.4)
        return Completion(json.dumps({"outputs": outputs}), taken, given)

class Film:
    def __init__(self):
        self.clock, self.screen, self.frames = _Clock(), Screen(), []

    def post(self, *event):
        self.screen.event(*event)

    def shoot(self, seconds):
        self.frames.append((*self.screen.render(ROWS, COLS, self.clock.now), seconds))
        self.clock.now += seconds

    def type(self, text):
        """Gõ từng chữ; trả về dòng được gửi tới lõi."""
        for at, key in enumerate(text):
            self.screen.key("tab" if key == "\t" else key)
            if at % 3 == 2:
                self.shoot(0.1)
        self.shoot(0.7)
        return self.screen.key("enter")

def _set_up(folder):
    (folder / "src").mkdir()
    (folder / "tests").mkdir()
    (folder / "src/stats.py").write_text(_CODE, encoding="utf-8")
    plan = init.propose(folder, ["claude", "codex"])
    # Không chạy test trong đoạn này, nên bỏ hẳn Verifier thay vì để cảnh báo.
    plan.policy["roles"].pop("verifier", None)
    plan.project["agents"] = [agent for agent in plan.project["agents"] if agent["role"] != "verifier"]
    init.create(plan)

def play(folder):
    film = Film()
    _set_up(folder)
    project = load_project(folder)
    options = {"project": project, "--workspace": str(folder), "--log": str(folder / "work.log"), "--tui": True}
    real, cli.build_adapter = cli.build_adapter, lambda spec, **kwargs: _Scripted(spec, film, **kwargs)
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            bus, gateway, log, adapters, turns = cli._build(project.policy, options, {"models": {}, "efforts": {}}, ScreenActivity(film.post, film.clock))
    finally:
        cli.build_adapter = real
    console = TuiConsole(bus, gateway, log, adapters, turns, post=film.post)
    console.project = project
    for line in welcome(project, True):
        film.post("chat", line)
    console._publish()
    def enter(text, pause):
        console.handle(film.type(text))
        film.shoot(0.5)
        while bus.pending:
            console._step()
            film.shoot(0.6)
        film.shoot(pause)
    film.shoot(1.0)
    enter("mean() crashes on an empty list. Make it return 0 and add a test.", 3.0)
    enter("@coder_1 why 0 and not None?", 3.0)
    enter("/ch\t", 3.5)
    enter("/apply", 3.5)
    if (folder / "src/stats.py").read_text(encoding="utf-8") != _FIXED:
        raise SystemExit("the change did not reach the project")
    gateway.close()
    return film.frames

def _style(code):
    marks = re.findall(r"\d+", code or "")
    color = next((_COLORS[mark] for mark in marks if mark in _COLORS), _TEXT)
    return color, "1" in marks, "2" in marks, "7" in marks

def _box(left, top, width, height, color, more=""):
    return f'<rect x="{left:.2f}" y="{top:.2f}" width="{width:.2f}" height="{height:.2f}" fill="{color}"{more}/>'

def _shape(char, left, top, color):
    """Đường kẻ và khối vẽ bằng hình: chữ của phông để hở giữa các hàng và không đều bề rộng."""
    if char == "▌":
        return _box(left, top, 3, _HIGH, color)
    if char == "━":
        return _box(left, top + _HIGH / 2 - 1.5, _WIDE + 0.3, 3, color)
    middle, line = left + _WIDE / 2, []
    if char in _LEFT:
        line.append(_box(left, top + _HIGH / 2, _WIDE / 2 + 1, 1, _LINE))
    if char in _RIGHT:
        line.append(_box(middle, top + _HIGH / 2, _WIDE / 2 + 0.3, 1, _LINE))
    if char in _UP:
        line.append(_box(middle, top, 1, _HIGH / 2 + 1, _LINE))
    if char in _DOWN:
        line.append(_box(middle, top + _HIGH / 2, 1, _HIGH / 2, _LINE))
    return "".join(line)

def draw(grid, cursor):
    """Một khung hình SVG."""
    width, height = round(COLS * _WIDE + 2 * _PAD), ROWS * _HIGH + _BAR + _PAD
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" font-family="{_FONT}" font-size="{_SIZE}">',
           _box(0, 0, width, height, _BACK), _box(0, 0, width, _BAR - 8, "#161b22")]
    out += [f'<circle cx="{18 + 20 * at}" cy="13" r="6" fill="{color}"/>' for at, color in enumerate(("#ff5f57", "#febc2e", "#28c840"))]
    out.append(f'<text x="{width / 2}" y="18" text-anchor="middle" font-size="13" fill="#8b949e">~/my-project — harness</text>')
    for y, row in enumerate(grid):
        x, top = 0, _BAR + y * _HIGH
        for text, code in row:
            color, bold, dim, inverse = _style(code)
            if inverse:
                out.append(_box(_PAD + x * _WIDE, top, cells(text) * _WIDE, _HIGH, color))
                color = _BACK
            look = (' font-weight="bold"' if bold else "") + (' opacity="0.6"' if dim else "")
            # Chữ ASCII đi liền nhau; ký tự khác có thể lấy từ phông có bề rộng khác nên đặt riêng từng cái.
            for piece in re.findall(r"[ -~]+|[^ -~]", text):
                left = _PAD + x * _WIDE
                x += cells(piece)
                if piece in _DRAWN:
                    out.append(_shape(piece, left, top, color))
                elif piece.strip():
                    out.append(f'<text xml:space="preserve" x="{left:.2f}" y="{top + 14}" fill="{color}"{look}>{html.escape(piece)}</text>')
    if cursor is not None:
        out.append(_box(_PAD + cursor[1] * _WIDE, _BAR + cursor[0] * _HIGH, _WIDE, _HIGH, _TEXT, ' opacity="0.7"'))
    return "".join([*out, "</svg>"])

def main(argv):
    if len(argv) != 1:
        print("usage: python -m tools.readme_demo <file.gif>", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as made:
        work = Path(made).resolve()
        (work / "project").mkdir()
        frames = play(work / "project")
        def picture(item):
            at, (grid, cursor, _) = item
            subprocess.run(["rsvg-convert", "-o", work / f"{at:04}.png"], input=draw(grid, cursor).encode(), check=True)
        with ThreadPoolExecutor(_PARALLEL) as pool:
            list(pool.map(picture, enumerate(frames)))
        listed = "".join(f"file '{at:04}.png'\nduration {seconds:.2f}\n" for at, (_, _, seconds) in enumerate(frames))
        (work / "list").write_text(listed + f"file '{len(frames) - 1:04}.png'\n", encoding="utf-8")
        subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-f", "concat", "-i", work / "list", "-fps_mode", "vfr", "-filter_complex",
                        "split[a][b];[a]palettegen=max_colors=64[p];[b][p]paletteuse=dither=none:diff_mode=rectangle", Path(argv[0]).absolute()], check=True, cwd=work)
    print(f"{argv[0]}: {len(frames)} frames, {sum(seconds for *_, seconds in frames):.0f}s, {Path(argv[0]).stat().st_size // 1024} KB")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
