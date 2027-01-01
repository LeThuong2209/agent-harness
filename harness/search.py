"""Tìm từ trong nhiều tệp và viết kết quả cho gọn (3.119): tệp nào, dòng nào. Chỉ xử lý chữ; Gateway mở tệp và xét quyền.

Dòng trả về lấy từ tệp nên vẫn là dữ liệu không đáng tin.
"""

import bisect
from dataclasses import dataclass
from harness.outline import defined_name, hits, line_starts

MAX_FOUND = 6_000
_MAX_LINES = 8
_MAX_LINE = 160
# Quanh từ khớp trong một dòng quá dài.
_BEFORE = 60
_DEFINED, _IN_NAME = 3, 1

@dataclass(frozen=True)
class Found:
    """Một tệp có từ cần tìm: `lines` là (số dòng, chữ) theo thứ tự, `more`: số dòng khớp không đưa ra."""
    path: str
    lines: tuple
    more: int
    score: int

def _shown(text, starts, line, place):
    low, high = starts[line - 1], starts[line] if line < len(starts) else len(text)
    if high - low <= _MAX_LINE:
        return text[low:high].strip()
    one = max(low, place - _BEFORE)
    two = min(high, one + _MAX_LINE)
    return ("..." if one > low else "") + text[one:two].strip() + ("..." if two < high else "")

def look(path, text, terms):
    """`Found`, hoặc `None` nếu cả chữ lẫn tên tệp đều không có từ nào. Dòng định nghĩa được giữ trước, rồi tới dòng có từ trọn vẹn."""
    lines, score, starts = {}, 0, None
    for term in terms:
        best = _IN_NAME if term.strip().lower() in path.lower() else 0
        for rank, place in hits(text, term):
            starts = starts or line_starts(text)
            line = bisect.bisect_right(starts, place)
            name = defined_name(path, text[starts[line - 1]:starts[line] if line < len(starts) else len(text)])
            if name is not None and name.lower() == term.strip().lower():
                rank = _DEFINED
            best = max(best, rank)
            if rank > lines.get(line, (0, 0))[0]:
                lines[line] = (rank, place)
        score += best
    if not score:
        return None
    chosen = sorted(sorted(lines, key=lambda line: (-lines[line][0], line))[:_MAX_LINES])
    return Found(path, tuple((line, _shown(text, starts, line, lines[line][1])) for line in chosen), len(lines) - len(chosen), score)

def _files(count):
    return f"{count} file" + ("" if count == 1 else "s")

def listing(found, looked, skipped, cut=False):
    """Kết quả cho agent: tệp khớp nhất trước, tới khi hết chỗ. `looked`: số tệp đã tìm; `cut`: còn tệp chưa xem tới."""
    if found:
        out = f"{len(found)} of {_files(looked)} {'has' if looked == 1 else 'have'} these words:\n"
    else:
        out = f"None of the {_files(looked)} {'has' if looked == 1 else 'have'} these words.\n"
    room, shown = MAX_FOUND, 0
    for item in sorted(found, key=lambda item: (-item.score, item.path)):
        block = f"{item.path}\n" + "".join(f" {line} {text}\n" for line, text in item.lines) + (f" ({item.more} more lines)\n" if item.more else "")
        if len(block) > room:
            break
        out += block
        room -= len(block)
        shown += 1
    if shown < len(found):
        out += f"({len(found) - shown} more files have them; use rarer words to see fewer)\n"
    if skipped:
        out += f"({_files(skipped)} {'was' if skipped == 1 else 'were'} not searched: too long, not text, or with a strange name)\n"
    if cut:
        out += "(there are too many files: some were not searched)\n"
    return out
