"""Chọn phần đáng đọc của một trang web dài, để không gửi cả trang cho model (3.113).

Chỉ xử lý chữ: không tải gì, không gọi model. Mọi thứ trả về đều lấy từ trang nên vẫn là dữ liệu không đáng tin.
"""

import bisect
import re
from itertools import islice

# Trang ngắn hơn mức này thì gửi cả; dài hơn thì mỗi lần chỉ gửi chừng này ký tự của trang.
MAX_PAGE = 6_000
MAX_CONTENTS = 1_000
MAX_HEADINGS = 2_000
_MAX_START = 4_000
# Nhiều mục cùng khớp thì một mục không được chiếm hết chỗ.
_MAX_SECTION = 3_000
_MAX_TITLE = 80
_MAX_HITS = 500
# Quanh một chỗ khớp: một ít phía trước, phần lớn phía sau (lời giải thích đứng sau tên).
_BEFORE, _AFTER = 200, 1_000
_LEAST = 200
# Khớp ở tiêu đề, ở đầu dòng (chỗ định nghĩa), hay giữa dòng.
_TITLE, _LINE, _INSIDE = 3, 2, 1
_HEADING = re.compile(r"^ {0,3}(#{1,6})[ \t]+\S", re.M)
_FENCE = re.compile(r"^ {0,3}(```|~~~)", re.M)

def markdown_headings(text):
    """(vị trí, cấp) của các tiêu đề `#`, bỏ những dòng nằm trong khối mã."""
    marks = sorted([(match.start(), match[1], None) for match in _FENCE.finditer(text)]
                   + [(match.start(), None, (match.start(), len(match[1]))) for match in _HEADING.finditer(text)], key=lambda mark: mark[0])
    found, fence = [], None
    for _, opened, heading in marks:
        if opened is not None:
            fence = opened if fence is None else None if opened == fence else fence
        elif fence is None:
            found.append(heading)
            if len(found) == MAX_HEADINGS:
                break
    return tuple(found)

def _title(text, start):
    return " ".join(text[start:start + 4 * _MAX_TITLE].split("\n", 1)[0].strip("#¶ \t").split())[:_MAX_TITLE]

def _pattern(term):
    return re.compile(r"\s+".join(map(re.escape, term.split())), re.IGNORECASE)

def _cut(text, low, high):
    """Cắt `text[low:high]` ở chỗ xuống dòng gần cuối, nếu có."""
    if high >= len(text):
        return len(text)
    line = text.rfind("\n", max(low, high - _BEFORE), high)
    return line + 1 if line >= 0 else high

def _around(text, place, low, high):
    """Một khung quanh `place`, không ra ngoài mục `[low, high)`."""
    start = max(low, place - _BEFORE)
    line = text.find("\n", start, place)
    if start > low and line >= 0:
        start = line + 1
    return start, high if place + _AFTER >= high else _cut(text, place + 1, place + _AFTER)

def _contents(text, headings, marked):
    """Dàn ý: mục có từ cần tìm trước, rồi cấp cao trước, tới khi hết chỗ; in theo thứ tự của trang."""
    rows, room = [], MAX_CONTENTS
    for start, _ in sorted(headings, key=lambda item: (item[0] not in marked, item[1], item[0])):
        row = f"{'* ' if start in marked else ''}{start} {_title(text, start)}"
        if len(row) + 1 > room:
            break
        rows.append((start, row))
        room -= len(row) + 1
    if not rows:
        return []
    lines = ["Parts of the page, with the character where each begins" + (" (* has the words):" if marked else ":"), *(row for _, row in sorted(rows))]
    if len(rows) < len(headings):
        lines.append(f"({len(headings) - len(rows)} more parts are not listed)")
    return lines

def _search(text, bounds, titles, terms, start):
    """`{mục: {từ: điểm}}` và `{mục: [(hạng, vị trí)]}` của mọi chỗ khớp từ `start` trở đi. Mục là số thứ tự trong `bounds`."""
    points, places = {}, {}
    for number, pattern in enumerate(map(_pattern, terms)):
        for index, title in titles.items():
            if bounds[index] >= start and pattern.search(title):
                points.setdefault(index, {})[number] = _TITLE
                places.setdefault(index, [])
        for match in islice(pattern.finditer(text, start), _MAX_HITS):
            index = bisect.bisect_right(bounds, match.start()) - 1
            rank = _LINE if match.start() == 0 or text[match.start() - 1] == "\n" else _INSIDE
            scores = points.setdefault(index, {})
            scores[number] = max(rank, scores.get(number, 0))
            places.setdefault(index, []).append((-rank, match.start()))
    return points, places

def _wanted(text, bounds, points, places):
    """Các khoảng cần gửi, mục đáng đọc nhất trước, cộng lại không quá `MAX_PAGE`."""
    spread = {}
    for scores in points.values():
        for number in scores:
            spread[number] = spread.get(number, 0) + 1
    # Từ có ở khắp nơi thì gần như không nói lên điều gì.
    order = sorted(points, key=lambda index: (-sum(score / spread[number] for number, score in points[index].items()), index))
    spans, room = [], MAX_PAGE
    for index in order:
        low, high = bounds[index], bounds[index + 1] if index + 1 < len(bounds) else len(text)
        left = room if len(order) == 1 else min(room, _MAX_SECTION)
        if high - low <= left:
            spans.append((low, high))
            room -= high - low
            continue
        found = [(low, _cut(text, low, low + min(left, _AFTER)))] if _TITLE in points[index].values() else []
        for _, place in sorted(places[index]):
            if not any(one <= place < two for one, two in found):
                found.append(_around(text, place, low, high))
        for one, two in found:
            # Khung chồng lên khung trước thì tính trùng: chỉ gửi ít hơn trần, không bao giờ nhiều hơn.
            two = min(two, one + left)
            if two - one < min(_LEAST, high - one):
                break
            spans.append((one, two))
            left -= two - one
            room -= two - one
    return spans

def joined(spans):
    out = []
    for start, end in sorted(spans):
        if out and start <= out[-1][1]:
            out[-1] = (out[-1][0], max(end, out[-1][1]))
        else:
            out.append((start, end))
    return out

def excerpts(text, headings, terms=(), start=0):
    """Dàn ý của trang, rồi các đoạn có `terms` (không có từ nào thì phần đầu trang), mỗi đoạn ghi rõ vị trí.

    `headings`: (vị trí, cấp) theo thứ tự. Chỉ tìm từ ký tự `start` trở đi.
    """
    marked, missing = frozenset(), []
    if terms:
        bounds = sorted({0, *(place for place, _ in headings)})
        titles = {bisect.bisect_left(bounds, place): _title(text, place) for place, _ in headings}
        points, places = _search(text, bounds, titles, terms, start)
        marked = frozenset(bounds[index] for index in points if index in titles)
        spans = joined(_wanted(text, bounds, points, places))
        if not spans:
            missing = ["None of these words are on this page" + (" after that character." if start else ".")]
    else:
        spans = [(0, _cut(text, 0, _MAX_START))]
    lines = [*missing, *_contents(text, headings, marked)]
    parts = [f"[characters {one}-{two} of {len(text)}]\n{text[one:two]}" for one, two in spans]
    return "\n".join([*lines, *parts])
