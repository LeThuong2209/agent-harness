"""Dàn ý của một tệp và các đoạn có từ cần tìm, để không gửi cả tệp dài cho model (3.117).

Chỉ xử lý chữ: không mở tệp, không chạy mã trong tệp, không gọi model. Mọi thứ trả về đều lấy từ tệp nên vẫn là dữ liệu không đáng tin.
Python đọc bằng `ast` nên chính xác; ngôn ngữ khác nhận diện theo mẫu dòng nên có thể sót.
"""

import ast
import bisect
import re
import warnings
from dataclasses import dataclass
from itertools import islice
from harness.pages import joined, markdown_headings

MAX_OUTLINE = 3_000
# Các đoạn của một lần đọc, cộng lại.
MAX_PARTS = 6_000
_MAX_LABEL = 160
_MAX_NOTE = 100
_MAX_LINE = 400
# Python dài hơn mức này thì không dựng cây cú pháp (tốn bộ nhớ), chỉ nhìn từng dòng.
_MAX_PARSE = 400_000
_MAX_DEPTH = 2
_MAX_COMMENT = 20
_MAX_HITS = 500
# Hàm ngắn có từ cần tìm thì gửi cả hàm; hàm được gọi đúng tên thì dài hơn cũng gửi cả.
_WHOLE, _WHOLE_NAMED = 1_500, 3_000
_MAX_HEAD = 1_000
_LINES_BEFORE, _LINES_AFTER = 2, 6
_BEFORE, _AFTER = 200, 400
# Độ dài ước chừng của dòng tiêu đề trước mỗi đoạn.
_HEADER = 50
# Trùng đúng tên, nằm trong dòng định nghĩa, là một từ trọn vẹn, hay chỉ là một phần của từ.
_NAME, _LABEL, _WORD, _INSIDE = 4, 3, 2, 1

_NEWLINE = re.compile(r"\r\n|\n|\r")
_ID = r"[A-Za-z_$][\w$]*"
_PYTHON = (re.compile(rf"(?:async\s+)?(?:def|class)\s+({_ID})"),)
_ARROW = rf"(?:async\s*)?(?:function\b|\([^()]*\)\s*(?::[^=]*)?=>|{_ID}\s*=>)"
_SCRIPT = (
    re.compile(rf"(?:(?:export|default|declare|abstract|async)\s+)*(?:function\b\s*\*?|(?:class|interface|enum|type|namespace)\s)\s*({_ID})"),
    re.compile(rf"(?:export\s+)?(?:const|let|var)\s+({_ID})\s*(?::[^=]*)?=\s*{_ARROW}"),
    re.compile(rf"[\w$.]*\.({_ID})\s*=\s*{_ARROW}"),
    re.compile(rf"(?:(?:public|private|protected|static|async|get|set|override)\s+)*[*#]?({_ID})\s*\([^()]*\)\s*(?::[^{{;]*)?\{{$"),
)
_MODIFIERS = (r"(?:(?:pub(?:\([^()]*\))?|public|private|protected|internal|static|final|abstract|async|sealed|partial|virtual|override|open|inline|unsafe|extern|"
              r"export|data|suspend)\s+)*")
_OTHER = (
    re.compile(rf"{_MODIFIERS}(?:fn|func|fun|function|def|class|struct|enum|trait|impl|interface|module|protocol|extension|type|record)\s+"
               rf"(?:\([^()]*\)\s*)?(?:self\.)?({_ID})"),
    re.compile(rf"{_MODIFIERS}[\w$<>\[\],.:*&?]+(?:\s+[\w$<>\[\],.:*&?]+)*\s+[*&]*({_ID})\s*\([^()]*\)[^;(){{}}=]*\{{$"),
)
_PATTERNS = {
    **dict.fromkeys(("py", "pyi"), _PYTHON), **dict.fromkeys(("js", "jsx", "mjs", "cjs", "ts", "tsx"), _SCRIPT),
    **dict.fromkeys(("go", "rs", "rb", "java", "kt", "swift", "cs", "php", "c", "h", "cc", "cpp", "hpp", "scala", "dart"), _OTHER),
}
_MARKDOWN = ("md", "markdown")
# Đứng đầu dòng hoặc ở chỗ tên hàm thì đó là câu lệnh, không phải định nghĩa.
_STATEMENTS = frozenset({"if", "for", "while", "switch", "catch", "return", "else", "do", "with", "new", "throw", "await", "case", "foreach", "using", "lock", "match"})
_CLOSER = re.compile(r"[}\])]|end\b")
_COMMENT = re.compile(r"#(?!!)|//|/\*|\*")
_PLAIN = re.compile(r"[a-z]+")
# Các decorator không đổi kiểu trả về.
_HARMLESS = frozenset({"staticmethod", "classmethod", "property"})
_LITERALS = {ast.JoinedStr: "str", ast.List: "list", ast.ListComp: "list", ast.Dict: "dict", ast.DictComp: "dict", ast.Set: "set", ast.SetComp: "set", ast.Tuple: "tuple"}
_CONSTANTS = {bool: "bool", str: "str", int: "int", float: "float", bytes: "bytes", type(None): "None"}
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)

@dataclass(frozen=True)
class Part:
    """Một hàm, lớp hay mục. Dòng đếm từ 1; `first`: nơi chú thích và decorator của nó bắt đầu."""
    name: str
    label: str
    note: str
    first: int
    line: int
    end: int
    depth: int

def _one_line(text, limit):
    return " ".join(text[:4 * limit].split())[:limit].rstrip()

def _suffix(path):
    stem, dot, suffix = path.rsplit("/", 1)[-1].rpartition(".")
    return suffix.lower() if stem and dot else ""

def has_outline(path):
    """Loại tệp này có dàn ý không (chỉ xét tên)."""
    return _suffix(path) in _PATTERNS or _suffix(path) in _MARKDOWN

def line_starts(text):
    """Vị trí bắt đầu của mỗi dòng, xuống dòng đúng như Python (không tính \\x0c, \\u2028...)."""
    return [0, *(match.end() for match in _NEWLINE.finditer(text))]

# ---------- mô tả ----------

def _comment_above(lines, line):
    """(dòng đầu của khối chú thích ngay trên `line`, câu đầu của nó); không có thì (`line`, rỗng)."""
    first, said = line, ""
    while first > 1 and line - first < _MAX_COMMENT and _COMMENT.match(lines[first - 2].lstrip()):
        first -= 1
        words = lines[first - 1].strip().lstrip("#/*! \t").removesuffix("*/")
        if re.search(r"\w", words) and not words.startswith(("--", "==", "@")):
            said = words
    return first, _one_line(said, _MAX_NOTE)

# ---------- Python ----------

def _kinds(node):
    """Các kiểu có thể có của một biểu thức, hoặc `None` nếu mã không nói chắc."""
    if node is None:
        return {"None"}
    if isinstance(node, ast.Constant):
        kind = _CONSTANTS.get(type(node.value))
        return None if kind is None else {kind}
    if type(node) in _LITERALS:
        return {_LITERALS[type(node)]}
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return {"bool"}
    if isinstance(node, ast.Compare):
        # `<`, `==` có thể được định nghĩa lại để trả thứ khác; `is` và `in` thì không.
        return {"bool"} if all(isinstance(op, (ast.Is, ast.IsNot, ast.In, ast.NotIn)) for op in node.ops) else None
    values = node.values if isinstance(node, ast.BoolOp) else [node.body, node.orelse] if isinstance(node, ast.IfExp) else []
    found = [_kinds(value) for value in values]
    return set().union(*found) if found and None not in found else None

def _leaves(body):
    """Chắc chắn không chạy quá cuối `body`."""
    last = body[-1] if body else None
    return isinstance(last, (ast.Return, ast.Raise)) or isinstance(last, ast.If) and _leaves(last.body) and _leaves(last.orelse)

def _inferred(node):
    """Kiểu trả về khi mã làm nó chắc chắn, không thì rỗng: thà để trống còn hơn đoán."""
    if any(not (isinstance(item, ast.Name) and item.id in _HARMLESS) for item in node.decorator_list):
        return ""
    if all(isinstance(item, (ast.Pass, ast.Raise)) or isinstance(item, ast.Expr) and isinstance(item.value, ast.Constant) for item in node.body):
        return ""
    returns, left = [], list(node.body)
    while left:
        item = left.pop()
        if isinstance(item, (ast.Yield, ast.YieldFrom)):
            return ""
        if isinstance(item, ast.Return):
            returns.append(item.value)
        if not isinstance(item, (*_FUNCTIONS, ast.Lambda, ast.ClassDef)):
            left.extend(ast.iter_child_nodes(item))
    if all(value is None for value in returns):
        return "None"
    found = [_kinds(value) for value in returns]
    if None in found or not _leaves(node.body):
        return ""
    kinds = set().union(*found)
    return " | ".join(sorted(kinds, key=lambda kind: (kind == "None", kind))) if len(kinds - {"None"}) <= 1 else ""

def _signature(node):
    if isinstance(node, ast.ClassDef):
        bases = ", ".join(ast.unparse(item) for item in (*node.bases, *node.keywords))
        return f"class {node.name}" + (f"({bases})" if bases else "")
    result = _inferred(node) if node.returns is None else ast.unparse(node.returns)
    start = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
    return f"{start} {node.name}({ast.unparse(node.args)})" + (f" -> {result}" if result else "")

def _definitions(body, depth):
    """(nút, cấp) của hàm và lớp theo thứ tự; không vào trong hàm, có vào trong `if`, `try`, `with`."""
    for node in body:
        if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            yield node, depth
            if isinstance(node, ast.ClassDef):
                yield from _definitions(node.body, depth + 1)
        elif isinstance(node, (ast.If, ast.Try, ast.TryStar, ast.With)):
            for inner in (node.body, *(handler.body for handler in getattr(node, "handlers", ())), getattr(node, "orelse", ()), getattr(node, "finalbody", ())):
                yield from _definitions(inner, depth)

def _python(text, lines):
    """`None` nếu không dựng được cây cú pháp."""
    if len(text) > _MAX_PARSE:
        return None
    try:
        with warnings.catch_warnings():
            # Mã của người khác có thể có cảnh báo: không để nó in lên màn hình chia ô.
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
        found = []
        for node, depth in _definitions(tree.body, 0):
            first, above = _comment_above(lines, min([node.lineno, *(item.lineno for item in node.decorator_list)]))
            note = _one_line((ast.get_docstring(node) or "").strip().split("\n")[0], _MAX_NOTE)
            found.append(Part(node.name, _one_line(_signature(node), _MAX_LABEL), note or above, first, node.lineno, node.end_lineno, depth))
        return tuple(found)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None

# ---------- ngôn ngữ khác ----------

def _defined(line, patterns):
    """Tên được định nghĩa ở dòng này (đã bỏ thụt đầu dòng), hoặc `None`."""
    if re.match(r"[\w$]*", line)[0] in _STATEMENTS:
        return None
    for pattern in patterns:
        match = pattern.match(line)
        if match and match[1] not in _STATEMENTS:
            return match[1]
    return None

def defined_name(path, line):
    """Tên hàm, lớp được định nghĩa ở dòng này của tệp, hoặc `None`."""
    return _defined(line.strip(), _PATTERNS.get(_suffix(path), ())) if len(line) <= _MAX_LINE else None

def _by_lines(lines, patterns):
    """Dòng khớp mẫu mở một phần; phần đó đóng ở dấu đóng cùng mức thụt, hoặc ngay trước dòng thụt ngang hay ít hơn."""
    found, open_, last = [], [], 0
    for number, line in enumerate(lines, start=1):
        bare = line.strip()
        if not bare:
            continue
        indent = len(line[:_MAX_LINE].expandtabs(4)) - len(line[:_MAX_LINE].expandtabs(4).lstrip())
        while open_ and open_[-1][0] >= indent and not (open_[-1][0] == indent and bare.startswith("{")):
            level, item = open_.pop()
            closes = level == indent and _CLOSER.match(bare)
            item["end"] = number if closes else last
            if closes:
                break
        last = number
        name = _defined(bare, patterns) if len(line) <= _MAX_LINE else None
        if name is not None and len(open_) <= _MAX_DEPTH:
            first, note = _comment_above(lines, number)
            item = {"name": name, "label": _one_line(bare.removesuffix("{"), _MAX_LABEL), "note": note, "first": first, "line": number, "end": number, "depth": len(open_)}
            found.append(item)
            open_.append((indent, item))
    for _, item in open_:
        item["end"] = last
    return tuple(Part(**item) for item in found)

def _markdown(text, starts, lines):
    places = [(bisect.bisect_right(starts, place), level) for place, level in markdown_headings(text)]
    found, last = [], len(lines) - (lines[-1] == "")
    ends, open_ = {}, []
    for line, level in places:
        while open_ and open_[-1][1] >= level:
            ends[open_.pop()[0]] = line - 1
        open_.append((line, level))
    for line, level in places:
        label = _one_line(lines[line - 1], _MAX_LABEL)
        found.append(Part(label.strip("# "), label, "", line, line, ends.get(line, last), level - 1))
    return tuple(found)

def _parts(path, text, starts):
    suffix = _suffix(path)
    if not has_outline(path):
        return ()
    lines = [text[one:two].rstrip("\r\n") for one, two in zip(starts, [*starts[1:], len(text)])]
    if suffix in _MARKDOWN:
        return _markdown(text, starts, lines)
    found = _python(text, lines) if _PATTERNS[suffix] is _PYTHON else None
    return _by_lines(lines, _PATTERNS[suffix]) if found is None else found

def parts(path, text):
    """Hàm, lớp hay mục của tệp, theo thứ tự dòng; rỗng nếu loại tệp này không có dàn ý."""
    return _parts(path, text, line_starts(text))

def names_in(path, text, message):
    """Tên hàm, lớp của tệp mà `message` nhắc tới. Tên chỉ gồm chữ thường (`run`, `add`) cũng là từ thường ngày: phải viết như mã mới tính."""
    if _suffix(path) not in _PATTERNS:
        return ()
    words = set(re.findall(_ID, message))
    coded = set(re.findall(rf"({_ID})\(", message))
    coded |= {word for quoted in re.findall(r"`([^`\n]*)`", message) for word in re.findall(_ID, quoted)}
    return tuple(sorted({part.name for part in parts(path, text) if part.name in (coded if _PLAIN.fullmatch(part.name) else words)}))

# ---------- dàn ý và các đoạn ----------

def _outline(found, marked):
    """Phần có từ cần tìm trước (kèm mô tả), rồi cấp cao trước; còn chỗ mới thêm mô tả cho các phần khác. In theo thứ tự của tệp."""
    if not found:
        return []
    order = sorted(range(len(found)), key=lambda index: (index not in marked, found[index].depth, index))
    rows, room = {}, MAX_OUTLINE
    for index in order:
        part = found[index]
        row = f"{'*' if index in marked else ' '} {' ' * part.depth}{part.line}-{part.end} {part.label}"
        if index in marked and part.note:
            row += f": {part.note}"
        if len(row) + 1 > room:
            break
        rows[index] = row
        room -= len(row) + 1
    for index in order:
        note = found[index].note
        if index in rows and index not in marked and note and len(note) + 2 <= room:
            rows[index] += f": {note}"
            room -= len(note) + 2
    lines = ["Parts of this file, by line" + (" (* has the words):" if marked else ":"), *(rows[index] for index in sorted(rows))]
    if len(rows) < len(found):
        lines.append(f"({len(found) - len(rows)} more parts are not listed)")
    return lines

def _words(term):
    return r"\s+".join(map(re.escape, term.split()))

def hits(text, term, start=0):
    """(hạng, vị trí) các chỗ có `term`, không phân biệt hoa thường. Từ trọn vẹn đếm riêng: hàng nghìn chỗ chỉ khớp một phần không được che mất nó."""
    words = _words(term)
    for rank, pattern in ((_WORD, rf"(?<!\w){words}(?!\w)"), (_INSIDE, words)):
        for match in islice(re.compile(pattern, re.IGNORECASE).finditer(text, start), _MAX_HITS):
            yield rank, match.start()

def _owners(found, count):
    """Với mỗi dòng (từ 1): phần trong cùng chứa nó, hoặc `None`."""
    owners = [None] * (count + 1)
    for index, part in enumerate(found):
        owners[part.first:part.end + 1] = [index] * (part.end + 1 - part.first)
    return owners

def _search(text, starts, found, terms, start):
    """`{nhóm: {từ: hạng}}` và `{nhóm: [vị trí]}`. Nhóm là số thứ tự của phần, hoặc `-dòng` nếu dòng đó không thuộc phần nào."""
    points, places, owners = {}, {}, _owners(found, len(starts))
    for number, term in enumerate(terms):
        pattern = re.compile(_words(term), re.IGNORECASE)
        for index, part in enumerate(found):
            if starts[part.line - 1] >= start and pattern.search(part.label):
                points.setdefault(index, {})[number] = _NAME if part.name.lower() == term.strip().lower() else _LABEL
        for rank, place in hits(text, term, start):
            line = bisect.bisect_right(starts, place)
            group = -line if owners[line] is None else owners[line]
            scores = points.setdefault(group, {})
            scores[number] = max(rank, scores.get(number, 0))
            places.setdefault(group, []).append(place)
    return points, places

def _window(starts, size, place, before, after, low, high):
    """Vài dòng quanh `place`, không ra ngoài `[low, high)`; dòng quá dài thì cắt theo ký tự."""
    line = bisect.bisect_right(starts, place) - 1
    one = starts[max(0, line - before)]
    two = starts[line + after + 1] if line + after + 1 < len(starts) else size
    if two - one > _BEFORE + _AFTER:
        one, two = max(one, place - _BEFORE), min(two, place + _AFTER)
    return max(one, low), min(two, high)

def _wanted(text, starts, found, points, places):
    """Các khoảng cần gửi, đáng đọc nhất trước, cộng lại không quá `MAX_PARTS`."""
    spread, size = {}, len(text)
    for scores in points.values():
        for number in scores:
            spread[number] = spread.get(number, 0) + 1
    # Từ có ở khắp nơi thì gần như không nói lên điều gì; nhưng trùng đúng tên thì luôn đứng đầu.
    order = sorted(points, key=lambda group: (_NAME not in points[group].values(), -sum(score / spread[number] for number, score in points[group].items()), abs(group)))
    spans, room = [], MAX_PARTS
    for group in order:
        if room <= 0:
            break
        if group < 0:
            pieces = [_window(starts, size, place, 1, 1, 0, size) for place in places[group][:1]]
        else:
            part = found[group]
            low, high = starts[part.first - 1], starts[part.end] if part.end < len(starts) else size
            named = max(points[group].values()) >= _LABEL
            if high - low <= min(room, _WHOLE_NAMED if named else _WHOLE):
                pieces = [(low, high)]
            else:
                head = [(low, min(high, _window(starts, size, starts[part.line - 1], 0, 2 * _LINES_AFTER, low, high)[1], low + _MAX_HEAD))] if named else []
                pieces = head + [_window(starts, size, place, _LINES_BEFORE, _LINES_AFTER, low, high) for place in places.get(group, ())]
        left = min(room, _WHOLE_NAMED)
        for one, two in joined(pieces):
            two = min(two, one + left)
            if two <= one:
                break
            spans.append((one, two))
            left -= two - one + _HEADER
            room -= two - one + _HEADER
    return spans

def _without_gaps(spans):
    """Gộp các khoảng chỉ cách nhau một chút: một dòng tiêu đề tốn hơn phần ở giữa."""
    out = []
    for one, two in joined(spans):
        if out and one - out[-1][1] <= _HEADER:
            out[-1] = (out[-1][0], two)
        else:
            out.append((one, two))
    return out

def file_excerpts(path, text, terms=(), start=0):
    """Dàn ý của tệp, rồi các đoạn có `terms` từ ký tự `start` trở đi, mỗi đoạn là bản chép đúng từng chữ và ghi rõ dòng."""
    starts = line_starts(text)
    found = _parts(path, text, starts)
    marked, spans, missing = frozenset(), [], []
    if terms:
        points, places = _search(text, starts, found, terms, start)
        marked = frozenset(group for group in points if group >= 0)
        spans = _without_gaps(_wanted(text, starts, found, points, places))
        if not spans:
            missing = ["None of these words are in this file" + (" after that character." if start else ".")]
    out = "".join(f"{line}\n" for line in (*missing, *_outline(found, marked)))
    count = len(starts) - (starts[-1] == len(text) > 0)
    for one, two in spans:
        piece = text[one:two]
        out += f"[lines {bisect.bisect_right(starts, one)}-{bisect.bisect_right(starts, two - 1)} of {count}, from character {one}]\n{piece}" + ("" if piece.endswith(("\n", "\r")) else "\n")
    return out
