"""Dàn ý của một tệp mã và các đoạn có từ cần tìm (3.117): `harness/outline.py`, chỉ xử lý chữ."""

import re
import warnings
import pytest
from harness import outline
from harness.outline import MAX_OUTLINE, MAX_PARTS, file_excerpts, names_in, parts

def py(text):
    return parts("src/a.py", text)

def label(text):
    (one,) = py(text)
    return one.label

def rows(out):
    """Các dòng của dàn ý: {nhãn: có dấu * hay không}."""
    head = out.split("\n[lines ", 1)[0]
    return {match[2]: match[1] == "*" for match in re.finditer(r"^([* ]) *\d+-\d+ (.*)$", head, re.M)}

def chunks(out):
    """Các đoạn: {(dòng đầu, dòng cuối): chữ}."""
    found = {}
    for block in re.split(r"(?m)^(?=\[lines \d+-\d+ of \d+, from character \d+\]$)", out)[1:]:
        head, body = block.split("\n", 1)
        first, last = re.match(r"\[lines (\d+)-(\d+) ", head).groups()
        found[int(first), int(last)] = body
    return found

def function(name, lines=3, body="value = 1"):
    return f"def {name}(value):\n" + f"    {body}\n" * (lines - 1) + "\n"

def big(*middle, count=60):
    """Một tệp Python dài, `middle` nằm giữa các hàm không liên quan."""
    return "".join(function(f"before_{n}", 6) for n in range(count)) + "".join(middle) + "".join(function(f"after_{n}", 6) for n in range(count))

# ---------- Python: tên, tham số, dòng ----------

def test_functions_classes_and_methods_with_their_lines():
    found = py("import os\n\ndef one(a, b=2):\n    return a\n\nclass Two(Base):\n    x = 1\n\n    async def three(self, *rest, key=None):\n        return key\n")
    assert [(part.label, part.line, part.end, part.depth) for part in found] == [
        ("def one(a, b=2)", 3, 4, 0), ("class Two(Base)", 6, 10, 0), ("async def three(self, *rest, key=None)", 9, 10, 1)]
    assert [part.name for part in found] == ["one", "Two", "three"]

def test_types_of_arguments_are_kept():
    assert label("def f(a: int, b: str = 'x') -> bool:\n    return g(a)\n") == "def f(a: int, b: str='x') -> bool"

def test_a_function_inside_a_function_is_not_listed():
    assert [part.name for part in py("def a():\n    def b():\n        return 1\n    return b\n")] == ["a"]

@pytest.mark.parametrize("text", ["if X:\n    def a():\n        pass\nelse:\n    def b():\n        pass\n", "try:\n    def a():\n        pass\nexcept E:\n    def b():\n        pass\n"])
def test_definitions_behind_a_condition_are_listed(text):
    assert [part.name for part in py(text)] == ["a", "b"]

def test_a_part_begins_at_its_decorators_and_comments():
    (one,) = py("x = 1\n\n# Says hello.\n@cache\n@other(1)\ndef a():\n    pass\n")
    assert (one.first, one.line, one.end) == (3, 6, 7)

@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
def test_lines_are_counted_as_python_counts_them(newline):
    text = "a = '\x0c\u2028'\ndef one():\n    pass\n\ndef two():\n    pass\n".replace("\n", newline)
    assert [(part.name, part.line, part.end) for part in py(text)] == [("one", 2, 3), ("two", 5, 6)]

def test_a_long_signature_is_cut():
    assert len(label("def f(" + ", ".join(f"argument_{n}" for n in range(100)) + "):\n    return g()\n")) <= 160

# ---------- kiểu trả về ----------

@pytest.mark.parametrize("body, type_", [
    ("return True", "bool"), ("return 'a'", "str"), ("return f'{a}'", "str"), ("return 1", "int"), ("return 1.5", "float"), ("return b'x'", "bytes"),
    ("return [1]", "list"), ("return [x for x in a]", "list"), ("return {}", "dict"), ("return {k: 1 for k in a}", "dict"), ("return {1}", "set"),
    ("return {x for x in a}", "set"), ("return 1, 2", "tuple"), ("return not a", "bool"), ("return a is None", "bool"), ("return a in b", "bool"),
    ("return a is None or a in b", "bool"), ("return 'x' if a else 'y'", "str"), ("return None", "None"), ("a.run()", "None"), ("return", "None"),
    ("if a:\n        return 1\n    return 2", "int"), ("if a:\n        return 1\n    else:\n        return 2", "int"),
    ("if a:\n        return 'x'\n    return None", "str | None"), ("if a:\n        return\n    return 'x'", "str | None"),
    ("if a:\n        return 'x'\n    raise E", "str"),
])
def test_a_return_type_that_the_code_makes_certain_is_given(body, type_):
    assert label(f"def f(a):\n    {body}\n") == f"def f(a) -> {type_}"

@pytest.mark.parametrize("body", [
    "return a", "return g(a)", "return a < 1", "return a == 1", "return a < 1 in b", "return a and True", "return a + 'x'", "return -a", "yield 1", "return (yield)",
    "if a:\n        return 1\n    return 'x'", "if a:\n        return 'x'", "for x in a:\n        return 1", "with a:\n        return 1",
    "try:\n        return 1\n    except E:\n        pass", "pass", "...", "raise NotImplementedError", "'''Only text.'''", "return ...", "return 1j",
])
def test_a_return_type_that_is_not_certain_is_left_out(body):
    assert label(f"def f(a):\n    {body}\n") == "def f(a)"

def test_what_an_inner_function_returns_does_not_count():
    assert label("def f(a):\n    def g():\n        return 1\n    h = lambda: (yield)\n    a.run(g)\n") == "def f(a) -> None"

def test_a_decorator_may_change_the_result_so_nothing_is_inferred():
    assert label("@wrap\ndef f(a):\n    return 1\n") == "def f(a)"
    assert label("@wrap\ndef f(a) -> int:\n    return 1\n") == "def f(a) -> int"
    assert py("class A:\n    @staticmethod\n    def f(a):\n        return 1\n")[1].label == "def f(a) -> int"

# ---------- mô tả ----------

@pytest.mark.parametrize("text, note", [
    ('def f():\n    """Rounds down.\n\n    More text.\n    """\n', "Rounds down."),
    ("def f():\n    '''\n    Làm tròn xuống.\n    '''\n", "Làm tròn xuống."),
    ("# Rounds down.\ndef f():\n    pass\n", "Rounds down."),
    ("# Rounds down,\n# then up.\ndef f():\n    pass\n", "Rounds down,"),
    ("# Rounds down.\n@cache\ndef f():\n    pass\n", "Rounds down."),
    ("# Rounds down.\n\ndef f():\n    pass\n", ""),
    ("# ---------- rounding ----------\ndef f():\n    pass\n", ""), ("# =====\ndef f():\n    pass\n", ""),
    ("x = 1\ndef f():\n    pass\n", ""), ('def f():\n    """"""\n', ""),
])
def test_the_description_comes_from_the_code(text, note):
    assert py(text)[-1].note == note

def test_the_description_is_one_short_line():
    (one,) = py('def f():\n    """' + "a\tword " * 200 + '"""\n')
    assert len(one.note) <= 100 and "\t" not in one.note

# ---------- tệp không đọc được như Python, và ngôn ngữ khác ----------

@pytest.mark.parametrize("text", ["def a(:\n    pass\n\ndef b():\n    pass\n", "x = '\x00'\ndef a():\n    pass\n\ndef b():\n    pass\n"])
def test_broken_python_is_read_line_by_line(text):
    assert [part.name for part in py(text)] == ["a", "b"]

@pytest.mark.parametrize("text", ["(" * 5000, "-" * 200_000 + "1", "a" + ".b" * 200_000, "x = " + "[" * 150 + "]" * 150, "f(" * 90 + ")" * 90])
def test_strange_python_does_no_harm(text):
    assert py(text + "\n") == ()

def test_odd_escapes_print_no_warning(recwarn):
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        # Kiểu trả về chỉ có khi dựng được cây cú pháp: cảnh báo không được làm hỏng việc đó.
        assert label("x = '\\d'\ndef a():\n    return 1\n") == "def a() -> int"
    assert not recwarn.list

@pytest.mark.parametrize("line, name", [
    ("function add(a, b) {", "add"), ("export async function load(url) {", "load"), ("export default function main() {", "main"), ("function* walk(tree) {", "walk"),
    ("const add = (a, b) => {", "add"), ("export const load = async (url) => {", "load"), ("let old = function (a) {", "old"), ("const one = a => {", "one"),
    ("class Parser extends Base {", "Parser"), ("export default class Parser {", "Parser"), ("module.exports.add = function (a) {", "add"),
])
def test_javascript_definitions(line, name):
    (one,) = parts("src/a.js", f"{line}\n  x();\n}}\n")
    assert (one.name, one.label, one.line, one.end) == (name, line.removesuffix("{").strip(), 1, 3)

def test_javascript_methods_are_inside_their_class():
    text = "class A {\n  constructor(x) {\n    this.x = x;\n  }\n\n  async load(url) {\n    if (url) {\n      go(url);\n    }\n  }\n}\n\nfunction after() {\n}\n"
    assert [(part.name, part.line, part.end, part.depth) for part in parts("a.ts", text)] == [
        ("A", 1, 11, 0), ("constructor", 2, 4, 1), ("load", 6, 10, 1), ("after", 13, 14, 0)]

@pytest.mark.parametrize("path, line, name", [
    ("a.ts", "export function add(a: number): number {", "add"), ("a.ts", "interface Shape {", "Shape"), ("a.go", "func Add(a int) int {", "Add"),
    ("a.go", "func (s *Server) Run(x int) error {", "Run"), ("a.rs", "pub fn add(a: i32) -> i32 {", "add"), ("a.java", "public static int add(int a) {", "add"),
    ("a.rb", "def add(a)", "add"), ("a.cs", "public async Task<int> Load(string url) {", "Load"),
])
def test_other_languages_show_the_line_with_its_types(path, line, name):
    (one,) = parts(path, f"{line}\n  x\n}}\n")
    assert (one.name, one.label) == (name, line.removesuffix("{").strip())

@pytest.mark.parametrize("line", ["if (a) {", "for (const x of y) {", "while (a) {", "switch (a) {", "} catch (e) {", "return add(a) {", "// function add(a) {", "add(a);", "const x = 1;", "else if (a) {"])
def test_what_is_not_a_definition_is_not_listed(line):
    assert parts("src/a.js", f"{line}\n  x();\n}}\n") == ()

@pytest.mark.parametrize("above, note", [
    ("// Adds two numbers.\n", "Adds two numbers."), ("/** Adds two numbers. */\n", "Adds two numbers."), ("/**\n * Adds two numbers.\n * @param a\n */\n", "Adds two numbers."),
    ("// Adds two numbers,\n// slowly.\n", "Adds two numbers,"), ("x();\n", ""), ("// ------\n", ""),
])
def test_the_description_in_javascript_stands_above(above, note):
    assert parts("a.js", f"{above}function add(a) {{\n}}\n")[0].note == note

def test_markdown_shows_its_headings():
    found = parts("README.md", "# One\ntext\n## Two\ntext\n```\n# not me\n```\n# Three\n")
    assert [(part.label, part.line, part.end, part.depth) for part in found] == [("# One", 1, 7, 0), ("## Two", 3, 7, 1), ("# Three", 8, 8, 0)]

@pytest.mark.parametrize("path", ["data.json", "a.yaml", "a.txt", "a", ".py", "a.min"])
def test_other_files_have_no_outline(path):
    assert parts(path, "def a():\n    pass\nfunction b() {\n}\n") == ()

@pytest.mark.parametrize("line", ["return add(a) {", "else if (a) {", "new Shape(a) {", "x = add(a) {"])
def test_statements_of_typed_languages_are_not_definitions(line):
    assert parts("A.java", f"{line}\n  x();\n}}\n") == ()

def test_a_brace_on_its_own_line_still_opens_the_body():
    assert [(part.name, part.end) for part in parts("a.c", "int main() {\n  x();\n}\nstruct Two\n{\n  int x;\n}\n")] == [("main", 3), ("Two", 7)]

def test_a_very_long_line_is_not_looked_at():
    assert parts("a.js", "function a() {" + "x" * 5000 + "}\nfunction b() {\n}\n")[0].name == "b"

def test_very_long_python_is_read_line_by_line(monkeypatch):
    monkeypatch.setattr(outline, "_MAX_PARSE", 10)
    assert [part.label for part in py("def a(x):\n    return 1\n")] == ["def a(x):"]

# ---------- các đoạn ----------

FLOOR = function("floor")

def test_the_function_with_the_name_comes_whole_with_its_lines():
    text = big(FLOOR)
    out = file_excerpts("a.py", text, ["floor"])
    (lines, body), = chunks(out).items()
    assert body.strip("\n") == FLOOR.strip("\n") and text.split("\n")[lines[0] - 1] == "def floor(value):"
    assert len(out) < len(text) / 2

def test_the_place_in_characters_is_right():
    text = big(FLOOR)
    place = int(re.search(r"from character (\d+)", file_excerpts("a.py", text, ["floor"]))[1])
    assert text[place:].startswith("def floor(value):")

def test_the_outline_marks_the_parts_with_the_words():
    found = rows(file_excerpts("a.py", big(FLOOR, function("uses", 3, "floor(value)")), ["floor"]))
    assert found["def floor(value) -> None"] is True and found["def uses(value) -> None"] is True and found["def before_0(value) -> None"] is False

def test_the_outline_gives_the_descriptions():
    text = big('def floor(value):\n    """Rounds down."""\n    return 1\n\n')
    assert "def floor(value) -> int: Rounds down." in rows(file_excerpts("a.py", text, ["floor"]))

def test_a_description_is_searched_too():
    (body,) = chunks(file_excerpts("a.py", big('def x1(value):\n    """Làm tròn xuống."""\n    return 1\n\n'), ["làm TRÒN"])).values()
    assert body.startswith("def x1(value):")

def test_a_comment_above_belongs_to_the_function():
    (body,) = chunks(file_excerpts("a.py", big("# Rounds down.\ndef x1(value):\n    return 1\n\n"), ["rounds down"])).values()
    assert body.startswith("# Rounds down.\ndef x1(value):\n    return 1\n")

def test_a_long_function_gives_the_lines_around_the_word():
    text = big("def long(value):\n" + "    value = 1\n" * 150 + "    needle___ = 1\n" + "    value = 1\n" * 150)
    (lines, body), = chunks(file_excerpts("a.py", text, ["needle"])).items()
    assert "needle___" in body and lines[1] - lines[0] < 20

def test_a_line_outside_every_part_comes_with_its_neighbours():
    text = "import os\nLIMIT = 5\nOTHER = 6\n\n" + big()
    (lines, body), = chunks(file_excerpts("a.py", text, ["limit"])).items()
    assert lines[0] == 1 and body.startswith("import os\nLIMIT = 5\nOTHER = 6\n") and len(body) < 400

def test_every_piece_is_an_exact_copy_of_whole_lines():
    text = big(FLOOR, "TOKEN = 'floor'\n", function("uses", 90, "floor(value)"))
    for (first, last), body in chunks(file_excerpts("a.py", text, ["floor"])).items():
        assert body.rstrip("\n") == "\n".join(text.split("\n")[first - 1:last]).rstrip("\n")

def test_the_definition_wins_over_the_places_that_use_it():
    uses = "".join(function(f"uses_{n}", 20, "value = floor(value) + 1") for n in range(60))
    out = file_excerpts("a.py", uses + FLOOR, ["floor"])
    assert any(body.startswith("def floor(value):") for body in chunks(out).values())

def test_the_exact_name_wins_over_parts_with_more_of_the_words():
    uses = "".join(function(f"uses_{n}", 20, "alpha = beta(floor)") for n in range(60))
    out = file_excerpts("a.py", uses + FLOOR, ["alpha", "beta", "floor"])
    assert any(body.startswith("def floor(value):") for body in chunks(out).values())

def test_one_part_never_takes_all_the_room():
    out = file_excerpts("a.py", function("long", 400, "needle = 1") + function("other", 3, "needle = 1"), ["needle"])
    assert sum(map(len, chunks(out).values())) < 3_500 and "def other(value):" in out.split("[lines ")[-1]

def test_pieces_that_nearly_touch_are_given_together():
    text = big(FLOOR, "X = 1\n\n", function("floor_two"))
    (body,) = chunks(file_excerpts("a.py", text, ["floor"])).values()
    assert "def floor(value):" in body and "X = 1\n" in body and "def floor_two(value):" in body

def test_a_whole_word_wins_over_a_part_of_a_word():
    parts_ = "".join(function(f"x{n}", 20, "value = floors_of_a_house + 1") for n in range(60))
    out = file_excerpts("a.py", parts_ + function("last", 20, "value = floor + 1"), ["floor"])
    assert any(body.startswith("def last(value):") for body in chunks(out).values())

def test_a_rare_word_is_not_buried_by_a_common_one():
    text = "".join(function(f"x{n}", 20, "value = common + 1") for n in range(60)) + function("last", 3, "rare = 1")
    assert any("rare" in body for body in chunks(file_excerpts("a.py", text, ["common", "rare"])).values())

def test_words_that_are_not_there_still_give_the_outline():
    out = file_excerpts("a.py", big(FLOOR), ["zebra"])
    assert out.startswith("None of these words are in this file.") and chunks(out) == {} and "def floor(value) -> None" in rows(out)

def test_the_search_may_begin_later():
    text = big(FLOOR, count=30) + "\n" + function("uses", 3, "floor(value)")
    (body,) = chunks(file_excerpts("a.py", text, ["floor"], text.index("def floor") + 20)).values()
    assert body.startswith("def uses(value):")
    assert file_excerpts("a.py", text, ["floor"], len(text)).startswith("None of these words are in this file after that character.")

def test_without_words_there_is_only_the_outline():
    out = file_excerpts("a.py", big(FLOOR))
    assert chunks(out) == {} and True not in rows(out).values() and "(*" not in out

def test_a_file_without_outline_gives_the_lines_around_the_word():
    text = "line\n" * 2000 + "needle\n" + "line\n" * 2000
    out = file_excerpts("a.txt", text, ["needle"])
    (body,) = chunks(out).values()
    assert out.startswith("[lines ") and "needle\n" in body and len(body) < 400

@pytest.mark.parametrize("text", ["x" * 300_000 + "needle" + "x" * 300_000, "needle " * 50_000, "needle\n" * 50_000, big(*[function(f"needle_{n}", 9) for n in range(900)])])
def test_the_answer_has_an_upper_limit(text):
    for path in ("a.py", "a.js", "a.txt"):
        out = file_excerpts(path, text, ["needle"])
        assert "needle" in out and len(out) < MAX_OUTLINE + MAX_PARTS * 1.3
        assert sum(map(len, chunks(out).values())) <= MAX_PARTS + 200

def test_an_outline_that_is_too_long_keeps_the_marked_parts_and_counts_the_rest():
    out = file_excerpts("a.py", big(FLOOR, count=300), ["floor"])
    assert "def floor(value) -> None" in rows(out) and len(out.split("\n[lines ", 1)[0]) <= MAX_OUTLINE + 300
    left = int(re.search(r"\((\d+) more parts are not listed\)", out)[1])
    assert left + len(rows(out)) == 601

def test_descriptions_give_way_to_names():
    text = "".join(f'def name_{n}(value):\n    """{"word " * 15}"""\n    return 1\n\n' for n in range(70))
    found = rows(file_excerpts("a.py", text, ["name_69"]))
    assert len(found) == 70 and sum(": word" in row for row in found) < 70
    assert next(row for row in found if row.startswith("def name_69(")).endswith("word")

def test_a_class_with_the_name_gives_its_beginning_when_it_is_long():
    text = big("class Floor:\n    '''Text.'''\n    x = 1\n\n" + "".join("    " + line + "\n" for n in range(80) for line in (f"def m{n}(self):", "    return self.value_of_something")))
    found = chunks(file_excerpts("a.py", text, ["Floor"]))
    assert next(iter(found.values())).startswith("class Floor:\n    '''Text.'''\n") and sum(map(len, found.values())) < 3500

def test_many_places_take_little_time():
    text = "".join(function(f"needle_{n}", 4, "needle = needle") for n in range(9000))
    assert len(file_excerpts("a.py", text, ["needle"] * 5)) < MAX_OUTLINE + MAX_PARTS * 1.3

# ---------- tên có trong một lời nhắn ----------

def test_names_in_a_message():
    text = function("floor") + function("round_half_up") + "class Parser:\n    def run(self):\n        pass\n"
    assert names_in("a.py", text, "Add cbrt next to `floor`, like round_half_up(); see Parser.") == ("Parser", "floor", "round_half_up")

@pytest.mark.parametrize("message", ["nothing here", "floors of a house", "FLOOR", ""])
def test_only_whole_names_count(message):
    assert names_in("a.py", function("floor"), message) == ()

@pytest.mark.parametrize("name", ["run", "add", "a", "main", "test"])
def test_a_short_plain_word_counts_only_when_it_is_written_as_code(name):
    text = function(name)
    assert names_in("a.py", text, f"please {name} it") == ()
    assert names_in("a.py", text, f"change `{name}` now") == names_in("a.py", text, f"change {name}() now") == (name,)
