"""Chọn phần đáng đọc của một trang dài (`harness/pages.py`, 3.113). Không test nào ra mạng."""

import re
import time
import pytest
from harness.fetch import read_html
from harness.pages import MAX_CONTENTS, MAX_PAGE, excerpts, joined, markdown_headings

LABEL = re.compile(r"^\[characters (\d+)-(\d+) of (\d+)\]$", re.M)

def doc(*sections):
    """`(level, title, body)` -> (text, headings) như một trang đã rút chữ."""
    text, headings = "", []
    for level, title, body in sections:
        headings.append((len(text), level))
        text += f"{title}\n{body}\n"
    return text, tuple(headings)

def filler(name, size):
    line = f"{name} filler line that says nothing of interest.\n"
    return (line * (size // len(line) + 1))[:size - 1] + "\n"

def parts(out):
    """Các đoạn đã gửi: (từ, đến, chữ)."""
    found = list(LABEL.finditer(out))
    ends = [match.start() - 1 for match in found[1:]] + [len(out)]
    return [(int(match[1]), int(match[2]), out[match.end() + 1:end]) for match, end in zip(found, ends)]

def contents(out):
    """Các dòng của dàn ý: (có dấu sao, vị trí, tên)."""
    head = out.split("\n[characters ", 1)[0]
    return [(bool(match[1]), int(match[2]), match[3]) for match in re.finditer(r"^(\* )?(\d+) (.+)$", head, re.M)]

LONG = doc((1, "Guide", filler("intro", 5000)), (2, "Installing", filler("install", 5000)), (2, "Command-line options", "--indent sets the indent.\n" + filler("opt", 1500)),
           (2, "Notes", filler("note", 5000)))

# ---------- tìm theo từ ----------

def test_a_section_whose_title_matches_is_given_whole():
    text, headings = LONG
    out = excerpts(text, headings, ["command-line options"])
    [(start, end, got)] = parts(out)
    assert text[start:end] == got
    assert got.startswith("Command-line options\n--indent sets") and "Notes" not in got and end == headings[3][0]

def test_every_part_is_an_exact_copy_with_its_true_place():
    text, headings = LONG
    found = parts(excerpts(text, headings, ["indent", "filler"]))
    assert found != []
    for start, end, got in found:
        assert got == text[start:end]
    assert {int(match[3]) for match in LABEL.finditer(excerpts(text, headings, ["indent"]))} == {len(text)}

def test_parts_are_in_the_order_of_the_page_and_do_not_overlap():
    text, headings = doc(*((2, f"Part {n}", filler(f"p{n}", 900) + "needle here\n" + filler(f"q{n}", 900)) for n in range(12)))
    found = parts(excerpts(text, headings, ["needle"]))
    assert len(found) > 1
    assert all(one[1] <= two[0] for one, two in zip(found, found[1:]))

@pytest.mark.parametrize("term", ["--INDENT", "sets the indent", "sets   the\tindent", " --indent "])
def test_words_are_found_whatever_their_case_and_spaces(term):
    text, headings = LONG
    assert "--indent sets the indent." in excerpts(text, headings, [term])

def test_words_split_over_two_lines_are_found():
    text, headings = doc((1, "A", filler("a", 9000) + "the quick\nbrown fox\n" + filler("b", 9000)))
    assert "the quick\nbrown fox" in excerpts(text, headings, ["quick brown"])

@pytest.mark.parametrize("term", ["a.c", "(x", "[", "a|b", "$", "\\d", "*"])
def test_words_are_not_a_pattern(term):
    text, headings = doc((1, "A", filler("zzz", 9000)))
    assert parts(excerpts(text, headings, [term])) == []
    text, headings = doc((1, "A", filler("zzz", 9000) + f"here {term} is\n" + filler("zzz", 9000)))
    assert f"here {term} is" in excerpts(text, headings, [term])

def test_a_page_without_headings_gives_the_text_around_the_words():
    text = filler("a", 50_000) + "needle sits here\n" + filler("b", 50_000)
    [(start, end, got)] = parts(excerpts(text, (), ["needle"]))
    assert "needle sits here" in got and start > 49_000 and end - start < 2000

def test_the_words_in_a_very_long_section_are_found_far_from_its_start():
    text, headings = doc((1, "Guide", filler("intro", 3000)), (2, "All functions", filler("f", 60_000) + "needle(x)\nDoes the thing.\n" + filler("g", 20_000)))
    assert "needle(x)\nDoes the thing." in excerpts(text, headings, ["needle"])

def test_a_definition_wins_over_mentions():
    mention = filler("m", 400) + "see needle for that\n"
    text, headings = doc((1, "Guide", mention * 20), (2, "Reference", filler("r", 8000) + "needle(x, y)\nDoes the thing.\n" + filler("r", 8000)))
    assert "needle(x, y)\nDoes the thing." in excerpts(text, headings, ["needle"])

def test_a_rare_word_weighs_more_than_one_that_is_everywhere():
    common = [(2, f"Json part {n}", "json " + filler(f"json{n}", 2500)) for n in range(12)]
    text, headings = doc(*common, (2, "Last", filler("l", 2500) + "skipkeys is rare\n" + filler("l", 400)))
    assert "skipkeys is rare" in excerpts(text, headings, ["json", "skipkeys"])

def test_a_section_with_all_words_comes_before_one_with_a_single_word():
    some = [(2, f"Part {n}", filler(f"p{n}", 1200) + "alpha\n" + filler(f"p{n}", 1200)) for n in range(6)]
    others = [(2, f"Other {n}", filler(f"o{n}", 1200) + "beta\n" + filler(f"o{n}", 1200)) for n in range(6)]
    text, headings = doc(*some, *others, (2, "Both", filler("x", 1000) + "alpha and beta\n" + filler("x", 1000)))
    assert "alpha and beta" in excerpts(text, headings, ["alpha", "beta"])

def test_text_before_the_first_heading_is_searched_too():
    text, headings = doc((1, "A", filler("a", 9000)))
    shift = "needle at the very top\n"
    assert shift.strip() in excerpts(shift + text, tuple((start + len(shift), level) for start, level in headings), ["needle"])

def test_words_that_are_nowhere_give_the_contents_and_no_text():
    text, headings = LONG
    out = excerpts(text, headings, ["zebra"])
    assert parts(out) == [] and "None of these words" in out
    assert [name for _, _, name in contents(out)] == ["Guide", "Installing", "Command-line options", "Notes"]
    assert "zebra" not in out

def test_a_definition_comes_before_sections_that_only_mention_the_word():
    some = [(2, f"Talk {n}", filler(f"t{n}", 1400) + "see needle for that\n" + filler(f"t{n}", 1400)) for n in range(5)]
    text, headings = doc(*some, (2, "Reference", filler("r", 1000) + "needle(x, y)\nDoes the thing, unlike the other needle.\n" + filler("r", 1000)))
    assert "needle(x, y)\nDoes the thing" in excerpts(text, headings, ["needle"])

def test_the_beginning_of_a_section_whose_title_matches_is_given_too():
    text, headings = doc((1, "Guide", filler("g", 9000)), (2, "All about needle", "What it is for.\n" + filler("x", 3000) + ("needle again\n" + filler("y", 2000)) * 6))
    out = excerpts(text, headings, ["needle"])
    assert "All about needle\nWhat it is for." in out and "needle again" in out

def test_the_only_section_with_the_words_may_use_all_the_room():
    text, headings = doc((1, "Guide", filler("g", 9000)), (2, "Needle", filler("x", 5000)), (2, "Notes", filler("n", 900)))
    [(start, end, _)] = parts(excerpts(text, headings, ["needle"]))
    assert (start, end) == (headings[1][0], headings[2][0])

def test_one_section_full_of_matches_leaves_room_for_another():
    crowd = ("needle one\n" + filler("a", 1500)) * 10
    text, headings = doc((1, "Needle", crowd), (1, "Notes", crowd.replace("needle one", "needle two")))
    out = excerpts(text, headings, ["needle"])
    assert "needle one" in out and "needle two" in out

def test_many_matches_in_one_place_leave_room_for_another_place():
    text = filler("a", 9000) + "needle one\n" * 12 + filler("b", 9000) + "needle far away\n" + filler("c", 9000)
    out = excerpts(text, (), ["needle"])
    assert "needle one" in out and "needle far away" in out

def test_a_part_stays_inside_its_section():
    text, headings = doc((1, "One", filler("a", 9000)), (1, "Two", "needle\n" + filler("b", 9000)), (1, "Three", filler("c", 9000) + "needle\n"), (1, "Four", filler("d", 9000)))
    (first, _, _), (_, last, _) = parts(excerpts(text, headings, ["needle"]))
    assert (first, last) == (headings[1][0], headings[3][0])

@pytest.mark.parametrize("spans, out", [
    ([(5, 9), (0, 3)], [(0, 3), (5, 9)]), ([(0, 5), (4, 8)], [(0, 8)]), ([(0, 9), (2, 4)], [(0, 9)]), ([(0, 3), (3, 6)], [(0, 6)]), ([], []),
])
def test_parts_that_touch_become_one(spans, out):
    assert joined(spans) == out

# ---------- tìm từ một vị trí ----------

def test_a_search_from_a_place_skips_what_comes_before():
    text, headings = doc((1, "One", "needle first\n" + filler("a", 8000)), (1, "Two", "needle second\n" + filler("b", 8000)))
    out = excerpts(text, headings, ["needle"], headings[1][0])
    assert "needle second" in out and "needle first" not in out

def test_a_search_from_inside_a_section_does_not_count_its_title():
    text, headings = doc((1, "Needle", filler("a", 8000)), (1, "Two", filler("b", 8000)))
    assert parts(excerpts(text, headings, ["needle"], 50)) == []

# ---------- trần ----------

@pytest.mark.parametrize("terms", [["needle"], ["filler"], ["e"], ["needle", "filler", "e", "line", "p1"], []])
def test_the_answer_is_never_longer_than_its_limits(terms):
    text, headings = doc(*((1 + n % 6, f"Needle part {n} " + "long title " * 30, filler(f"p{n}", 3000) + "needle\n") for n in range(300)))
    out = excerpts(text, headings, terms)
    assert sum(len(got) for _, _, got in parts(out)) <= MAX_PAGE
    assert len(out) <= MAX_PAGE + MAX_CONTENTS + 1500

@pytest.mark.parametrize("terms", [["needle"], []])
def test_text_without_line_breaks_is_still_cut(terms):
    text = "x" * 30_000 + "needle" + "y" * 30_000
    [(start, end, got)] = parts(excerpts(text, (), terms))
    assert got == text[start:end] and len(got) <= MAX_PAGE and ("needle" in got) is bool(terms)

def test_a_far_line_break_does_not_cost_the_rest_of_the_part():
    [(start, end, _)] = parts(excerpts("short\n" + "x" * 30_000, ()))
    assert (start, end) == (0, 4000)

def test_parts_begin_and_end_at_lines_when_they_can():
    text = filler("a", 20_000) + "\nneedle sits here\n" + filler("b", 20_000)
    [(start, end, _)] = parts(excerpts(text, (), ["needle"]))
    assert text[start - 1] == "\n" and text[end - 1] == "\n"

def test_a_hostile_page_is_handled_quickly():
    text = ("a " * 250_000) + "\n" + ("a\n" * 250_000)
    headings = tuple((500_001 + 2 * n, 1 + n % 6) for n in range(2000))
    began = time.monotonic()
    excerpts(text, headings, ["a a a a a a a a", "a", "a b", "  a", "\na"])
    assert time.monotonic() - began < 5

# ---------- không có từ nào ----------

def test_without_words_the_contents_and_the_beginning_are_given():
    text, headings = LONG
    out = excerpts(text, headings)
    [(start, end, got)] = parts(out)
    assert start == 0 and got == text[:end] and 3000 < end <= 4000
    assert [place for _, place, _ in contents(out)] == [start for start, _ in headings]

def test_without_words_and_headings_there_is_only_the_beginning():
    out = excerpts(filler("a", 20_000), ())
    assert contents(out) == [] and len(parts(out)) == 1

# ---------- dàn ý ----------

def test_the_contents_mark_the_sections_that_have_the_words():
    text, headings = LONG
    assert [name for marked, _, name in contents(excerpts(text, headings, ["indent"])) if marked] == ["Command-line options"]

def test_long_contents_keep_the_upper_levels_and_say_how_many_are_missing():
    sections = [(1, "Top", filler("t", 50))]
    for n in range(20):
        sections += [(2, f"Chapter {n}", filler("c", 50)), *((3, f"Detail {n}.{m} with a rather long name", filler("d", 50)) for m in range(20))]
    text, headings = doc(*sections)
    out = excerpts(text, headings)
    names = [name for _, _, name in contents(out)]
    assert names[0] == "Top" and {f"Chapter {n}" for n in range(20)} <= set(names) and len(names) < len(headings)
    assert f"{len(headings) - len(names)} more parts are not listed" in out
    assert [place for _, place, _ in contents(out)] == sorted(place for _, place, _ in contents(out))

def test_long_contents_still_name_the_sections_that_have_the_words():
    sections = [(1, f"Chapter {n} with a rather long name", filler("c", 200)) for n in range(60)] + [(6, "Deep", "needle\n")]
    text, headings = doc(*sections)
    assert (True, headings[-1][0], "Deep") in contents(excerpts(text, headings, ["needle"]))

@pytest.mark.parametrize("raw, shown", [("Basic Usage¶", "Basic Usage"), ("  Two   words ", "Two words"), ("## Setup ##", "Setup"), ("x" * 300, "x" * 80)])
def test_a_title_is_short_and_clean(raw, shown):
    text, headings = doc((1, raw, filler("a", 9000)))
    assert [name for _, _, name in contents(excerpts(text, headings))] == [shown]

# ---------- tiêu đề trong nguồn ----------

def test_html_headings_come_with_their_place_and_level():
    text, headings = read_html("<title>T</title><h1>One <code>x</code></h1><p>a</p><div><h3>Two</h3>b</div>")
    assert text == "T\nOne x\na\nTwo\nb"
    assert headings == ((text.index("One"), 1), (text.index("Two"), 3))

@pytest.mark.parametrize("source", ["<h1></h1><p>a</p>", "<h1> </h1>a", "<script><h1>a</h1></script>b", "<template><h1>a</h1></template>b", "<header>a</header>", "<hr>a", "<p>a</p>"])
def test_what_is_not_a_shown_heading_is_not_listed(source):
    assert read_html(source)[1] == ()

def test_a_page_full_of_headings_lists_only_the_first_ones():
    assert len(read_html("<h1>a</h1>" * 100_000)[1]) == 2000

@pytest.mark.parametrize("text, headings", [
    ("# One\ntext\n### Two\n", ((0, 1), (11, 3))), ("text\n  ## Two", ((5, 2),)), ("#no\n####### seven\n#\n    # code\n", ()),
    ("```\n# comment\n```\n# Real\n", ((18, 1),)), ("~~~ sh\n# comment\n```\n# still\n~~~\n# Real\n", ((33, 1),)), ("", ()),
])
def test_markdown_headings_come_with_their_place_and_level(text, headings):
    assert markdown_headings(text) == headings

def test_a_text_full_of_headings_lists_only_the_first_ones():
    assert len(markdown_headings("# a\n" * 100_000)) == 2000
