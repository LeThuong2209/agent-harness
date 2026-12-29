import pytest
from harness.console import MAX_LINE, MAX_SHOW, ConsoleError, parse_command, render_args, sanitize

MARKER = "SECRET-MARKER-123"

VALID = [
    ("approve gw_1", "approve", ("gw_1",)),
    ("approve a.b-c", "approve", ("a.b-c",)),
    ("approve-rest gw_1", "approve-rest", ("gw_1",)),
    ("deny gw_1", "deny", ("gw_1",)),
    ("deny-pause gw_1", "deny-pause", ("gw_1",)),
    ("pause coder_1", "pause", ("coder_1",)),
    ("resume coder_1", "resume", ("coder_1",)),
    ("kill coder_1", "kill", ("coder_1",)),
    ("killtask task_1", "killtask", ("task_1",)),
    ("resume-task task_1 5", "resume-task", ("task_1", 5)),
    ("raise-budget coder task_1 3", "raise-budget", ("coder", "task_1", 3)),
    ("state task_1", "state", ("task_1",)),
    ("changes", "changes", ()),
    ("changes task_1", "changes", ("task_1",)),
    ("apply", "apply", ()),
    ("apply task_1", "apply", ("task_1",)),
    ("apply task_1 " + "a" * 64, "apply", ("task_1", "a" * 64)),
    ("discard", "discard", ()),
    ("c", "changes", ()),
    ("pending", "pending", ()),
    ("answer", "answer", ()),
    ("help", "help", ()),
    ("quit", "quit", ()),
    ("  approve   gw_1  ", "approve", ("gw_1",)),
    ("approve\tgw_1", "approve", ("gw_1",)),
]

# (tên lệnh, số tham số đúng)
ARITY = [
    ("approve", 1), ("approve-rest", 1), ("deny", 1), ("deny-pause", 1), ("pause", 1), ("resume", 1),
    ("kill", 1), ("killtask", 1), ("resume-task", 2), ("raise-budget", 3), ("state", 1), ("pending", 0), ("answer", 0), ("help", 0), ("quit", 0),
]
WRONG_COUNT = sorted(
    {(name, n) for name, arity in ARITY for n in (arity - 1, arity + 1) if n >= 0}
)

def code_of(line):
    with pytest.raises(ConsoleError) as info:
        parse_command(line)
    return info.value.code

# ---------- parse_command ----------

@pytest.mark.parametrize("line, name, args", VALID)
def test_valid_lines_parse_to_name_and_args(line, name, args):
    command = parse_command(line)
    assert command.name == name
    assert command.args == args

@pytest.mark.parametrize("line", ["", "   ", "\t"])
def test_blank_line_is_ignored(line):
    assert parse_command(line) is None

@pytest.mark.parametrize("line", ["delete gw_1", "exec ls", "APPROVE gw_1", "approve_rest gw_1", "pause-all"])
def test_unknown_command_is_refused(line):
    assert code_of(line) == "unknown_command"

@pytest.mark.parametrize("name, count", WRONG_COUNT)
def test_wrong_argument_count_is_refused(name, count):
    assert code_of(" ".join([name] + ["x"] * count)) == "bad_arguments"

@pytest.mark.parametrize("value", ["0", "-1", "x", "1.5", "1e3", "+2", "", "٣"])
def test_resume_task_extra_hops_must_be_a_positive_integer(value):
    assert code_of(f"resume-task task_1 {value}") == "bad_arguments"

@pytest.mark.parametrize("value", ["0", "-1", "x", "2.0", "1_0"])
def test_raise_budget_extra_must_be_a_positive_integer(value):
    assert code_of(f"raise-budget coder task_1 {value}") == "bad_arguments"

@pytest.mark.parametrize("role", ["admin", "Coder", "human", "harness"])
def test_raise_budget_role_must_be_a_known_role(role):
    assert code_of(f"raise-budget {role} task_1 3") == "bad_arguments"

@pytest.mark.parametrize("token", ["../x", "a/b", "a;b", "a$b", "a*", "x" * 65, "é"])
def test_identifiers_with_unsafe_characters_are_refused(token):
    assert code_of(f"approve {token}") == "bad_arguments"

def test_identifier_of_max_length_is_accepted():
    assert parse_command("approve " + "x" * 64).args == ("x" * 64,)

def test_line_over_the_limit_is_refused():
    assert code_of("approve " + "x" * MAX_LINE) == "line_too_long"

def test_line_of_exactly_the_limit_is_judged_on_its_content():
    line = "approve " + "x" * (MAX_LINE - len("approve "))
    assert code_of(line) == "bad_arguments"

@pytest.mark.parametrize("char", ["\x1b", "\x00", "\x7f", "\x9b", "‮", "\r"])
def test_control_characters_are_refused(char):
    assert code_of(f"approve gw{char}1") == "bad_line"

@pytest.mark.parametrize("line", [f"{MARKER} x", f"approve {MARKER}/x", f"resume-task t {MARKER}", f"{MARKER}\x1b"])
def test_error_messages_do_not_echo_the_line(line):
    with pytest.raises(ConsoleError) as info:
        parse_command(line)
    assert MARKER not in str(info.value)
    assert MARKER not in info.value.detail

def test_console_error_carries_a_code():
    error = ConsoleError("bad_arguments", "x")
    assert error.code == "bad_arguments"
    assert str(error) == "bad_arguments: x"

# ---------- sanitize ----------

@pytest.mark.parametrize("char", ["\x1b", "\n", "\r", "\t", "\x00", "\x7f", "\x9b", "‮", "​", " "])
def test_sanitize_escapes_non_printable_characters(char):
    out = sanitize(f"a{char}b")
    assert out.isprintable()
    assert char not in out
    assert out.startswith("a") and out.endswith("b")

@pytest.mark.parametrize("char, expected", [
    ("\x1b", "\\x1b"), ("\x7f", "\\x7f"), ("\u202e", "\\u202e"), ("\U000e0001", "\\U000e0001"),
])
def test_sanitize_writes_escapes_in_a_fixed_form(char, expected):
    assert sanitize(char) == expected

def test_sanitize_neutralizes_a_terminal_escape_sequence():
    out = sanitize("\x1b[2J\x1b]0;pwned\x07")
    assert "\x1b" not in out
    assert "\x07" not in out

def test_sanitize_keeps_printable_unicode():
    assert sanitize("Xóa tệp được không?") == "Xóa tệp được không?"

def test_sanitize_leaves_text_of_exactly_the_limit_alone():
    text = "a" * MAX_SHOW
    assert sanitize(text) == text

def test_sanitize_truncates_longer_text_and_marks_it():
    out = sanitize("a" * (MAX_SHOW + 50))
    assert out.startswith("a" * MAX_SHOW)
    assert out != "a" * MAX_SHOW
    assert len(out) <= MAX_SHOW + 20

def test_sanitize_honours_a_custom_limit():
    assert sanitize("abcdef", limit=3).startswith("abc")
    assert "def" not in sanitize("abcdef", limit=3)

def test_sanitize_limits_the_escaped_length_not_the_raw_length():
    out = sanitize("\x1b" * 500)
    assert len(out) <= MAX_SHOW + 20

# ---------- render_args ----------

def test_render_args_is_deterministic_json():
    assert render_args({"b": 1, "a": "x"}) == '{"a": "x", "b": 1}'

def test_render_args_keeps_printable_unicode_readable():
    assert render_args({"a": "Xóa"}) == '{"a": "Xóa"}'

def test_render_args_escapes_and_truncates():
    out = render_args({"path": "\x1b[2J" + "z" * 1000})
    assert out.isprintable()
    assert len(out) <= MAX_SHOW + 20

@pytest.mark.parametrize("args", [{"x": object()}, {"x": float("nan")}, None])
def test_render_args_survives_values_that_cannot_be_serialized(args):
    out = render_args(args)
    assert isinstance(out, str)
    assert out.isprintable()

def test_render_args_survives_deep_nesting():
    deep = current = {}
    for _ in range(100_000):
        current["x"] = {}
        current = current["x"]
    assert render_args(deep).isprintable()

# ---------- lệnh model, models, usage ----------

VALID_MODEL = [
    ("model coder_1", "model", ("coder_1",)),
    ("model coder_1 qwen2.5:7b", "model", ("coder_1", "qwen2.5:7b")),
    ("model coder_1 claude-sonnet-5-5 high", "model", ("coder_1", "claude-sonnet-5-5", "high")),
    ("model lead_1 gpt-6.2-sol xhigh", "model", ("lead_1", "gpt-6.2-sol", "xhigh")),
    ("model lead_1 m ultra", "model", ("lead_1", "m", "ultra")),
    ("models", "models", ()),
    ("usage", "usage", ()),
]

@pytest.mark.parametrize("line, name, args", VALID_MODEL)
def test_model_commands_parse(line, name, args):
    command = parse_command(line)
    assert (command.name, command.args) == (name, args)

@pytest.mark.parametrize("line", ["model", "model a b c d", "models x", "usage x", "usage models"])
def test_model_commands_with_the_wrong_number_of_arguments_are_refused(line):
    assert code_of(line) == "bad_arguments"

@pytest.mark.parametrize("model", ["-x", "--model", "a/b", "a;b", "x" * 65, "é", "a$b"])
def test_an_unsafe_model_name_is_refused(model):
    assert code_of(f"model coder_1 {model}") == "bad_arguments"

@pytest.mark.parametrize("effort", ["bogus", "LOW", "extreme", "1", "-low"])
def test_an_unknown_effort_is_refused(effort):
    assert code_of(f"model coder_1 m {effort}") == "bad_arguments"

@pytest.mark.parametrize("agent", ["a/b", "x" * 65, "é"])
def test_an_unsafe_agent_name_is_refused_by_the_model_command(agent):
    assert code_of(f"model {agent}") == "bad_arguments"

def test_the_model_command_does_not_echo_the_line():
    with pytest.raises(ConsoleError) as info:
        parse_command(f"model coder_1 {MARKER}/x")
    assert info.value.code == "bad_arguments"
    assert MARKER not in str(info.value)

# ---------- lệnh có nội dung: task và say ----------

TEXT_VALID = [
    ("task coder_1 task_2 write a file", "task", ("coder_1", "task_2", "write a file")),
    ("say lead_1 task_1 how is it going?", "say", ("lead_1", "task_1", "how is it going?")),
    ("task coder_1 task_2 two  spaces  inside", "task", ("coder_1", "task_2", "two  spaces  inside")),
    ("  say   coder_1   task_1   hello there  ", "say", ("coder_1", "task_1", "hello there")),
]
TEXT_MISSING = sorted(
    {(name, rest) for name in ("task", "say") for rest in ("", " coder_1", " coder_1 task_1", " coder_1 task_1    ")}
)

@pytest.mark.parametrize("line, name, args", TEXT_VALID)
def test_text_commands_parse_to_agent_task_and_text(line, name, args):
    command = parse_command(line)
    assert command.name == name
    assert command.args == args

@pytest.mark.parametrize("name, rest", TEXT_MISSING)
def test_text_commands_need_agent_task_and_text(name, rest):
    assert code_of(name + rest) == "bad_arguments"

@pytest.mark.parametrize("line", [
    "task bad/id task_1 x", "task coder_1 bad/id x", "say bad/id task_1 x", "say coder_1 bad/id x",
])
def test_text_commands_reject_a_bad_agent_or_task_id(line):
    assert code_of(line) == "bad_arguments"

@pytest.mark.parametrize("name", ["task", "say"])
def test_text_commands_respect_the_line_length_limit(name):
    assert code_of(f"{name} coder_1 task_1 " + "x" * MAX_LINE) == "line_too_long"

@pytest.mark.parametrize("name", ["task", "say"])
def test_text_commands_reject_non_printable_text(name):
    assert code_of(f"{name} coder_1 task_1 hi\x00there") == "bad_line"

def test_the_task_command_does_not_echo_the_text_on_a_bad_id():
    with pytest.raises(ConsoleError) as info:
        parse_command(f"task bad/id task_1 {MARKER}")
    assert info.value.code == "bad_arguments"
    assert MARKER not in str(info.value)
