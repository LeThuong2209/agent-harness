"""Đọc tệp theo đoạn (3.117) và gửi kèm gọn hơn cho Coder (3.118): khóa `find` của `fs.read` qua policy, Gateway, Bus, lịch sử và lời dặn."""

import json
import pytest
from fakes import output_text
from harness.bus import _result_body
from harness.gateway import MAX_NAMED_BYTES, MAX_NAMED_FILE_BYTES, Status
from harness.llm import build_system_prompt
from harness.pages import MAX_PAGE
from harness.policy_engine import Rule, Verdict
from harness.roles import Role
from harness.schema import AgentAction
from test_bus_gateway import say
from test_gateway import clock, ctx, make, queue, ws
from test_llm import FakeLlm
from test_named_files import files, world
from test_policy_engine import VALID_ARGS, deny, expect, policy, run

def function(name, body="value = 1", lines=5):
    return f"def {name}(value):\n" + f"    {body}\n" * lines + "\n"

def code(*middle, count=80):
    return "".join(function(f"other_{n}") for n in range(count)) + "".join(middle) + "".join(function(f"more_{n}") for n in range(count))

FLOOR = function("floor")
LONG = code(FLOOR, count=70)
HUGE = code(FLOOR, count=300)

def put(ws, text, name="a.py"):
    (ws / "workspace/src" / name).write_bytes(text.encode("utf-8"))

def read(**extra):
    return AgentAction("fs.read", {"path": "workspace/src/a.py", **extra})

# ---------- schema ----------

@pytest.mark.parametrize("value", [["a"], ["def floor", "TOKEN"], ["x" * 80], ["a"] * 5])
def test_reading_a_file_takes_find(run, value):
    expect(run("fs.read", {**VALID_ARGS["fs.read"], "find": value}), Verdict.ALLOW, Rule.ALLOWED)

@pytest.mark.parametrize("value", [[], "a", None, [""], ["  "], ["a", 5], ["x" * 81], ["a"] * 6, ["a\x00b"]])
def test_reading_a_file_refuses_a_bad_find(run, value):
    deny(run("fs.read", {**VALID_ARGS["fs.read"], "find": value}), Rule.BAD_ARGS)

# ---------- Gateway ----------

def test_a_long_file_gives_only_the_parts_with_the_words(make, ws):
    put(ws, LONG)
    gw = make()
    result, whole = gw.execute(ctx(), read(find=["floor"])), gw.execute(ctx(), read())
    assert result.status is Status.EXECUTED and FLOOR.strip() in result.data and len(result.data) < len(LONG) / 2
    assert result.meta == {"total_chars": len(LONG), "sha256": whole.meta["sha256"], "excerpts": True}
    assert (result.trust, result.taints) == (whole.trust, whole.taints)

@pytest.mark.parametrize("extra", [{}, {"offset": 10}])
def test_without_find_a_file_is_read_as_before(make, ws, extra):
    put(ws, LONG)
    result = make().execute(ctx(), read(**extra))
    assert result.data == LONG[extra.get("offset", 0):] and "excerpts" not in result.meta

@pytest.mark.parametrize("text", ["needle " * 100, "x" * MAX_PAGE, FLOOR * 3])
def test_a_short_file_comes_whole(make, ws, text):
    put(ws, text)
    result = make().execute(ctx(), read(find=["floor"]))
    assert result.data == text and result.meta["offset"] == 0

def test_parts_that_would_not_be_clearly_shorter_give_the_whole_file(make, ws):
    text = "".join(function(f"floor_{n}", lines=12) for n in range(40))
    assert MAX_PAGE < len(text) < 9000
    put(ws, text)
    result = make().execute(ctx(), read(find=["floor"]))
    assert result.data == text and "excerpts" not in result.meta

def test_the_search_begins_at_the_offset(make, ws):
    put(ws, LONG + function("uses", "floor(value)"))
    result = make().execute(ctx(), read(find=["floor"], offset=LONG.index("def floor") + 20))
    assert "def uses(value):" in result.data and FLOOR.strip() not in result.data

@pytest.mark.parametrize("extra, error", [({"offset": len(LONG) + 1}, "bad_offset"), ({"sha256": "a" * 64}, "changed")])
def test_the_old_checks_still_hold(make, ws, extra, error):
    put(ws, LONG)
    result = make().execute(ctx(), read(find=["floor"], **extra))
    assert (result.status, result.error, result.data) == (Status.FAILED, error, None)

def test_the_kind_of_outline_follows_the_name_of_the_file(make, ws):
    put(ws, LONG, "a.txt")
    result = make().execute(ctx(), AgentAction("fs.read", {"path": "workspace/src/a.txt", "find": ["floor"]}))
    assert result.data.startswith("[lines ") and "Parts of this file" not in result.data

def test_what_the_agent_gets(make, ws):
    put(ws, LONG)
    body = json.loads(_result_body(make().execute(ctx(), read(find=["floor"]))))
    assert body["excerpts"] is True and body["truncated"] is False and "offset" not in body and FLOOR.strip() in body["data"]

def test_the_log_does_not_repeat_the_words(make, ws, log_path):
    put(ws, LONG)
    make().execute(ctx(), read(find=["MARKER_WORD"]))
    assert "MARKER_WORD" not in log_path.read_text(encoding="utf-8")

# ---------- lời dặn ----------

@pytest.mark.parametrize("role", [Role.CODER, Role.LEAD])
def test_who_reads_files_is_told_about_find(role):
    text = build_system_prompt(role, ("fs.read",))
    assert '"find": ["' in text and "may be out of date" in text and "net.fetch" not in text

# Verifier nhận sẵn diff: lời dặn đi theo mọi lần gọi nên chỉ gửi cho ai cần.
@pytest.mark.parametrize("role, actions", [(Role.CODER, ("fs.write",)), (Role.VERIFIER, ("fs.read",))])
def test_who_does_not_need_it_is_not_told(role, actions):
    assert '"find"' not in build_system_prompt(role, actions)

def test_the_advice_stays_short():
    actions, peers = ("fs.read", "fs.search", "fs.write", "fs.edit", "fs.delete"), (("coder_1", Role.CODER), ("verifier_1", Role.VERIFIER))
    assert len(build_system_prompt(Role.CODER, actions, peers)) < 4_300 and len(build_system_prompt(Role.LEAD, ("fs.read", "fs.search", "task.report"), peers, asks=("fs.read",))) < 3_500

@pytest.mark.parametrize("role, actions, told", [
    (Role.CODER, ("fs.read", "fs.write", "fs.edit"), True), (Role.CODER, ("fs.write",), True), (Role.CODER, ("fs.read",), False), (Role.LEAD, ("fs.read",), False),
])
def test_the_coder_is_told_to_describe_the_functions_it_writes(role, actions, told):
    text = build_system_prompt(role, actions)
    assert ("one line in the code that says what it does and what it returns" in text) is told

@pytest.mark.parametrize("role, peers, told", [(Role.LEAD, [("coder_1", Role.CODER)], True), (Role.LEAD, [("doc_1", Role.DOC_READER)], False), (Role.CODER, [("lead_1", Role.LEAD)], False)])
def test_the_lead_is_told_to_name_functions(role, peers, told):
    assert ("the existing functions" in build_system_prompt(role, ("fs.read",), peers)) is told

# ---------- gửi kèm cho Coder ----------

def named(world, text, body, **more):
    bus, gateway, coder, root = world(body, **more)
    for name, content in text.items():
        (root / name).write_text(content, encoding="utf-8")
    bus.run()
    return coder

def test_a_long_file_comes_as_the_parts_that_the_task_names(world):
    coder = named(world, {"src/a.py": LONG}, "Add `ceil` next to `floor` in src/a.py")
    body = json.loads(coder.batches[0][1].body)
    assert body["path"] == "src/a.py" and body["excerpts"] is True and FLOOR.strip() in body["data"] and len(body["data"]) < len(LONG) / 2

def test_a_short_file_still_comes_whole(world):
    short = FLOOR + function("other")
    assert files(named(world, {"src/a.py": short}, "Add `ceil` next to `floor` in src/a.py")) == {"src/a.py": short}

def test_a_file_that_is_short_but_not_tiny_comes_whole_too(world):
    short = code(FLOOR, count=25)
    assert 4000 < len(short) < MAX_PAGE
    assert files(named(world, {"src/a.py": short}, "Change `floor` in src/a.py")) == {"src/a.py": short}

def test_a_file_that_has_the_name_everywhere_comes_whole(world):
    text = FLOOR + "".join(function(f"x{n}", "floor(value)", 12) for n in range(30))
    assert MAX_PAGE < len(text) < 9000
    assert files(named(world, {"src/a.py": text}, "Change `floor` in src/a.py")) == {"src/a.py": text}

def test_a_long_file_without_a_known_name_still_comes_whole(world):
    assert len(LONG) < MAX_NAMED_FILE_BYTES
    assert files(named(world, {"src/a.py": LONG}, "Add `ceil` in src/a.py")) == {"src/a.py": LONG}

def test_a_name_from_one_file_is_looked_up_in_the_others_too(world):
    user = "import a\n" + code(function("show", "a.floor(value)"), count=70)
    found = files(named(world, {"src/a.py": FLOOR, "src/b.py": user}, "Change `floor` in src/a.py and src/b.py"))
    assert found["src/a.py"] == FLOOR and "def show(value):" in found["src/b.py"] and len(found["src/b.py"]) < len(user) / 2

def test_a_huge_file_comes_as_parts_or_as_an_outline(world):
    assert len(HUGE) > MAX_NAMED_FILE_BYTES
    parts = files(named(world, {"src/a.py": HUGE}, "Change `floor` in src/a.py"))["src/a.py"]
    assert FLOOR.strip() in parts and len(parts) < 10_000

def test_a_huge_file_without_a_known_name_comes_as_its_outline(world):
    body = json.loads(named(world, {"src/a.py": HUGE}, "Add `ceil` in src/a.py").batches[0][1].body)
    assert body["excerpts"] is True and "def other_0(value)" in body["data"] and "value = 1" not in body["data"]

def test_a_huge_file_without_an_outline_leaves_all_the_reading_to_the_coder(world):
    coder = named(world, {"src/a.py": FLOOR, "src/b.txt": "x\n" * MAX_NAMED_FILE_BYTES}, "Change src/a.py and src/b.txt")
    assert [len(batch) for batch in coder.batches] == [1]

def test_only_what_is_sent_counts_for_the_limit_together(world):
    text = {f"src/n{n}.py": LONG for n in range(4)}
    assert sum(map(len, text.values())) > MAX_NAMED_BYTES
    assert len(files(named(world, text, "Change `floor` in " + " ".join(text)))) == 4
    assert files(named(world, text, "Change them: " + " ".join(text))) == {}

def test_the_coder_is_told_that_files_may_come_in_parts():
    text = build_system_prompt(Role.CODER, ("fs.read", "fs.edit"))
    assert "excerpts" in text and "whole and as they are now" not in text

def test_the_parts_are_not_kept_in_the_history(world, log):
    bus, _, _, root = world("Change `floor` in src/a.py")
    (root / "src/a.py").write_text(LONG, encoding="utf-8")
    adapter = FakeLlm([output_text(), output_text()], log=log, agent_id="coder_1", role=Role.CODER, actions=("fs.read", "fs.edit"))
    bus._agents["coder_1"].adapter = adapter
    bus.run()
    assert "def floor(value)" in adapter.seen[0]["messages"][-1]["content"]
    bus._agents["lead_1"].adapter.turns = [[say("coder_1", type="task", body="thanks")]]
    bus.post_human("lead_1", "again", "task_1")
    bus.run()
    assert len(adapter.seen) == 2 and not any("def floor(value)" in m["content"] for m in adapter.seen[1]["messages"])
