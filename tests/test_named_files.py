import json
import pytest
from fakes import output_text, schema_action, schema_message
from harness.approvals import ApprovalQueue
from harness.bus import HARNESS_ID, Bus
from harness.gateway import MAX_NAMED_BYTES, MAX_NAMED_FILE_BYTES, GatewayError, Status, ToolGateway, ToolResult
from harness.llm import build_system_prompt
from harness.policy import parse_policy
from harness.policy_engine import AgentStatus, EngineContext, Rule
from harness.roles import Role
from harness.schema import MessageType, TrustLevel
from test_bus_batch import BatchAgent
from test_bus_gateway import FakeGateway, act, say
from test_llm import FakeLlm

# Coder nhận luôn nội dung các tệp mà Lead nêu tên khi giao việc, khỏi tốn một lần gọi chỉ để xin đọc (3.111).

CODER = {"actions": ["fs.read", "fs.write", "fs.edit"], "fs_read": ["src/**", "docs/**"], "fs_write": ["src/**"], "max_tool_calls": 3}
BOTH = "Read `src/a.py` and `src/b.py`, then fix them."

def policy(coder=CODER, forbidden=("policy/**",), taint="docs/**"):
    reader = {"actions": ["fs.read"], "fs_read": ["src/**"], "max_tool_calls": 100}
    return parse_policy({"version": 1, "forbidden_paths": list(forbidden), "taint_on_read": [taint],
                         "roles": {"lead": reader, "coder": coder, "verifier": reader}})

@pytest.fixture
def world(log, tmp_path):
    gateways = []
    root = tmp_path / "project"
    for name in ("src/a.py", "src/b.py", "docs/a.md", "private/key.py"):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(f"text of {name}\n", encoding="utf-8")
    def make(body=BOTH, rules=None, limit=60_000, turns=(), gateway=None, to="coder_1", drafts=True):
        if gateway is None:
            gateway = ToolGateway(rules or policy(), root, ApprovalQueue(log, root), log, drafts=drafts)
            gateways.append(gateway)
        bus = Bus(log, gateway=gateway)
        coder, lead, checker = BatchAgent(turns, limit), BatchAgent([[say(to, type="task", body=body)]]), BatchAgent()
        for name, role, agent in (("coder_1", Role.CODER, coder), ("lead_1", Role.LEAD, lead), ("verifier_1", Role.VERIFIER, checker)):
            bus.register(name, role, agent)
        bus.post_human("lead_1", "do it", "task_1")
        return bus, gateway, coder, root
    yield make
    for gateway in gateways:
        gateway.close()

def files(agent, call=0):
    """{đường dẫn: nội dung} đi kèm một lần gọi."""
    bodies = [json.loads(message.body) for message in agent.batches[call][1:]]
    return {body["path"]: body["data"] for body in bodies}

# ---------- kèm gì ----------

def test_the_named_files_come_with_the_task_in_one_call(world):
    bus, _, coder, _ = world()
    bus.run()
    (task, *extra), = coder.batches
    assert task.body == BOTH and files(coder) == {"src/a.py": "text of src/a.py\n", "src/b.py": "text of src/b.py\n"}
    assert {(m.from_, m.type, m.trust, m.hop) for m in extra} == {(HARNESS_ID, MessageType.RESULT, TrustLevel.UNTRUSTED_DATA, task.hop)}

def test_they_look_like_the_results_of_reading(world):
    bus, _, coder, _ = world("src/a.py", turns=[[act("fs.read", path="src/a.py")]])
    bus.run()
    given, read = (json.loads(message.body) for message in (coder.batches[0][1], coder.batches[1][0]))
    assert given.pop("path") == "src/a.py" and given.pop("action_id") != read.pop("action_id") and given == read

@pytest.mark.parametrize("text", [
    "see src/a.py.", "(src/a.py)", "src/a.py:12 is wrong", '"src/a.py"', "fix src/a.py, now", "./src/a.py", "**src/a.py**", "tệp “src/a.py”", "src/a.py src/a.py ./src/a.py",
])
def test_a_name_is_found_in_ordinary_writing_and_sent_once(world, text):
    bus, _, coder, _ = world(text)
    bus.run()
    assert list(files(coder)) == ["src/a.py"] and len(coder.batches[0]) == 2

@pytest.mark.parametrize("text", [
    "no file here", "src/", "src/new.py", "a.py", "private/key.py", "../project/src/a.py", "/etc/hosts", "src/../private/key.py", "docs/../src/a.py", "src//a.py", "x" * 5000 + ".py", "src/\x00.py",
])
def test_what_is_not_a_readable_file_is_ignored_in_silence(world, events, text):
    bus, _, coder, _ = world(text)
    bus.run()
    assert [len(batch) for batch in coder.batches] == [1]
    assert events("alert") == events("decided") == events("draft_opened") == events("files_attached") == []

def test_a_path_from_the_root_of_the_disk_is_ignored(world, tmp_path):
    bus, _, coder, root = world(str(tmp_path / "project/src/a.py"))
    bus.run()
    assert (root / "src/a.py").exists() and [len(batch) for batch in coder.batches] == [1]

def test_only_the_first_names_are_looked_at(world):
    bus, _, coder, _ = world(" ".join([*(f"src/no{n}.py" for n in range(49)), "src/a.py", "src/b.py"]))
    bus.run()
    assert list(files(coder)) == ["src/a.py"]

def test_a_folder_with_the_name_of_a_file_is_ignored(world):
    bus, _, coder, root = world("src/a.py src/folder.py")
    (root / "src/folder.py").mkdir()
    bus.run()
    assert list(files(coder)) == ["src/a.py"]

def test_a_new_file_that_is_named_does_not_hold_back_the_others(world):
    bus, _, coder, _ = world("Change src/a.py and create src/new.py")
    bus.run()
    assert list(files(coder)) == ["src/a.py"]

def test_the_files_are_those_of_the_draft(world):
    bus, gateway, coder, root = world(turns=[[act("fs.write", path="src/new.py", content="fresh\n")]])
    bus.run()
    bus._agents["lead_1"].adapter.turns = [[say("coder_1", type="task", body="look at src/new.py")]]
    bus.post_human("lead_1", "again", "task_1")
    bus.run()
    assert files(coder, -1) == {"src/new.py": "fresh\n"} and not (root / "src/new.py").exists()

# ---------- hết hoặc không ----------

# Từ 3.118 tệp mã dài gửi được dàn ý; tệp không có gì để lập dàn ý thì vẫn như trước.
@pytest.mark.parametrize("name, looked", [("src/b.txt", 0), ("src/b.py", 2)])
@pytest.mark.parametrize("size", [MAX_NAMED_FILE_BYTES + 1, 200_000])
def test_a_long_file_leaves_all_the_reading_to_the_coder(world, events, size, name, looked):
    bus, _, coder, root = world(f"src/a.py {name}")
    (root / name).write_text("x" * size, encoding="utf-8")
    bus.run()
    assert [len(batch) for batch in coder.batches] == [1] and len(events("decided")) == looked

def test_far_too_much_together_is_not_even_read(world, events):
    bus, _, coder, root = world()
    for name in ("src/a.py", "src/b.py"):
        (root / name).write_text("x" * 600_000, encoding="utf-8")
    bus.run()
    assert [len(batch) for batch in coder.batches] == [1] and events("decided") == []

def test_too_much_together_leaves_all_the_reading_to_the_coder(world):
    names = [f"src/n{n}.py" for n in range(MAX_NAMED_BYTES // MAX_NAMED_FILE_BYTES + 1)]
    bus, _, coder, root = world(" ".join(names))
    for name in names:
        (root / name).write_text("x" * MAX_NAMED_FILE_BYTES, encoding="utf-8")
    bus.run()
    assert [len(batch) for batch in coder.batches] == [1]

@pytest.mark.parametrize("first, second, sent", [
    ("x" * MAX_NAMED_FILE_BYTES, "x" * (MAX_NAMED_BYTES - MAX_NAMED_FILE_BYTES), 2),
    ("x" * MAX_NAMED_FILE_BYTES, "x" * (MAX_NAMED_BYTES - MAX_NAMED_FILE_BYTES + 1), 0),
    ("x" * (MAX_NAMED_FILE_BYTES + 1), "x", 0), ("é" * (MAX_NAMED_FILE_BYTES // 2 + 1), "x", 0),
])
def test_a_file_that_grows_after_the_look_at_its_size_is_measured_again(world, first, second, sent):
    bus, gateway, coder, root = world()
    append = gateway._append
    def grow(event, data):
        if event == "files_attached":
            (root / "src/a.py").write_text(first, encoding="utf-8")
            (root / "src/b.py").write_text(second, encoding="utf-8")
        return append(event, data)
    gateway._append = grow
    bus.run()
    assert len(coder.batches[0]) == 1 + sent

def test_a_file_that_would_be_cut_leaves_all_the_reading_to_the_coder(world):
    bus, _, coder, root = world()
    (root / "src/b.py").write_text("\x01" * (MAX_NAMED_FILE_BYTES - 1), encoding="utf-8")
    bus.run()
    assert [len(batch) for batch in coder.batches] == [1]

def test_a_file_that_is_not_text_leaves_all_the_reading_to_the_coder(world, events):
    bus, _, coder, root = world()
    (root / "src/b.py").write_bytes(b"\xff\xfe")
    bus.run()
    assert [len(batch) for batch in coder.batches] == [1] and events("alert") == []

def test_a_file_that_would_taint_leaves_all_the_reading_to_the_coder(world, events):
    bus, _, coder, _ = world("src/a.py docs/a.md")
    bus.run()
    assert [len(batch) for batch in coder.batches] == [1] and events("alert") == events("decided") == [] and coder.contexts[0].tainted is False

def test_the_zone_that_taints_ignores_upper_and_lower_case(world):
    bus, _, coder, _ = world(rules=policy(taint="SRC/**"))
    bus.run()
    assert [len(batch) for batch in coder.batches] == [1]

@pytest.mark.parametrize("limit", [0, 100])
def test_an_agent_that_cannot_take_them_gets_only_its_task(world, limit):
    bus, _, coder, _ = world(limit=limit)
    bus.run()
    assert [len(batch) for batch in coder.batches] == [1]

# ---------- khi nào ----------

def test_every_new_task_brings_the_files_as_they_are_then(world):
    bus, _, coder, _ = world("src/a.py", turns=[[act("fs.write", path="src/a.py", content="changed\n")]])
    bus.run()
    bus._agents["lead_1"].adapter.turns = [[say("coder_1", type="task", body="src/a.py")]]
    bus.post_human("lead_1", "again", "task_1")
    bus.run()
    assert files(coder, -1) == {"src/a.py": "changed\n"}

def test_a_word_of_the_owner_brings_nothing(world):
    bus, _, coder, _ = world("no file")
    bus.run()
    bus.post_human("coder_1", BOTH, "task_1")
    bus.run()
    assert [len(batch) for batch in coder.batches] == [1, 1]

def test_other_roles_get_no_files(world):
    bus, _, _, _ = world(to="verifier_1")
    bus.run()
    assert [len(batch) for batch in bus._agents["verifier_1"].adapter.batches] == [1]

# ---------- quyền, ngân sách, log ----------

@pytest.mark.parametrize("rules", [
    policy({**CODER, "needs_approval": ["fs.read"]}), policy({**CODER, "fs_read": ["docs/**"]}), policy(forbidden=("policy/**", "src/**")),
    policy({"actions": ["fs.write"], "fs_write": ["src/**"], "max_tool_calls": 3}),
])
def test_a_coder_that_may_not_read_freely_gets_nothing_and_nobody_is_asked(world, events, rules):
    bus, _, coder, _ = world(rules=rules)
    bus.run()
    assert [len(batch) for batch in coder.batches] == [1] and bus.pending_approvals() == [] and events("decided") == events("alert") == []

def test_nothing_is_read_for_a_task_that_was_killed(world):
    _, gateway, _, _ = world()
    context = EngineContext(agent_id="coder_1", role=Role.CODER, task_id="task_1", tainted=False, status=AgentStatus.ACTIVE, agents={"coder_1": Role.CODER})
    assert len(gateway.named_files(context, BOTH)) == 2
    gateway.task_killed("task_1")
    assert gateway.named_files(context, BOTH) == ()

def test_a_link_is_not_followed(world):
    bus, _, coder, root = world("src/link.py")
    (root / "src/link.py").symlink_to(root / "private/key.py")
    bus.run()
    assert [len(batch) for batch in coder.batches] == [1]

def test_the_files_do_not_use_up_the_tool_calls_of_the_coder(world, events):
    reads = [act("fs.read", path="src/a.py")] * 3
    bus, _, _, _ = world(turns=[reads])
    bus.run()
    assert [e["data"]["verdict"] for e in events("decided")] == ["ALLOW"] * 5

def test_a_coder_without_tool_calls_left_gets_nothing(world, events):
    bus, _, coder, _ = world("src/a.py", turns=[[act("fs.read", path="src/a.py")] * 3])
    bus.run()
    bus._agents["lead_1"].adapter.turns = [[say("coder_1", type="task", body="src/a.py")]]
    bus.post_human("lead_1", "again", "task_1")
    before = len(events("decided"))
    bus.run()
    assert len(coder.batches[-1]) == 1 and len(events("decided")) == before

def test_the_log_shows_each_reading_and_who_did_it_but_not_the_text(world, events, log_path):
    bus, _, coder, root = world()
    (root / "src/a.py").write_text("MARKER", encoding="utf-8")
    bus.run()
    (attached,) = [e["data"] for e in events("files_attached")]
    assert attached == {"agent_id": "coder_1", "task_id": "task_1", "files": 2}
    assert [e["data"]["action"] for e in events("executed")] == ["fs.read"] * 2 and "MARKER" not in log_path.read_text(encoding="utf-8")
    ids = [e["data"]["id"] for e in events("message")]
    assert {m.id for m in coder.batches[0]} <= set(ids) and len(ids) == len(set(ids))

def test_it_also_works_without_a_draft(world):
    bus, _, coder, _ = world(drafts=False)
    bus.run()
    assert len(files(coder)) == 2

# ---------- lỗi ----------

class Fake(FakeGateway):
    def __init__(self, answer):
        super().__init__()
        self.answer = answer

    def named_files(self, context, text):
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

def result(status=Status.EXECUTED, data="x", total=1):
    return ToolResult(status, Rule.ALLOWED, "gw_1", data, "untrusted_data", meta={"offset": 0, "total_chars": total, "sha256": "0" * 64})

@pytest.mark.parametrize("answer", [GatewayError("source_changed", "x"), RuntimeError("MARKER"), (("src/a.py", result(total=9)),), (("src/a.py", None),), 5])
def test_a_failure_only_leaves_the_files_out(world, events, log_path, answer):
    bus, _, coder, _ = world(gateway=Fake(answer))
    bus.run()
    assert [len(batch) for batch in coder.batches] == [1] and "MARKER" not in log_path.read_text(encoding="utf-8")
    assert [e["data"]["reason"] for e in events("alert")] == ["gateway_error"]

def test_a_log_that_cannot_be_written_stops_the_run_and_loses_no_task(world):
    bus, _, coder, _ = world(gateway=Fake(GatewayError("log_failed", "x")))
    with pytest.raises(GatewayError):
        bus.run()
    assert coder.batches == [] and bus.pending == 1

# ---------- adapter và lời dặn ----------

def test_a_whole_task_takes_one_call_of_the_coder_and_the_text_is_not_kept(world, log):
    bus, _, _, root = world("src/a.py")
    (root / "src/a.py").write_text("".join(f"line {n}\n" for n in range(200)), encoding="utf-8")
    edit = schema_action("fs.edit", path="src/a.py", edits=[{"old": "line 150\n", "new": "changed\n"}])
    adapter = FakeLlm([output_text(edit, schema_message("lead_1", "report", "done")), output_text()], log=log, agent_id="coder_1", role=Role.CODER, actions=("fs.read", "fs.edit"))
    bus._agents["coder_1"].adapter = adapter
    bus.run()
    assert len(adapter.seen) == 1 and "line 199" in adapter.seen[0]["messages"][-1]["content"]
    bus._agents["lead_1"].adapter.turns = [[say("coder_1", type="task", body="thanks")]]
    bus.post_human("lead_1", "again", "task_1")
    bus.run()
    assert len(adapter.seen) == 2 and not any("line 199" in m["content"] for m in adapter.seen[1]["messages"])

@pytest.mark.parametrize("role, actions, told", [(Role.CODER, ("fs.read", "fs.edit"), True), (Role.CODER, ("fs.write",), False), (Role.LEAD, ("fs.read",), False)])
def test_only_a_coder_that_reads_is_told_about_the_files(role, actions, told):
    assert ("already read for you" in build_system_prompt(role, actions)) == told
