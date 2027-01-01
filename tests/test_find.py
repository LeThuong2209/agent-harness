"""`net.fetch` chỉ gửi phần cần đọc của một trang dài (3.113): khóa `find`, qua policy, Gateway, Bus và lịch sử của adapter."""

import json
import pytest
from harness.bus import _result_body
from harness.fetch import fetch as real_fetch
from harness.gateway import Status, ToolResult
from harness.llm import build_system_prompt
from harness.pages import MAX_PAGE
from harness.policy_engine import ARG_SCHEMAS, Rule, Verdict
from harness.roles import Role
from harness.schema import MAX_BODY_CHARS
from test_bus_read import FixedGateway, run_bus
from test_console import pending_text
from test_fetch import reply, site
from test_gateway import clock, ctx, make, queue, ws
from test_net_fetch import digest, fetch, net, page
from test_policy_engine import VALID_ARGS, deny, expect, policy, run

SHA = "ab" * 32
SHORT = "needle " * 100
LONG = "Top\n" + "a line of text\n" * 800 + "Options\nneedle is here\n" + "b line of text\n" * 800
HEADINGS = ((0, 1), (LONG.index("Options"), 2))
PARTIAL = {"total_chars": 9000, "sha256": SHA, "excerpts": True}

# ---------- schema ----------

@pytest.mark.parametrize("value", [["a"], ["json.dumps", "skip keys"], ["a", "b", "c", "d", "e"], ["x" * 80], [" a "]])
def test_find_takes_a_few_short_texts(run, value):
    expect(run("net.fetch", {**VALID_ARGS["net.fetch"], "find": value}), Verdict.ALLOW, Rule.ALLOWED)

@pytest.mark.parametrize("value", [[], "a", None, 5, True, {"a": 1}, ("a",), [""], ["  "], ["\n"], ["a", 5], [None], ["x" * 81], ["a"] * 6, ["a\x00b"], [["a"]]])
def test_find_refuses_anything_else(run, value):
    deny(run("net.fetch", {**VALID_ARGS["net.fetch"], "find": value}), Rule.BAD_ARGS)

@pytest.mark.parametrize("action", sorted(set(ARG_SCHEMAS) - {"net.fetch", "fs.read", "fs.search"}))
def test_no_other_action_takes_find(run, action):
    deny(run(action, {**VALID_ARGS[action], "find": ["a"]}), Rule.BAD_ARGS)

# ---------- Gateway ----------

def test_a_long_page_gives_only_the_parts_with_the_words(net):
    gw, _ = net(page(LONG, headings=HEADINGS))
    result = gw.execute(ctx(), fetch(find=["needle"]))
    assert "needle is here" in result.data and "Options" in result.data and len(result.data) < MAX_PAGE + 2500
    assert result.meta == {"total_chars": len(LONG), "sha256": digest(LONG), "excerpts": True}
    assert (result.status, result.trust, result.taints) == (Status.EXECUTED, "untrusted_data", True)

def test_a_long_page_without_words_gives_contents_and_beginning(net):
    gw, _ = net(page(LONG, headings=HEADINGS))
    result = gw.execute(ctx(), fetch())
    assert result.meta["excerpts"] is True and f"{HEADINGS[1][0]} Options" in result.data
    assert "needle" not in result.data and len(result.data) < MAX_PAGE

@pytest.mark.parametrize("size, whole", [(MAX_PAGE, True), (MAX_PAGE + 1, False)])
def test_a_short_page_is_given_whole(net, size, whole):
    text = "x" * size
    for extra in ({}, {"find": ["zebra"]}):
        gw, _ = net(page(text))
        result = gw.execute(ctx(), fetch(**extra))
        assert (result.data == text) is whole and ("excerpts" in result.meta) is not whole

def test_an_offset_gives_one_piece_and_says_where_the_next_begins(net):
    gw, _ = net(page(LONG))
    result = gw.execute(ctx(), fetch(offset=10))
    assert result.data == LONG[10:10 + MAX_PAGE]
    assert result.meta == {"offset": 10, "total_chars": len(LONG), "sha256": digest(LONG), "next_offset": 10 + MAX_PAGE}

def test_the_last_piece_has_no_next_one(net):
    gw, _ = net(page(LONG))
    offset = len(LONG) - MAX_PAGE
    result = gw.execute(ctx(), fetch(offset=offset))
    assert result.data == LONG[offset:] and result.meta == {"offset": offset, "total_chars": len(LONG), "sha256": digest(LONG)}

def test_words_with_an_offset_are_searched_from_there(net):
    gw, _ = net(page(LONG, headings=HEADINGS))
    after = gw.execute(ctx(), fetch(find=["needle"], offset=LONG.index("needle") + 1))
    assert "None of these words" in after.data and after.meta["excerpts"] is True

@pytest.mark.parametrize("error, extra", [("changed", {"sha256": "0" * 64}), ("bad_offset", {"offset": len(LONG) + 1})])
def test_a_search_checks_the_page_like_any_other_reading(net, error, extra):
    gw, _ = net(page(LONG))
    result = gw.execute(ctx(), fetch(find=["needle"], **extra))
    assert (result.status, result.error, result.data, result.taints) == (Status.FAILED, error, None, True)

def test_the_words_never_reach_the_log(net, log_path):
    gw, _ = net(page(LONG))
    assert gw.execute(ctx(), fetch(find=["s3cr3t"])).status is Status.EXECUTED
    assert "s3cr3t" not in log_path.read_text(encoding="utf-8")

def test_an_approval_covers_only_the_words_that_were_shown(net, queue):
    gw, fetcher = net()
    asked = gw.execute(ctx(), fetch("example.com", find=["a"]))
    queue.approve(asked.action_id, "owner")
    assert gw.resume(asked.action_id, ctx(), fetch("example.com", find=["b"])).error == "not_approved"
    assert fetcher.calls == []

@pytest.mark.parametrize("type_, body, headings", [
    ("text/html", b"<h1>One</h1><p>a</p><h2>Two</h2>", ((0, 1), (6, 2))), ("text/markdown", b"# One\n## Two\n", ((0, 1), (6, 2))),
    ("text/plain", b"# One\n", ((0, 1),)), ("application/json", b'"\\n"\n# One\n', ()),
])
def test_a_fetched_page_knows_its_headings(site, type_, body, headings):
    site.serve(reply(body, type_))
    assert real_fetch("https://docs.python.org/3/", ("93.184.216.34",), authorize=lambda url: None).headings == headings

# ---------- Bus ----------

def body_of(data, meta):
    return json.loads(_result_body(ToolResult(Status.EXECUTED, Rule.ALLOWED, "gw_1", data=data, trust="untrusted_data", meta=meta)))

def test_the_agent_is_told_that_it_has_only_excerpts():
    body = body_of("some", PARTIAL)
    assert (body["excerpts"], body["total_chars"], body["sha256"], body["data"]) == (True, 9000, SHA, "some")
    assert "next_offset" not in body and "offset" not in body

def test_a_piece_tells_the_agent_where_to_go_on():
    body = body_of("abc", {"offset": 2, "total_chars": 50, "sha256": SHA, "next_offset": 5})
    assert (body["offset"], body["next_offset"], body["truncated"]) == (2, 5, False)

@pytest.mark.parametrize("meta", [PARTIAL, {"offset": 2, "total_chars": 50_000, "sha256": SHA, "next_offset": 2 + MAX_PAGE}])
def test_a_result_full_of_escapes_still_fits_one_message(meta):
    result = ToolResult(Status.EXECUTED, Rule.ALLOWED, "gw_1", data="\x01" * MAX_PAGE, trust="untrusted_data", meta=meta)
    text = _result_body(result)
    body = json.loads(text)
    assert len(text) <= MAX_BODY_CHARS and body["truncated"] is True
    if "offset" in meta:
        assert body["next_offset"] == 2 + len(body["data"])

def act(m, c):
    return [{"kind": "action", "action": "net.fetch", "args": {"url": "https://docs.python.org/"}}] if m.from_ == "human" else []

@pytest.mark.parametrize("data, meta", [
    ("abc", PARTIAL), ("", PARTIAL), ("abc", {"offset": 0, "total_chars": 9, "sha256": SHA, "next_offset": 3}),
])
def test_both_kinds_of_result_reach_the_agent(log, alerts, data, meta):
    result = ToolResult(Status.EXECUTED, Rule.ALLOWED, "gw_1", data=data, trust="untrusted_data", meta=meta)
    assert len(run_bus(log, FixedGateway(result), act).received) == 2
    assert alerts("gateway_error") == []

PIECE = {"offset": 0, "total_chars": 9, "sha256": SHA, "next_offset": 3}

@pytest.mark.parametrize("status, data, meta", [
    (Status.EXECUTED, "abc", {**PARTIAL, "excerpts": False}), (Status.EXECUTED, "abc", {**PARTIAL, "excerpts": 1}), (Status.EXECUTED, "abc", {**PARTIAL, "offset": 0}),
    (Status.EXECUTED, "abc", {**PARTIAL, "total_chars": -1}), (Status.EXECUTED, "abc", {**PARTIAL, "total_chars": True}), (Status.EXECUTED, "abc", {**PARTIAL, "sha256": "x"}),
    (Status.EXECUTED, None, PARTIAL), (Status.FAILED, "abc", PARTIAL), (Status.EXECUTED, "abc", {"total_chars": 3, "sha256": SHA}),
    (Status.EXECUTED, "abc", {**PIECE, "next_offset": 4}), (Status.EXECUTED, "abc", {**PIECE, "next_offset": None}), (Status.EXECUTED, "abc", {**PIECE, "total_chars": 3}),
    (Status.EXECUTED, "abc", {**PIECE, "total_chars": 2}), (Status.EXECUTED, "a", {**PIECE, "next_offset": True}), (Status.EXECUTED, "", {**PIECE, "next_offset": 0}),
])
def test_a_result_that_does_not_add_up_is_a_gateway_error(log, alerts, status, data, meta):
    result = ToolResult(status, Rule.ALLOWED, "gw_1", data=data, trust="untrusted_data", meta=meta)
    assert len(run_bus(log, FixedGateway(result), act).received) == 1
    assert [alert["code"] for alert in alerts("gateway_error")] == ["bad_result"]

# ---------- lời dặn ----------

PEERS = (("coder_1", Role.CODER), ("lead_1", Role.LEAD))

def prompt(actions=("net.fetch",), role=Role.DOC_READER):
    return build_system_prompt(role, actions, PEERS)

def test_the_reader_is_told_to_search_and_to_keep_the_report_short():
    text = prompt()
    assert '"find": ["' in text and "1500 characters" in text and "address of the page" in text

@pytest.mark.parametrize("role, actions", [(Role.DOC_READER, ("fs.read",)), (Role.CODER, ("fs.read", "fs.edit"))])
def test_who_has_no_network_is_told_nothing_about_it(role, actions):
    text = prompt(actions, role)
    assert "https" not in text and "1500 characters" not in text

@pytest.mark.parametrize("role", [Role.LEAD, Role.CODER])
def test_who_may_ask_a_reader_is_told_when_it_is_worth_it(role):
    asking = build_system_prompt(role, ("fs.read",), (("doc_1", Role.DOC_READER),))
    assert "doc_1 looks things up in documentation" in asking
    assert "looks things up" not in build_system_prompt(role, ("fs.read",), PEERS)

def test_the_reader_is_not_told_to_ask_itself():
    assert "looks things up" not in build_system_prompt(Role.DOC_READER, ("net.fetch",), (("doc_2", Role.DOC_READER),))

# 3.115: chạy thật, Lead tự trả lời từ trí nhớ mà nói là theo tài liệu chính thức.

@pytest.mark.parametrize("role", [Role.LEAD, Role.CODER])
def test_a_request_of_the_owner_to_look_something_up_always_goes_to_the_reader(role):
    asking = build_system_prompt(role, ("fs.read",), (("docs", Role.DOC_READER),))
    assert "When the project owner wants something looked up or checked in documentation, ask docs, even if you know the answer." in asking
    assert asking.index("even if you know the answer") < asking.index("Otherwise ask only when a fact")

@pytest.mark.parametrize("role", [Role.LEAD, Role.CODER])
def test_nothing_is_said_to_come_from_documentation_that_nobody_read(role):
    asking = build_system_prompt(role, ("fs.read",), (("docs", Role.DOC_READER),))
    assert "Never say that something comes from documentation, or name a page as its source, unless docs reported it in this task" in asking

@pytest.mark.parametrize("role, peers", [(Role.LEAD, PEERS), (Role.VERIFIER, (("docs", Role.DOC_READER),)), (Role.DOC_READER, (("docs", Role.DOC_READER),))])
def test_others_are_not_told_about_sources(role, peers):
    assert "name a page as its source" not in build_system_prompt(role, ("fs.read",), peers)

# ---------- duyệt ----------

def test_the_owner_sees_the_whole_url_and_all_words_before_approving():
    url = "https://example.com/" + "\U000e0001" * 2024 + "TAIL"
    text = pending_text("net.fetch", {"url": url, "offset": 10 ** 4299, "sha256": "b" * 64, "find": ["\U000e0001" * 79 + str(n) for n in range(5)]})
    assert "TAIL" in text and "...[+" not in text and text.count("\\U000e0001") == 2024 + 5 * 79
