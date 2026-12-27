"""`net.fetch` qua Gateway (4F-2), với hàm tải giả. Không test nào ra mạng."""

import hashlib
import threading
import pytest
import harness.gateway as gateway_module
from harness.fetch import FetchError, Page
from harness.fetch import fetch as real_fetch
from harness.gateway import GatewayError, Status
from harness.normalize import NormalizeError
from harness.policy import parse_policy
from harness.policy_engine import Rule
from harness.schema import AgentAction
from test_fetch import moved, site
from test_gateway import PUBLIC, FlakyLog, clock, ctx, kinds, make, policy_data, queue, ws

EXACT = "docs.python.org"
WILD = "foo.readthedocs.io"
OTHER = "pypi.org"
UNKNOWN = "example.com"
RAW_HASH = "b" * 64
MARKER = "s3cr3t-marker"
CLOSED = {"action_id", "agent_id", "task_id", "action", "host", "http_status", "redirects", "address"}

class Fetcher:
    """Hàm tải giả: ghi lại lời gọi, rồi trả trang, ném lỗi, hoặc chạy hàm `(authorize, cancel)`."""
    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, url, addresses, *, authorize, cancel):
        self.calls.append((url, tuple(addresses), cancel))
        answer = self.answers.pop(0) if self.answers else page()
        if callable(answer):
            answer = answer(authorize, cancel)
        if isinstance(answer, BaseException):
            raise answer
        return answer

    @property
    def urls(self):
        return [url for url, _, _ in self.calls]

class Dns:
    def __init__(self, **answers):
        self.answers = answers
        self.calls = []

    def __call__(self, host):
        self.calls.append(host)
        return self.answers.get(host.replace(".", "_"), [PUBLIC])

def page(text="hello", **over):
    fields = dict(host=EXACT, status=200, redirects=0, address=PUBLIC, length=1234, sha256=RAW_HASH)
    fields.update(over)
    return Page(text=text, **fields)

def url(host=EXACT, path="/3/"):
    return f"https://{host}{path}"

def fetch(host=EXACT, path="/3/", **extra):
    return AgentAction(action="net.fetch", args={"url": url(host, path), **extra})

def net_policy(approval=(), **kwargs):
    data = policy_data(approval=approval, **kwargs)
    data["roles"]["coder"]["net_domains"] = [EXACT, OTHER, "*.readthedocs.io"]
    return parse_policy(data)

def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def hops(*urls):
    """Chuỗi redirect: `authorize` phải cho phép từng địa chỉ, không thì `redirect_refused`; ghi lại câu trả lời."""
    answers = []
    def run(authorize, cancel):
        for index, target in enumerate(urls):
            answers.append(authorize(target))
            if not answers[-1]:
                return FetchError("redirect_refused", status=302, redirects=index, address=PUBLIC, connected=True)
        return page(redirects=len(urls))
    run.answers = answers
    return run

@pytest.fixture
def net(make, queue):
    """Gateway có hàm tải giả, dùng chung hàng đợi `queue`."""
    def build(*answers, policy=None, **kwargs):
        fetcher = Fetcher(*answers)
        gw = make(policy=net_policy() if policy is None else policy, queue=queue, fetcher=fetcher, **kwargs)
        return gw, fetcher
    return build

# ---------- bật và cấu hình ----------

def test_without_a_fetcher_it_stays_a_stub(make, events):
    result = make(policy=net_policy()).execute(ctx(), fetch(offset=0))
    assert result.status is Status.STUBBED
    assert kinds(events) == ["decided", "stubbed"]

# Tên miền con chở được dữ liệu ra ngoài qua chính truy vấn DNS: stub thì không được hỏi.

@pytest.mark.parametrize("host", [EXACT, WILD])
def test_without_a_fetcher_no_name_is_looked_up(make, host):
    dns = Dns()
    assert make(policy=net_policy(), resolver=dns).execute(ctx(), fetch(host)).status is Status.STUBBED
    assert dns.calls == []

def test_without_a_fetcher_an_approved_host_is_not_looked_up(make, queue):
    dns = Dns()
    gw = make(policy=net_policy(), queue=queue, resolver=dns)
    result = gw.execute(ctx(), fetch(UNKNOWN))
    assert (result.status, result.rule) == (Status.PENDING, Rule.UNKNOWN_DOMAIN)
    queue.approve(result.action_id, "owner")
    assert gw.resume(result.action_id, ctx(), fetch(UNKNOWN)).status is Status.STUBBED
    assert dns.calls == []

@pytest.mark.parametrize("value", [True, "fetch", 5, object()])
def test_a_fetcher_must_be_callable(make, value):
    with pytest.raises(GatewayError) as caught:
        make(fetcher=value)
    assert caught.value.code == "bad_config"

def test_a_fetcher_changes_no_other_stub(net):
    gw, fetcher = net()
    assert gw.execute(ctx(), AgentAction("shell.run", {"command": ["pytest", "-q"]})).status is Status.STUBBED
    assert fetcher.calls == []

# ---------- trang tải được ----------

def test_a_page_is_returned_as_untrusted_data_and_taints(net):
    gw, fetcher = net(page("hello"))
    result = gw.execute(ctx(), fetch())
    assert (result.status, result.rule, result.data, result.trust, result.taints) == (Status.EXECUTED, Rule.ALLOWED, "hello", "untrusted_data", True)
    assert result.meta == {"offset": 0, "total_chars": 5, "sha256": digest("hello")}

def test_the_fetcher_gets_the_url_and_the_checked_addresses(net):
    dns = Dns(docs_python_org=[PUBLIC, "93.184.216.35"])
    gw, fetcher = net(resolver=dns)
    gw.execute(ctx(), fetch(path="/3/?q=1"))
    [(target, addresses, cancel)] = fetcher.calls
    assert (target, addresses) == (url(path="/3/?q=1"), (PUBLIC, "93.184.216.35"))
    assert isinstance(cancel, threading.Event)
    assert dns.calls == [EXACT]

def test_the_log_says_where_and_how_much_but_not_what(net, events, log_path):
    gw, _ = net(page(MARKER, host=OTHER, redirects=1))
    result = gw.execute(ctx(), fetch(path=f"/{MARKER}?{MARKER}"))
    assert result.data == MARKER
    assert kinds(events) == ["decided", "executed"]
    data = events("executed")[0]["data"]
    assert set(data) == CLOSED | {"length", "sha256"}
    assert (data["host"], data["http_status"], data["redirects"], data["address"]) == (OTHER, 200, 1, PUBLIC)
    assert (data["length"], data["sha256"]) == (1234, RAW_HASH)
    assert MARKER not in log_path.read_text(encoding="utf-8")

# ---------- đọc nối ----------

def test_an_offset_returns_the_rest_of_the_page(net):
    gw, _ = net(page("tiếng Việt"))
    result = gw.execute(ctx(), fetch(offset=6, sha256=digest("tiếng Việt")))
    assert result.data == "Việt"
    assert result.meta == {"offset": 6, "total_chars": 10, "sha256": digest("tiếng Việt")}

def test_an_offset_at_the_end_is_empty(net):
    gw, _ = net(page("abc"))
    assert gw.execute(ctx(), fetch(offset=3)).data == ""

def test_the_same_text_from_different_bytes_has_not_changed(net):
    gw, _ = net(page("abc", sha256="c" * 64, length=99))
    assert gw.execute(ctx(), fetch(offset=1, sha256=digest("abc"))).data == "bc"

@pytest.mark.parametrize("error, extra", [
    ("changed", {"sha256": "0" * 64}), ("changed", {"offset": 99, "sha256": "0" * 64}), ("changed", {"sha256": RAW_HASH}),
    ("bad_offset", {"offset": 4}), ("bad_offset", {"offset": 4, "sha256": digest("abc")}),
])
def test_a_part_that_cannot_be_given_fails_but_still_taints(net, events, error, extra):
    gw, _ = net(page("abc"))
    result = gw.execute(ctx(), fetch(**extra))
    assert (result.status, result.error, result.data, result.meta, result.taints) == (Status.FAILED, error, None, None, True)
    data = events("failed")[0]["data"]
    assert (data["error"], data["host"], data["http_status"], data["address"]) == (error, EXACT, 200, PUBLIC)

# ---------- lỗi ----------

@pytest.mark.parametrize("code", ["timeout", "tls_failed", "too_large", "bad_response", "http_status", "bad_content_type", "bad_encoding", "too_many_redirects", "cancelled", "connect_failed"])
def test_a_failure_after_connecting_taints(net, events, alerts, code):
    gw, _ = net(FetchError(code, status=404, redirects=1, address=PUBLIC, connected=True))
    result = gw.execute(ctx(), fetch())
    assert (result.status, result.rule, result.error, result.data, result.taints) == (Status.FAILED, Rule.ALLOWED, code, None, True)
    data = events("failed")[0]["data"]
    assert set(data) == CLOSED | {"error", "redirect_rule"}
    assert (data["error"], data["host"], data["http_status"], data["redirects"], data["address"], data["redirect_rule"]) == (code, EXACT, 404, 1, PUBLIC, None)
    assert alerts() == []

@pytest.mark.parametrize("code", ["connect_failed", "timeout", "cancelled"])
def test_a_failure_before_connecting_does_not_taint(net, events, code):
    gw, _ = net(FetchError(code))
    result = gw.execute(ctx(), fetch())
    assert (result.status, result.error, result.taints) == (Status.FAILED, code, False)
    data = events("failed")[0]["data"]
    assert (data["host"], data["http_status"], data["redirects"], data["address"]) == (EXACT, None, 0, None)

def test_a_url_the_fetcher_cannot_encode_is_a_bad_url(net):
    gw, _ = net(NormalizeError("bad_url", MARKER))
    result = gw.execute(ctx(), fetch())
    assert (result.status, result.error, result.taints) == (Status.FAILED, "bad_url", False)

@pytest.mark.parametrize("answer", [RuntimeError(MARKER), OSError(MARKER), ValueError(MARKER), "a page", {"text": "x"}])
def test_an_unexpected_failure_is_contained_and_taints(net, events, alerts, log_path, answer):
    gw, _ = net(answer)
    result = gw.execute(ctx(), fetch())
    assert (result.status, result.error, result.data, result.taints) == (Status.FAILED, "fetch_error", None, True)
    assert events("failed")[0]["data"]["error"] == "fetch_error"
    assert [a["reason"] for a in alerts()] == ["fetch_error"]
    assert MARKER not in log_path.read_text(encoding="utf-8")
    assert gw.execute(ctx(), fetch()).status is Status.EXECUTED

@pytest.mark.parametrize("answer, type_, code", [
    (page(), "executed", "effect_unlogged"),
    (FetchError("timeout", address=PUBLIC, connected=True), "failed", "effect_unlogged"),
    (RuntimeError(), "failed", "effect_unlogged"),
    (FetchError("connect_failed"), "failed", "log_failed"),
])
def test_a_closing_event_that_cannot_be_logged_stops_the_gateway(make, log, answer, type_, code):
    flaky = FlakyLog(log)
    flaky.fail_types.add(type_)
    gw = make(policy=net_policy(), audit=flaky, fetcher=Fetcher(answer))
    with pytest.raises(GatewayError) as caught:
        gw.execute(ctx(), fetch())
    assert caught.value.code == code and gw.halted

def test_nothing_is_fetched_when_the_decision_cannot_be_logged(make, log):
    flaky = FlakyLog(log)
    flaky.fail_types.add("decided")
    fetcher = Fetcher()
    with pytest.raises(GatewayError):
        make(policy=net_policy(), audit=flaky, fetcher=fetcher).execute(ctx(), fetch())
    assert fetcher.calls == []

# ---------- duyệt ----------

@pytest.mark.parametrize("host, context, rule", [
    (UNKNOWN, {}, "unknown_domain"), (UNKNOWN, {"tainted": True}, "unknown_domain"), (WILD, {"tainted": True}, "tainted_fetch"),
])
def test_a_host_that_needs_the_owner_is_not_touched_before_approval(net, queue, host, context, rule):
    dns = Dns()
    gw, fetcher = net(resolver=dns)
    result = gw.execute(ctx(**context), fetch(host))
    assert (result.status, result.rule) == (Status.PENDING, Rule(rule))
    assert fetcher.calls == [] and dns.calls == []
    queue.approve(result.action_id, "owner")
    done = gw.resume(result.action_id, ctx(**context), fetch(host))
    assert (done.status, done.data, done.taints) == (Status.EXECUTED, "hello", True)
    assert fetcher.urls == [url(host)] and dns.calls == [host]

def test_a_denied_fetch_never_runs(net, queue):
    gw, fetcher = net()
    result = gw.execute(ctx(), fetch(UNKNOWN))
    queue.deny(result.action_id, "owner")
    assert gw.resume(result.action_id, ctx(), fetch(UNKNOWN)).error == "not_approved"
    assert fetcher.calls == []

def test_an_approval_covers_one_part_only(net, queue):
    gw, fetcher = net()
    result = gw.execute(ctx(), fetch(UNKNOWN))
    queue.approve(result.action_id, "owner")
    assert gw.resume(result.action_id, ctx(), fetch(UNKNOWN, offset=1)).error == "not_approved"
    assert fetcher.calls == []

@pytest.mark.parametrize("host, context", [(WILD, {}), (EXACT, {"tainted": True})])
def test_an_allowed_host_runs_directly(net, host, context):
    gw, fetcher = net()
    assert gw.execute(ctx(**context), fetch(host)).status is Status.EXECUTED
    assert fetcher.urls == [url(host)]

# ---------- redirect ----------

def test_a_redirect_to_an_allowed_host_gets_its_own_checked_addresses(net, events):
    dns = Dns(pypi_org=["93.184.216.99"])
    run = hops(url(OTHER), url(EXACT))
    gw, _ = net(run, resolver=dns)
    result = gw.execute(ctx(), fetch())
    assert result.status is Status.EXECUTED
    assert run.answers == [("93.184.216.99",), (PUBLIC,)]
    assert dns.calls == [EXACT, OTHER, EXACT]
    assert kinds(events) == ["decided", "executed"]

@pytest.mark.parametrize("target, rule", [
    (url(UNKNOWN), "unknown_domain"), (f"http://{EXACT}/", "bad_input"), ("https://127.0.0.1/", "bad_input"), ("https://" + "a" * 3000 + ".org/", "bad_args"),
])
def test_a_redirect_the_policy_does_not_allow_is_refused_without_dns(net, events, alerts, target, rule):
    dns = Dns()
    run = hops(target)
    gw, _ = net(run, resolver=dns)
    result = gw.execute(ctx(), fetch())
    assert (result.status, result.error, result.taints) == (Status.FAILED, "redirect_refused", True)
    assert not run.answers[0] and dns.calls == [EXACT]
    data = events("failed")[0]["data"]
    assert (data["redirect_rule"], data["host"], data["http_status"], data["address"]) == (rule, EXACT, 302, PUBLIC)
    assert alerts() == []

def test_the_host_of_a_refused_redirect_is_not_logged(net, log_path, queue):
    gw, _ = net(hops(url(f"{MARKER}.example.com")))
    assert gw.execute(ctx(), fetch()).error == "redirect_refused"
    assert MARKER not in log_path.read_text(encoding="utf-8")
    assert queue.pending() == []

def test_a_failure_after_a_redirect_names_the_host_that_was_reached(net, events):
    def run(authorize, cancel):
        authorize(url(OTHER))
        return FetchError("timeout", redirects=1, address=PUBLIC, connected=True)
    gw, _ = net(run)
    gw.execute(ctx(), fetch())
    assert events("failed")[0]["data"]["host"] == OTHER

def test_the_log_never_pairs_a_host_with_the_address_of_another(make, queue, events, site):
    site.serve(moved(url(OTHER)))
    site.refuse(ConnectionRefusedError())
    gw = make(policy=net_policy(), queue=queue, fetcher=real_fetch, resolver=Dns(pypi_org=["93.184.216.35"]))
    result = gw.execute(ctx(), fetch())
    assert (result.error, result.taints) == ("connect_failed", True)
    data = events("failed")[0]["data"]
    assert (data["host"], data["address"], data["redirects"]) == (OTHER, None, 1)

def test_a_redirect_to_an_internal_address_is_refused_with_an_alert(net, events, alerts):
    run = hops(url(OTHER))
    gw, _ = net(run, resolver=Dns(pypi_org=["10.0.0.1"]))
    assert gw.execute(ctx(), fetch()).error == "redirect_refused"
    assert not run.answers[0]
    assert events("failed")[0]["data"]["redirect_rule"] == "internal_address"
    assert [a["reason"] for a in alerts()] == ["internal_address"]

def approved(gw, queue, action, **context):
    result = gw.execute(ctx(**context), action)
    assert result.status is Status.PENDING
    queue.approve(result.action_id, "owner")
    return gw.resume(result.action_id, ctx(**context), action)

def test_an_approval_follows_redirects_on_the_same_host(net, queue):
    run = hops(url(UNKNOWN, "/new"), url(EXACT), url(UNKNOWN, "/back"))
    gw, _ = net(run)
    assert approved(gw, queue, fetch(UNKNOWN)).status is Status.EXECUTED
    assert run.answers == [(PUBLIC,)] * 3

def test_an_approval_does_not_cover_another_unknown_host(net, queue, events):
    dns = Dns()
    gw, _ = net(hops(url("example.org")), resolver=dns)
    assert approved(gw, queue, fetch(UNKNOWN)).error == "redirect_refused"
    assert events("failed")[0]["data"]["redirect_rule"] == "unknown_domain"
    assert dns.calls == [UNKNOWN]

def test_when_every_fetch_needs_approval_a_redirect_to_another_host_is_refused(net, queue, events):
    gw, _ = net(hops(url(EXACT, "/new"), url(OTHER)), policy=net_policy(approval=("net.fetch",)))
    assert approved(gw, queue, fetch()).error == "redirect_refused"
    data = events("failed")[0]["data"]
    assert (data["redirect_rule"], data["redirects"]) == ("needs_approval", 1)

def test_an_untainted_wildcard_host_may_redirect_to_itself(net):
    gw, _ = net(hops(url(WILD, "/en/latest/")))
    assert gw.execute(ctx(), fetch(WILD)).status is Status.EXECUTED

def test_a_tainted_task_may_not_be_redirected_to_a_new_wildcard_host(net, queue, events):
    gw, _ = net(hops(url(WILD, "/en/"), url("bar.readthedocs.io")))
    assert approved(gw, queue, fetch(WILD), tainted=True).error == "redirect_refused"
    data = events("failed")[0]["data"]
    assert (data["redirect_rule"], data["redirects"]) == ("tainted_fetch", 1)

def test_an_exact_host_in_a_tainted_task_may_not_redirect_to_a_wildcard_host(net, events):
    gw, _ = net(hops(url(WILD)))
    assert gw.execute(ctx(tainted=True), fetch()).error == "redirect_refused"
    assert events("failed")[0]["data"]["redirect_rule"] == "tainted_fetch"

def test_redirects_do_not_use_up_the_tool_budget(net):
    gw, _ = net(hops(url(OTHER), url(EXACT)), policy=net_policy(max_calls=2))
    assert gw.execute(ctx(), fetch()).status is Status.EXECUTED
    assert gw.execute(ctx(), fetch()).status is Status.EXECUTED
    assert gw.execute(ctx(), fetch()).status is Status.PAUSED

def test_the_last_call_of_the_budget_may_still_redirect(net):
    gw, _ = net(hops(url(OTHER)), policy=net_policy(max_calls=1))
    assert gw.execute(ctx(), fetch()).status is Status.EXECUTED

@pytest.mark.parametrize("broken, reason", [(RuntimeError(MARKER), "decide_error"), ("not a decision", "unknown_verdict")])
def test_a_redirect_that_cannot_be_decided_is_refused(net, events, alerts, monkeypatch, broken, reason):
    real = gateway_module.decide
    def decide(policy, root, context, action, *args, **kwargs):
        if OTHER not in action.args["url"]:
            return real(policy, root, context, action, *args, **kwargs)
        if isinstance(broken, Exception):
            raise broken
        return broken
    monkeypatch.setattr(gateway_module, "decide", decide)
    gw, _ = net(hops(url(OTHER)))
    assert gw.execute(ctx(), fetch()).error == "redirect_refused"
    assert events("failed")[0]["data"]["redirect_rule"] is None
    assert [a["reason"] for a in alerts()] == [reason]

# ---------- hủy ----------

def test_the_turn_cancel_event_reaches_the_fetcher(net):
    cancel = threading.Event()
    gw, fetcher = net()
    gw.execute(ctx(), fetch(), cancel=cancel)
    assert fetcher.calls[0][2] is cancel

def test_a_turn_cancelled_beforehand_fetches_nothing(net, events):
    cancel = threading.Event()
    cancel.set()
    gw, fetcher = net()
    result = gw.execute(ctx(), fetch(), cancel=cancel)
    assert (result.status, result.error, result.taints) == (Status.FAILED, "cancelled", False)
    assert fetcher.calls == [] and events("failed")[0]["data"]["host"] == EXACT

def test_a_cancel_also_reaches_an_approved_fetch(net, queue):
    cancel = threading.Event()
    gw, fetcher = net()
    result = gw.execute(ctx(), fetch(UNKNOWN))
    queue.approve(result.action_id, "owner")
    gw.resume(result.action_id, ctx(), fetch(UNKNOWN), cancel=cancel)
    assert fetcher.calls[0][2] is cancel

def test_cancel_task_signals_only_the_running_fetch(net):
    seen = []
    def run(authorize, cancel):
        seen.append((gw.cancel_task("task_2"), cancel.is_set(), gw.cancel_task("task_1"), cancel.is_set()))
        return page()
    gw, _ = net(run, RuntimeError())
    gw.execute(ctx(), fetch())
    assert seen == [(False, False, True, True)]
    assert gw.cancel_task("task_1") is False
    gw.execute(ctx(), fetch())
    assert gw.cancel_task("task_1") is False
