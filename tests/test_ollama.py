import http.client
import json
import socket
import threading
import time
import pytest
from fakes import FakeOllama, output_text, schema_action, schema_message
from harness.adapter import AgentContext
from harness.llm import MAX_OUTPUT, OUTPUT_SCHEMA, AdapterError, build_system_prompt, render_message
from harness.ollama import OllamaAdapter
from harness.roles import Role
from harness.schema import Message, MessageType, TrustLevel

MARKER = "SECRET-MARKER-123"
ACTIONS = ("fs.read", "fs.write", "msg.send")

def message(body="hello", id_="msg_001"):
    return Message(id=id_, from_="human", to="coder_1", type=MessageType.TASK, trust=TrustLevel.HUMAN,
                   body=body, refs=(), task_id="task_1", hop=0)

def ctx():
    return AgentContext(agent_id="coder_1", role=Role.CODER, task_id="task_1", tainted=False)

def code_of(function, *args, **kwargs):
    with pytest.raises(AdapterError) as info:
        function(*args, **kwargs)
    return info.value.code

@pytest.fixture
def make(log, fake_ollama):
    def build(**kwargs):
        options = {"agent_id": "coder_1", "role": Role.CODER, "model": "qwen2.5:7b", "actions": ACTIONS,
                   "log": log, "port": fake_ollama.port}
        options.update(kwargs)
        return OllamaAdapter(**options)
    return build

# ---------- yêu cầu gửi đi ----------

def test_the_adapter_reports_its_kind(make):
    assert make().describe()["kind"] == "ollama"

def test_the_request_is_a_non_streaming_chat_with_the_output_schema(make, fake_ollama):
    msg = message("do it")
    make().receive(msg, ctx())
    (request,) = fake_ollama.chats()
    body = request["json"]
    assert request["method"] == "POST"
    assert body["model"] == "qwen2.5:7b"
    assert body["stream"] is False
    assert body["format"] == OUTPUT_SCHEMA
    assert body["options"] == {"temperature": 0}
    assert body["messages"] == [
        {"role": "system", "content": build_system_prompt(Role.CODER, ACTIONS)},
        {"role": "user", "content": render_message(msg, ctx())},
    ]

def test_the_request_is_json(make, fake_ollama):
    make().receive(message(), ctx())
    assert fake_ollama.chats()[0]["headers"]["Content-Type"] == "application/json"

def test_the_outputs_are_returned_parsed(make, fake_ollama):
    fake_ollama.queue(output_text(schema_action("fs.write", path="a.txt", content="x"), schema_message("lead_1", "report", "done")))
    assert make().receive(message(), ctx()) == [
        {"kind": "action", "action": "fs.write", "args": {"path": "a.txt", "content": "x"}},
        {"kind": "message", "to": "lead_1", "type": "report", "body": "done"},
    ]

def test_the_second_request_carries_the_first_exchange(make, fake_ollama):
    reply = output_text(schema_message("lead_1"))
    fake_ollama.queue(reply)
    adapter = make()
    adapter.receive(message("one"), ctx())
    adapter.receive(message("two", id_="msg_002"), ctx())
    second = fake_ollama.chats()[1]["json"]["messages"]
    assert [m["role"] for m in second] == ["system", "user", "assistant", "user"]
    assert second[2]["content"] == reply

def test_a_model_change_reaches_the_next_request(make, fake_ollama):
    adapter = make()
    adapter.set_model("qwen2.5:3b")
    adapter.receive(message(), ctx())
    assert fake_ollama.chats()[0]["json"]["model"] == "qwen2.5:3b"

def test_the_call_does_not_go_through_a_proxy(make, monkeypatch):
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    assert make().receive(message(), ctx()) == []

def test_the_call_is_logged_with_the_model(make, events):
    make().receive(message(), ctx())
    (data,) = [e["data"] for e in events("adapter_call")]
    assert (data["kind"], data["model"], data["effort"], data["ok"]) == ("ollama", "qwen2.5:7b", None, True)

# ---------- không có mức suy luận ----------

def test_an_effort_is_refused_at_construction(make):
    assert code_of(make, effort="low") == "bad_effort"

def test_an_effort_is_refused_when_changing_the_model(make):
    assert code_of(make().set_model, "qwen2.5:3b", "low") == "bad_effort"

# ---------- cổng ----------

@pytest.mark.parametrize("port", [0, -1, 65536, "11434", True, None])
def test_a_bad_port_is_refused(make, port):
    assert code_of(make, port=port) == "bad_config"

def test_the_default_port_is_the_ollama_port(log):
    adapter = OllamaAdapter(agent_id="coder_1", role=Role.CODER, model="m", actions=ACTIONS, log=log)
    assert adapter.port == 11434

# ---------- lỗi ----------

def test_a_server_that_is_down_is_unavailable(make, fake_ollama):
    adapter = make()
    fake_ollama.close()
    assert code_of(adapter.receive, message(), ctx()) == "unavailable"

def test_a_slow_server_times_out(make, fake_ollama):
    fake_ollama.queue(delay=3)
    adapter = make(timeout=1)
    started = time.monotonic()
    assert code_of(adapter.receive, message(), ctx()) == "timeout"
    assert time.monotonic() - started < 3

def test_an_unknown_model_is_rejected(make, fake_ollama):
    fake_ollama.queue(status=404, raw='{"error": "model not found"}')
    assert code_of(make().receive, message(), ctx()) == "model_rejected"

def test_a_server_error_is_unavailable(make, fake_ollama):
    fake_ollama.queue(status=500, raw="boom")
    assert code_of(make().receive, message(), ctx()) == "unavailable"

BAD_RESPONSES = {
    "not json": "not json",
    "no message": '{"done": true}',
    "message not an object": '{"message": 5}',
    "content missing": '{"message": {"role": "assistant"}}',
    "content not text": '{"message": {"content": 5}}',
    "content not the output format": '{"message": {"content": "just words"}}',
    "empty body": "",
}

@pytest.mark.parametrize("name", sorted(BAD_RESPONSES))
def test_a_malformed_response_is_bad_output(make, fake_ollama, name):
    fake_ollama.queue(raw=BAD_RESPONSES[name])
    assert code_of(make().receive, message(), ctx()) == "bad_output"

def test_an_oversized_response_is_bad_output(make, fake_ollama):
    fake_ollama.queue(raw="x" * (MAX_OUTPUT + 100_000))
    assert code_of(make().receive, message(), ctx()) == "bad_output"

def test_a_redirect_is_not_followed(make, fake_ollama):
    other = FakeOllama()
    try:
        fake_ollama.queue(status=302, headers={"Location": f"http://127.0.0.1:{other.port}/api/chat"})
        assert code_of(make().receive, message(), ctx()) == "unavailable"
        assert other.requests == []
    finally:
        other.close()

@pytest.mark.parametrize("status, raw", [(500, MARKER), (404, MARKER), (200, MARKER)])
def test_errors_do_not_echo_the_response(make, fake_ollama, status, raw):
    fake_ollama.queue(status=status, raw=raw)
    with pytest.raises(AdapterError) as info:
        make().receive(message(), ctx())
    assert MARKER not in str(info.value)

def test_a_failed_call_is_logged_with_its_code(make, fake_ollama, events):
    fake_ollama.queue(status=500, raw="boom")
    with pytest.raises(AdapterError):
        make().receive(message(), ctx())
    (data,) = [e["data"] for e in events("adapter_call")]
    assert (data["ok"], data["error_code"]) == (False, "unavailable")
    assert data["input_tokens"] is data["output_tokens"] is None

# ---------- danh sách model ----------

def test_available_models_come_from_the_server_sorted(make, fake_ollama):
    names = [f"m{i}:{i}" for i in (7, 3, 9, 1, 5, 8, 2, 6, 4)]
    fake_ollama.tags = names
    assert make().available_models() == sorted(names)
    assert [r["path"] for r in fake_ollama.requests] == ["/api/tags"]
    assert fake_ollama.requests[0]["method"] == "GET"

def test_available_models_is_empty_when_the_server_is_down(make, fake_ollama):
    adapter = make()
    fake_ollama.close()
    assert adapter.available_models() == []

def test_available_models_survives_a_malformed_answer(make, fake_ollama):
    fake_ollama.tags = [5, None]
    assert make().available_models() == []

# ---------- hủy lần gọi (7b-4) ----------

def test_a_cancel_stops_a_running_call(make, fake_ollama):
    fake_ollama.queue(delay=10)
    adapter = make(timeout=30)
    timer = threading.Timer(0.5, adapter.cancel)
    timer.start()
    started = time.monotonic()
    try:
        assert code_of(adapter.receive, message(), ctx()) == "cancelled"
    finally:
        timer.cancel()
    assert time.monotonic() - started < 5

def test_a_cancel_really_closes_the_connection_to_the_server(make, fake_ollama):
    fake_ollama.queue(delay=10)
    adapter = make(timeout=30)
    timer = threading.Timer(0.5, adapter.cancel)
    timer.start()
    try:
        code_of(adapter.receive, message(), ctx())
    finally:
        timer.cancel()
    assert fake_ollama.client_closed.wait(5)

def test_a_cancelled_adapter_sends_no_request(make, fake_ollama):
    adapter = make()
    adapter.cancel()
    assert code_of(adapter.receive, message(), ctx()) == "cancelled"
    assert fake_ollama.chats() == []

def test_a_cancel_while_running_is_logged_as_cancelled(make, fake_ollama, events):
    fake_ollama.queue(delay=10)
    adapter = make(timeout=30)
    timer = threading.Timer(0.5, adapter.cancel)
    timer.start()
    try:
        code_of(adapter.receive, message(), ctx())
    finally:
        timer.cancel()
    (data,) = [e["data"] for e in events("adapter_call")]
    assert (data["called"], data["ok"], data["error_code"]) == (True, False, "cancelled")

def test_a_timeout_without_a_cancel_is_still_a_timeout(make, fake_ollama):
    fake_ollama.queue(delay=3)
    assert code_of(make(timeout=1).receive, message(), ctx()) == "timeout"

def test_a_server_that_is_down_is_unavailable_not_cancelled(make, fake_ollama):
    adapter = make()
    fake_ollama.close()
    assert code_of(adapter.receive, message(), ctx()) == "unavailable"

def test_cancelling_just_before_the_request_sends_nothing(make, fake_ollama):
    adapter = make()
    adapter.cancel()
    with pytest.raises(AdapterError) as info:
        adapter._complete("system", [], "m", None, 5)
    assert info.value.code == "cancelled"
    assert fake_ollama.chats() == []

def test_an_answer_that_arrives_after_a_cancel_is_dropped(make, fake_ollama):
    fake_ollama.queue(delay=1.5)
    adapter = make(timeout=30)
    timer = threading.Timer(0.5, adapter.cancel_event.set)
    timer.start()
    try:
        assert code_of(adapter.receive, message(), ctx()) == "cancelled"
    finally:
        timer.cancel()

@pytest.mark.parametrize("queued", [{}, {"status": 500, "raw": "boom"}, {"delay": 3}])
def test_the_connection_is_closed_after_every_call(make, fake_ollama, monkeypatch, queued):
    made = []
    original = http.client.HTTPConnection.__init__

    def spy(self, *args, **kwargs):
        made.append(self)
        original(self, *args, **kwargs)

    monkeypatch.setattr(http.client.HTTPConnection, "__init__", spy)
    fake_ollama.queue(**queued)
    try:
        make(timeout=1).receive(message(), ctx())
    except AdapterError:
        pass
    assert len(made) == 1 and made[0].sock is None

@pytest.mark.parametrize("call", ["chat", "tags"])
def test_only_the_loopback_address_is_ever_connected_to(make, fake_ollama, monkeypatch, call):
    addresses = []
    original = socket.create_connection

    def spy(address, *args, **kwargs):
        addresses.append(address)
        return original(address, *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", spy)
    adapter = make()
    if call == "chat":
        adapter.receive(message(), ctx())
    else:
        adapter.available_models()
    assert addresses == [("127.0.0.1", fake_ollama.port)]

def test_available_models_ignores_an_error_answer_even_with_valid_json(make, fake_ollama):
    fake_ollama.tags_status = 500
    assert make().available_models() == []

# ---------- #11: token trong adapter_call ----------

def queue_token_response(server, content, **counts):
    reply = {"message": {"content": content, "prompt_eval_count": 88, "eval_count": 99}, "done": True, **counts}
    server.queue(raw=json.dumps(reply))

@pytest.mark.parametrize("counts, expected", [
    ({"prompt_eval_count": 36, "eval_count": 2}, (36, 2)),
    ({"prompt_eval_count": 0, "eval_count": 0}, (0, 0)),
    ({"prompt_eval_count": 11}, (11, None)),
    ({"eval_count": 4}, (None, 4)),
    ({}, (None, None)),
])
def test_token_counts_come_only_from_top_level(make, fake_ollama, events, counts, expected):
    text = output_text(schema_message("lead_1", "report", "done"))
    queue_token_response(fake_ollama, text, **counts)
    assert make().receive(message(), ctx())[0]["body"] == "done"
    entry, = events("adapter_call")
    data = entry["data"]
    assert (data["input_tokens"], data["output_tokens"]) == expected
    assert all(v is None or type(v) is int for v in (data["input_tokens"], data["output_tokens"]))

@pytest.mark.parametrize("field", ["prompt_eval_count", "eval_count"])
@pytest.mark.parametrize("bad", [-1, True, 1.5, "7", MARKER])
def test_invalid_token_count_does_not_hide_the_other_count(make, fake_ollama, events, field, bad):
    counts = {"prompt_eval_count": 37, "eval_count": 5, field: bad}
    queue_token_response(fake_ollama, output_text(), **counts)
    assert make().receive(message(), ctx()) == []
    entry, = events("adapter_call")
    data = entry["data"]
    expected = (None, 5) if field == "prompt_eval_count" else (37, None)
    assert (data["input_tokens"], data["output_tokens"]) == expected
    assert MARKER not in json.dumps(entry)

def test_bad_output_keeps_reported_token_counts(make, fake_ollama, events):
    queue_token_response(fake_ollama, MARKER, prompt_eval_count=37, eval_count=5)
    assert code_of(make().receive, message(), ctx()) == "bad_output"
    entry, = events("adapter_call")
    data = entry["data"]
    assert (data["called"], data["error_code"]) == (True, "bad_output")
    assert (data["input_tokens"], data["output_tokens"]) == (37, 5)
    assert MARKER not in json.dumps(entry)

def test_budget_refusal_does_not_reuse_token_counts(make, fake_ollama, events):
    queue_token_response(fake_ollama, output_text(), prompt_eval_count=37, eval_count=5)
    adapter = make(max_calls=1)
    adapter.receive(message(), ctx())
    assert code_of(adapter.receive, message(), ctx()) == "budget_exhausted"
    first, refused = [e["data"] for e in events("adapter_call")]
    assert (first["input_tokens"], first["output_tokens"]) == (37, 5)
    assert (refused["called"], refused["error_code"]) == (False, "budget_exhausted")
    assert refused["input_tokens"] is refused["output_tokens"] is None
