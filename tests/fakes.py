"""Đồ giả dùng chung cho test adapter model: máy chủ Ollama giả và hàm dựng đầu ra của model."""

import json
import os
import select
import socket
import sys
import threading
import time
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def schema_message(to, type_="report", body="hi"):
    return {"kind": "message", "to": to, "type": type_, "body": body, "action": None, "args_json": None}

def schema_action(action, **args):
    return {"kind": "action", "to": None, "type": None, "body": None, "action": action, "args_json": json.dumps(args)}

def output_text(*items):
    """Chữ model trả về: đúng một JSON `{"outputs": [...]}`."""
    return json.dumps({"outputs": list(items)})

class FakeOllama:
    """Máy chủ HTTP giả trên 127.0.0.1: ghi lại mọi yêu cầu, trả phản hồi đã xếp hàng."""
    def __init__(self):
        self.requests = []
        self.client_closed = threading.Event()
        self.tags = ["qwen2.5:7b"]
        self.tags_status = 200
        self._responses = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                owner._handle(self, "POST")

            def do_GET(self):
                owner._handle(self, "GET")

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def queue(self, content=None, *, status=200, raw=None, delay=0, headers=None):
        """Xếp một phản hồi cho `/api/chat`. `content` là chữ model trả về (mặc định: không đề xuất gì)."""
        self._responses.append({"content": output_text() if content is None else content,
                                "status": status, "raw": raw, "delay": delay, "headers": headers or {}})

    def chats(self):
        return [r for r in self.requests if r["path"] == "/api/chat"]

    def close(self):
        self._server.shutdown()
        self._server.server_close()

    def _handle(self, handler, method):
        length = int(handler.headers.get("Content-Length") or 0)
        raw_body = handler.rfile.read(length) if length else b""
        try:
            parsed = json.loads(raw_body) if raw_body else None
        except ValueError:
            parsed = None
        self.requests.append({"method": method, "path": handler.path, "json": parsed, "headers": dict(handler.headers)})
        if handler.path == "/api/tags":
            self._send(handler, self.tags_status, json.dumps({"models": [{"name": name} for name in self.tags]}).encode(), {})
            return
        response = self._responses.pop(0) if self._responses else {"content": output_text(), "status": 200, "raw": None, "delay": 0, "headers": {}}
        if response["delay"]:
            self._wait(handler, response["delay"])
        if response["raw"] is not None:
            body = response["raw"] if isinstance(response["raw"], bytes) else response["raw"].encode()
        else:
            body = json.dumps({"model": "x", "message": {"role": "assistant", "content": response["content"]}, "done": True}).encode()
        self._send(handler, response["status"], body, response["headers"])

    def _wait(self, handler, seconds):
        """Chờ `seconds` giây, hoặc tới khi khách đóng kết nối (khi đó đặt `client_closed`)."""
        ready, _, _ = select.select([handler.connection], [], [], seconds)
        if ready:
            try:
                closed = handler.connection.recv(1, socket.MSG_PEEK) == b""
            except OSError:
                closed = True
            if closed:
                self.client_closed.set()

    @staticmethod
    def _send(handler, status, body, headers):
        try:
            handler.send_response(status)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(body)))
            for key, value in headers.items():
                handler.send_header(key, value)
            handler.end_headers()
            handler.wfile.write(body)
        except OSError:
            pass

def claude_json(*, structured=None, result=None, is_error=False, subtype="success", terminal_reason="completed",
                api_error=None, api_error_status=None, **extra):
    """Đầu ra JSON của `claude -p --output-format json`, theo các trường đã thấy khi chạy thật (7b-2)."""
    data = {"type": "result", "is_error": is_error, "subtype": subtype, "terminal_reason": terminal_reason,
            "api_error": api_error, "api_error_status": api_error_status, "structured_output": structured,
            "result": result, "total_cost_usd": 0.001, "num_turns": 1}
    data.update(extra)
    return json.dumps(data)

def claude_ok(*items):
    """Lần gọi thành công: model trả đúng `{"outputs": [...]}` (cả `structured_output` lẫn `result`)."""
    return claude_json(structured={"outputs": list(items)}, result=output_text(*items))

_FAKE_CLAUDE = """#!{python}
import json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
calls = os.path.join(here, "calls.jsonl")
replies = json.load(open(os.path.join(here, "replies.json")))
index = sum(1 for _ in open(calls)) if os.path.exists(calls) else 0
entry = {{"argv": sys.argv[1:], "stdin": sys.stdin.read(), "cwd": os.getcwd(), "env": dict(os.environ)}}
with open(calls, "a") as handle:
    handle.write(json.dumps(entry) + "\\n")
reply = replies[min(index, len(replies) - 1)]
time.sleep(reply["sleep"])
sys.stdout.write(reply["stdout"])
sys.stdout.flush()
sys.exit(reply["returncode"])
"""

class FakeProgram:
    """Chương trình giả (một script): ghi lại argv, stdin, thư mục và môi trường mỗi lần gọi."""
    NAME = ""
    TEMPLATE = ""

    def __init__(self, directory):
        Path(directory).mkdir(parents=True, exist_ok=True)
        self.dir = str(directory)
        self.path = str(Path(directory) / self.NAME)
        self._replies = []
        Path(self.path).write_text(self.TEMPLATE.format(python=sys.executable), encoding="utf-8")
        os.chmod(self.path, 0o755)
        self._save()

    @staticmethod
    def ok():
        raise NotImplementedError

    def queue(self, stdout=None, *, returncode=0, sleep=0):
        """Xếp một phản hồi; hết hàng thì lặp lại phản hồi cuối. Mặc định: thành công, không đề xuất gì."""
        self._replies.append({"stdout": self.ok() if stdout is None else stdout, "returncode": returncode, "sleep": sleep})
        self._save()

    def calls(self):
        path = Path(self.dir) / "calls.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def _save(self):
        replies = self._replies or [{"stdout": self.ok(), "returncode": 0, "sleep": 0}]
        (Path(self.dir) / "replies.json").write_text(json.dumps(replies), encoding="utf-8")

class FakeClaude(FakeProgram):
    """Chương trình `claude` giả."""
    NAME = "claude"
    TEMPLATE = _FAKE_CLAUDE
    ok = staticmethod(lambda: claude_ok())

def codex_events(*events):
    """Đầu ra `codex exec --json`: mỗi sự kiện một dòng JSON."""
    return "".join(json.dumps(event) + "\n" for event in events)

def codex_ok(*items):
    """Lần gọi thành công, theo các sự kiện đã thấy khi chạy thật (7b-3): model trả đúng `{"outputs": [...]}`."""
    return codex_events(
        {"type": "thread.started", "thread_id": "t1"},
        {"type": "turn.started"},
        {"type": "item.completed", "item": {"id": "item_0", "type": "agent_message", "text": output_text(*items)}},
        {"type": "turn.completed", "usage": {"input_tokens": 16321, "cached_input_tokens": 0, "output_tokens": 14}},
    )

def codex_failed(message="failed"):
    """Lần gọi bị từ chối, theo đầu ra thật khi dùng model sai: có cảnh báo (item kiểu `error`), rồi `error` và `turn.failed`."""
    return codex_events(
        {"type": "thread.started", "thread_id": "t1"},
        {"type": "item.completed", "item": {"id": "item_0", "type": "error", "message": "Model metadata not found."}},
        {"type": "turn.started"},
        {"type": "error", "message": message},
        {"type": "turn.failed", "error": {"message": message}},
    )

def codex_model(slug="gpt-6.2-sol", **fields):
    """Một mục trong danh mục `codex debug models`, chỉ giữ vài trường."""
    return {"slug": slug, "display_name": slug, "context_window": 500000, "apply_patch_tool_type": "freeform",
            "tool_mode": "code_mode_only", "experimental_supported_tools": ["send_message_to_user_async"], **fields}

def codex_catalog(*models):
    return json.dumps({"models": list(models)})

_FAKE_CODEX = """#!{python}
import json, os, stat, sys, time
here = os.path.dirname(os.path.abspath(__file__))
if sys.argv[1:2] == ["debug"]:
    with open(os.path.join(here, "catalog_calls.jsonl"), "a") as handle:
        handle.write(json.dumps({{"argv": sys.argv[1:], "stdin": sys.stdin.read(), "env": dict(os.environ)}}) + "\\n")
    reply = json.load(open(os.path.join(here, "catalog.json")))
    time.sleep(reply["sleep"])
    sys.stdout.write(reply["stdout"])
    sys.stdout.flush()
    sys.exit(reply["returncode"])
calls = os.path.join(here, "calls.jsonl")
replies = json.load(open(os.path.join(here, "replies.json")))
index = sum(1 for _ in open(calls)) if os.path.exists(calls) else 0
files = {{name: {{"content": open(name).read(), "mode": stat.S_IMODE(os.stat(name).st_mode)}} for name in sorted(os.listdir("."))}}
entry = {{"argv": sys.argv[1:], "stdin": sys.stdin.read(), "cwd": os.getcwd(), "env": dict(os.environ), "files": files}}
with open(calls, "a") as handle:
    handle.write(json.dumps(entry) + "\\n")
reply = replies[min(index, len(replies) - 1)]
time.sleep(reply["sleep"])
sys.stdout.write(reply["stdout"])
sys.stdout.flush()
sys.exit(reply["returncode"])
"""

class FakeCodex(FakeProgram):
    """Chương trình `codex` giả; ghi thêm các file có trong thư mục chạy (file schema) lúc được gọi.

    `codex debug models` trả danh mục đặt bằng `catalog()` và ghi riêng ở `catalog_calls()`, không tính vào `calls()`."""
    NAME = "codex"
    TEMPLATE = _FAKE_CODEX
    ok = staticmethod(lambda: codex_ok())

    def __init__(self, directory):
        super().__init__(directory)
        self.catalog(codex_catalog(*map(codex_model, ("m1", "gpt-6.2-sol", "gpt-6.2-terra"))))

    def catalog(self, stdout, *, returncode=0, sleep=0):
        (Path(self.dir) / "catalog.json").write_text(json.dumps({"stdout": stdout, "returncode": returncode, "sleep": sleep}), encoding="utf-8")

    def catalog_calls(self):
        path = Path(self.dir) / "catalog_calls.jsonl"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []
