"""Adapter Ollama (Bước 7b): chỉ nói chuyện với 127.0.0.1, không proxy, không theo chuyển hướng.

Dùng `http.client` (không dùng `urllib`): nó không đọc biến môi trường proxy và không theo chuyển hướng, và cho giữ kết nối
để `cancel()` (7b-4) đóng được từ luồng khác, khi đó Ollama thấy khách ngắt và dừng sinh chữ.
"""

import http.client
import json
import socket
import threading
from harness.llm import MAX_OUTPUT, OUTPUT_SCHEMA, AdapterError, Completion, LlmAdapter, check_effort

DEFAULT_PORT = 11434
_TAGS_TIMEOUT = 10
_HOST = "127.0.0.1"
_NOT_FOUND = 404

def _is_timeout(exc):
    return isinstance(exc, (socket.timeout, TimeoutError))

class OllamaAdapter(LlmAdapter):
    def __init__(self, *, port=DEFAULT_PORT, effort=None, **kwargs):
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise AdapterError("bad_config", "port must be an integer between 1 and 65535")
        self._port = port
        self._conn = None
        self._conn_lock = threading.Lock()
        super().__init__(kind="ollama", effort=effort, **kwargs)

    @property
    def port(self):
        return self._port

    def _validate_effort(self, effort):
        check_effort(effort, self._allow_ultra)
        raise AdapterError("bad_effort", "this adapter has no effort setting")

    def available_models(self):
        conn = http.client.HTTPConnection(_HOST, self._port, timeout=min(self._timeout, _TAGS_TIMEOUT))
        try:
            conn.request("GET", "/api/tags")
            response = conn.getresponse()
            if response.status != 200:
                return []
            data = json.loads(response.read(MAX_OUTPUT + 1))
            names = {m["name"] for m in data["models"] if isinstance(m, dict) and isinstance(m.get("name"), str)}
        except (OSError, http.client.HTTPException, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            return []
        finally:
            conn.close()
        return sorted(names)

    def _abort(self):
        with self._conn_lock:
            conn = self._conn
        sock = None if conn is None else conn.sock
        if sock is not None:
            try:
                # `shutdown` đánh thức lần đọc đang chặn ở luồng kia; luồng đó tự đóng socket.
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def _complete(self, system, messages, model, effort, timeout):
        payload = {
            "model": model, "messages": [{"role": "system", "content": system}, *messages],
            "stream": False, "format": OUTPUT_SCHEMA, "options": {"temperature": 0},
        }
        body = json.dumps(payload).encode("utf-8")
        conn = http.client.HTTPConnection(_HOST, self._port, timeout=timeout)
        with self._conn_lock:
            self._conn = conn
        try:
            status, raw = self._exchange(conn, body)
        finally:
            with self._conn_lock:
                self._conn = None
            conn.close()
        if self.call_cancel.is_set():
            raise AdapterError("cancelled", "the call was cancelled")
        if not 200 <= status < 300:
            raise AdapterError("model_rejected" if status == _NOT_FOUND else "unavailable", "the server refused the request")
        if len(raw) > MAX_OUTPUT:
            raise AdapterError("bad_output", "the answer is too large")
        try:
            response = json.loads(raw)
            content = response["message"]["content"]
        except (ValueError, TypeError, KeyError, RecursionError):
            raise AdapterError("bad_output", "the answer is not in the expected format") from None
        if not isinstance(content, str):
            raise AdapterError("bad_output", "the answer is not in the expected format")
        return Completion(content, response.get("prompt_eval_count"), response.get("eval_count"))

    def _exchange(self, conn, body):
        try:
            conn.connect()
            # Hủy có thể đến trước khi có socket để đóng: cờ đã đặt trước `_abort`, nên kiểm tra lại ở đây.
            if self.call_cancel.is_set():
                raise AdapterError("cancelled", "the call was cancelled")
            conn.request("POST", "/api/chat", body=body, headers={"Content-Type": "application/json"})
            response = conn.getresponse()
            return response.status, response.read(MAX_OUTPUT + 1)
        except (OSError, http.client.HTTPException) as exc:
            if self.call_cancel.is_set():
                raise AdapterError("cancelled", "the call was cancelled") from None
            raise AdapterError("timeout" if _is_timeout(exc) else "unavailable", "the server did not answer") from None
