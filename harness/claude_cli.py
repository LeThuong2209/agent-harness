"""Adapter `claude-cli` (Bước 7b-2): gọi `claude -p` bằng gói thuê bao, ở chế độ chỉ trả lời.

Chương trình chạy không công cụ, không phiên, không cấu hình người dùng, không MCP (xem `_command`). Prompt đi qua
stdin, không bao giờ qua argv. Môi trường con chỉ có PATH, HOME và USER: `claude` tra token OAuth trong Keychain theo
tên người dùng nên thiếu USER là báo "Not logged in" (đã thử thật). Không bao giờ chép đầu ra của chương trình vào lỗi.
"""

import getpass
import json
import os
import shutil
from harness.llm import CHARS_PER_TOKEN, OUTPUT_SCHEMA, AdapterError, Completion, LlmAdapter, dump_json, run_process

TRANSCRIPT_NOTE = ('The conversation is given as turns; each turn starts with a "### user" or "### assistant" line. '
                   'Answer only the last "### user" turn.')
# Lời dặn chung bảo trả về một đối tượng JSON; viết nó thành chữ thì CLI bắt gọi công cụ này và model trả lời lại từ đầu (tốn gấp đôi).
ANSWER_NOTE = ("Give that JSON object by calling the StructuredOutput tool, exactly once. Never write it as text: text is thrown away "
               "and you would have to answer again.")
_NOT_FOUND = 404
# Mỗi mẩu chữ đi trong một dòng JSON khoảng 300 byte, nên cả luồng dài gấp nhiều lần câu trả lời.
_MAX_STREAM = 16_000_000
_DELTA_TEXT = {"input_json_delta": "partial_json", "text_delta": "text", "thinking_delta": "thinking"}
_INPUT_FIELDS = ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")

def render_transcript(messages):
    """`claude -p` chỉ nhận một prompt: dồn lịch sử (đã gồm tin mới ở cuối) thành một văn bản theo lượt."""
    return "\n\n".join(f"### {m['role']}\n{m['content']}" for m in messages)

def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)

class _Meter:
    """Cộng số token tạm từ các dòng `stream_event`: đầu vào là số thật, đầu ra ước lượng theo ký tự tới khi có số thật."""
    def __init__(self, report):
        self._report = report
        self._taken = 0
        self._given = 0
        self._chars = 0

    def line(self, raw):
        """Dòng lạ thì bỏ qua (`run_process` nuốt lỗi): số tạm có thể thiếu, câu trả lời thì không."""
        data = json.loads(raw)
        if data["type"] != "stream_event":
            return
        event = data["event"]
        if event["type"] == "message_start":
            self._taken += ClaudeCliAdapter._tokens(event["message"]["usage"])[0]
        elif event["type"] == "content_block_delta":
            self._chars += len(event["delta"][_DELTA_TEXT[event["delta"]["type"]]])
        elif event["type"] == "message_delta":
            self._given += event["usage"]["output_tokens"]
            self._chars = 0
        else:
            return
        self._report(self._taken, self._given + self._chars // CHARS_PER_TOKEN)

class ClaudeCliAdapter(LlmAdapter):
    def __init__(self, *, executable="claude", effort=None, **kwargs):
        if not (isinstance(executable, str) and executable.strip()):
            raise AdapterError("bad_config", "executable must be a non-empty string")
        if effort is None:
            raise AdapterError("bad_config", "effort is required")
        path = shutil.which(executable)
        if path is None:
            # Không chép tên đã cho: nó có thể là bất cứ chuỗi nào.
            raise AdapterError("bad_config", "the claude program was not found")
        # Tuyệt đối: tiến trình con chạy trong thư mục tạm nên đường dẫn tương đối sẽ không còn đúng.
        self._executable = os.path.abspath(path)
        super().__init__(kind="claude-cli", effort=effort, **kwargs)

    def _command(self, system, model, effort):
        return [
            self._executable, "-p", "--output-format", "stream-json", "--verbose", "--include-partial-messages", "--tools", "", "--no-session-persistence",
            "--setting-sources", "", "--disable-slash-commands", "--strict-mcp-config",
            "--model", model, "--effort", effort,
            "--system-prompt", "\n".join((system, TRANSCRIPT_NOTE, ANSWER_NOTE)), "--json-schema", json.dumps(OUTPUT_SCHEMA),
        ]

    def _complete(self, system, messages, model, effort, timeout):
        try:
            # `getpass.getuser()` ưu tiên LOGNAME; ở đây USER (nếu có) đứng đầu vì `claude` tra Keychain theo USER.
            user = os.environ.get("USER") or getpass.getuser()
        except Exception:
            raise AdapterError("unavailable", "cannot determine the user name") from None
        result = run_process(self._command(system, model, effort), input_text=render_transcript(messages),
                             timeout=timeout, extra_env={"USER": user}, max_output=_MAX_STREAM,
                             cancel=self.call_cancel, on_line=_Meter(self._progress).line)
        return self._content(result)

    @staticmethod
    def _content(result):
        failed_code = "bad_output" if result.returncode == 0 else "unavailable"
        try:
            # Không dùng `splitlines`: nó cắt cả ở U+2028, ký tự được phép nằm nguyên trong chuỗi JSON.
            events = [json.loads(line) for line in result.stdout.split("\n") if line.strip()]
        except (ValueError, RecursionError):
            raise AdapterError(failed_code, "the program did not print JSON lines") from None
        data = next((event for event in reversed(events) if isinstance(event, dict) and event.get("type") == "result"), None)
        if data is None:
            raise AdapterError(failed_code, "the program gave no result")
        failed = (result.returncode != 0 or data.get("is_error") is True or data.get("api_error") is not None
                  or data.get("subtype", "success") != "success")
        if failed:
            status = data.get("api_error_status")
            code = "model_rejected" if _is_int(status) and status == _NOT_FOUND else "unavailable"
            raise AdapterError(code, "the program reported a failure")
        if data.get("is_error") is not False:
            raise AdapterError("bad_output", "the answer is not in the expected format")
        input_tokens, output_tokens = ClaudeCliAdapter._tokens(data.get("usage"))
        turns = data.get("num_turns")
        structured = data.get("structured_output")
        if structured is not None:
            return Completion(dump_json(structured), input_tokens, output_tokens, turns)
        # Kiểu của hai giá trị này do `parse_model_output` (ở `receive`) kiểm tra: không lặp lại ở đây.
        return Completion(data.get("result"), input_tokens, output_tokens, turns)

    @staticmethod
    def _tokens(usage):
        """Tổng đầu vào = input + cache tạo + cache đọc (Claude tách riêng cache; cộng để so sánh được với Codex).

        Thiếu hoặc sai kiểu một trong ba thì tổng là `None`; kiểu của kết quả do `receive` kiểm tra tiếp.
        """
        if not isinstance(usage, dict):
            return None, None
        parts = [usage.get(name) for name in _INPUT_FIELDS]
        valid = all(type(part) is int and part >= 0 for part in parts)
        return (sum(parts) if valid else None), usage.get("output_tokens")
