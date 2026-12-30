"""Adapter `codex-cli` (Bước 7b-3): gọi `codex exec` bằng gói thuê bao, ở chế độ chỉ trả lời.

Hồ sơ quyền chỉ đọc tệp hệ thống tối thiểu, không phiên, không cấu hình người dùng, không ứng dụng/trình duyệt/tìm kiếm web (xem `_command`: bộ cờ
này là bắt buộc, thiếu thì model có công cụ của các ứng dụng đã nối với tài khoản). `codex exec` không có cờ system
prompt nên prompt hệ thống, lời dặn và lịch sử cùng đi qua stdin, không bao giờ qua argv. Schema đầu ra và bản chỉ dẫn
ngắn (thay chỉ dẫn mặc định rất dài của Codex) là file trong thư mục tạm của lần gọi, cùng danh mục model đã bỏ công cụ. Môi trường con chỉ có PATH và HOME (đã thử thật: đủ để đăng nhập). Không bao giờ chép
đầu ra của chương trình vào lỗi.
"""

import json
import os
import shutil
from harness.claude_cli import TRANSCRIPT_NOTE, render_transcript
from harness.llm import OUTPUT_SCHEMA, AdapterError, Completion, LlmAdapter, build_system_prompt, run_process

_SCHEMA_FILE = "schema.json"
_INSTRUCTIONS_FILE = "instructions.md"
_CATALOG_FILE = "catalog.json"
# Danh mục của Codex 0.180.0 dài khoảng 1.007.000 byte, vượt trần đầu ra mặc định.
_CATALOG_MAX_OUTPUT = 4_000_000
_CATALOG_TIMEOUT = 15
# Các trường quyết định công cụ mà Codex đưa cho model; harness không dùng công cụ nào.
_NO_TOOLS = {"apply_patch_tool_type": None, "tool_mode": None, "experimental_supported_tools": []}
# Codex mặc định gửi kèm khoảng 50.000 ký tự chỉ dẫn và mô tả công cụ mỗi lần gọi; harness không dùng tới chúng.
_INSTRUCTIONS = (
    "You are one agent of a program. The user message holds your role, your rules and the conversation so far.\n"
    "Reply with exactly one JSON object in the format the message describes, and nothing else.\n"
    "Do not use any tool: everything you need is in the message, and the program carries out what you propose.\n"
)
# Chỉ cho đọc tệp hệ thống tối thiểu: `--sandbox read-only` cho `apply_patch` đọc mọi tệp của người dùng, và nếu có mặt thì
# nó đè hồ sơ này. Kiểm lại bằng `python -m tools.codex_tools_check` mỗi khi Codex cập nhật.
_PERMISSIONS = (
    "--config", 'default_permissions="harness"', "--config", 'permissions.harness.filesystem={":minimal"="read"}',
    "--config", "permissions.harness.network.enabled=false", "--config", f'model_catalog_json="{_CATALOG_FILE}"',
)
_FAILURE_EVENTS = frozenset({"error", "turn.failed"})

def _trim_catalog(text, model):
    """Từ danh mục của Codex, chỉ giữ mục của `model` và bỏ công cụ. Cấu trúc lạ thì dừng, không đoán."""
    try:
        models = json.loads(text)["models"]
        entry = next((item for item in models if item["slug"] == model), None)
        # Một model có thể không có trường nào đó, nhưng cả danh mục cùng thiếu thì trường đã đổi tên.
        known = _NO_TOOLS.keys() <= set().union(*models)
    except (ValueError, RecursionError, TypeError, KeyError):
        raise AdapterError("unavailable", "the model catalog cannot be read") from None
    if not known:
        raise AdapterError("unavailable", "the model catalog has an unknown structure")
    if entry is None:
        raise AdapterError("bad_model", "the installed codex does not know this model")
    return json.dumps({"models": [{**entry, **_NO_TOOLS}]})

class CodexCliAdapter(LlmAdapter):
    def __init__(self, *, executable="codex", effort=None, **kwargs):
        if not (isinstance(executable, str) and executable.strip()):
            raise AdapterError("bad_config", "executable must be a non-empty string")
        if effort is None:
            raise AdapterError("bad_config", "effort is required")
        path = shutil.which(executable)
        if path is None:
            # Không chép tên đã cho: nó có thể là bất cứ chuỗi nào.
            raise AdapterError("bad_config", "the codex program was not found")
        # Tuyệt đối: tiến trình con chạy trong thư mục tạm nên đường dẫn tương đối sẽ không còn đúng.
        self._executable = os.path.abspath(path)
        super().__init__(kind="codex-cli", effort=effort, **kwargs)

    def _command(self, model, effort):
        return [
            self._executable, "exec", "--ephemeral", "--skip-git-repo-check", "--ignore-rules",
            "--ignore-user-config", "--disable", "apps", "--disable", "browser_use", "--disable", "browser_use_external",
            "--disable", "browser_use_full_cdp_access", "--disable", "shell_tool", "--disable", "view_image", "--disable", "sleep_tool",
            *_PERMISSIONS, "--config", 'approval_policy="never"', "--config", 'web_search="disabled"',
            "--config", f'model_instructions_file="{_INSTRUCTIONS_FILE}"', "--config", "agents.enabled=false",
            "--config", "skills.include_instructions=false", "--config", "include_environment_context=false",
            "-m", model, "--config", f'model_reasoning_effort="{effort}"',
            "--output-schema", _SCHEMA_FILE, "--json", "--color", "never", "-",
        ]

    def _catalog(self, model, timeout):
        # `--bundled`: danh mục có sẵn trong chương trình, không ra mạng.
        result = run_process([self._executable, "debug", "models", "--bundled"], input_text="", timeout=min(timeout, _CATALOG_TIMEOUT),
                             max_output=_CATALOG_MAX_OUTPUT, cancel=self.call_cancel)
        if result.returncode != 0:
            raise AdapterError("unavailable", "the model catalog cannot be read")
        return _trim_catalog(result.stdout, model)

    def _complete(self, system, messages, model, effort, timeout):
        prompt = system + "\n" + TRANSCRIPT_NOTE + "\n\n" + render_transcript(messages)
        result = run_process(self._command(model, effort), input_text=prompt, timeout=timeout,
                             files={_SCHEMA_FILE: json.dumps(OUTPUT_SCHEMA), _INSTRUCTIONS_FILE: _INSTRUCTIONS,
                                    _CATALOG_FILE: self._catalog(model, timeout)},
                             cancel=self.call_cancel)
        return self._content(result)

    @staticmethod
    def _content(result):
        malformed = "bad_output" if result.returncode == 0 else "unavailable"
        events = []
        # Không dùng `splitlines`: nó cắt cả ở U+2028, ký tự được phép nằm nguyên trong chuỗi JSON.
        for line in result.stdout.split("\n"):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except (ValueError, RecursionError):
                raise AdapterError(malformed, "the program did not print JSON lines") from None
            if not isinstance(event, dict):
                raise AdapterError(malformed, "the program printed a line that is not a JSON object")
            events.append(event)
        if result.returncode != 0 or any(event.get("type") in _FAILURE_EVENTS for event in events):
            raise AdapterError("unavailable", "the program reported a failure")
        completed = next((event for event in reversed(events) if event.get("type") == "turn.completed"), None)
        if completed is None:
            raise AdapterError("bad_output", "the turn did not complete")
        answers = [event["item"] for event in events if CodexCliAdapter._is_answer(event)]
        if not answers:
            raise AdapterError("bad_output", "the program gave no answer")
        # Kiểu của `text` do `parse_model_output` (ở `receive`) kiểm tra: không lặp lại ở đây.
        usage = completed.get("usage")
        if not isinstance(usage, dict):
            usage = {}
        return Completion(answers[-1].get("text"), usage.get("input_tokens"), usage.get("output_tokens"))

    @staticmethod
    def _is_answer(event):
        item = event.get("item")
        return event.get("type") == "item.completed" and isinstance(item, dict) and item.get("type") == "agent_message"
