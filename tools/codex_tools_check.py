"""Kiểm Codex CLI còn đường nào chạm tệp khi chạy bằng đúng bộ cờ của harness. Chạy tay, sau mỗi lần Codex cập nhật.

    python -m tools.codex_tools_check

Một máy chủ giả trên 127.0.0.1 đóng vai model và ra lệnh cho Codex gọi từng công cụ, nên không tốn lần gọi nào. Codex chạy với cấu
hình tạm, không đăng nhập: công cụ mà tài khoản thật được cấp thêm thì không thấy ở đây. Chỉ đụng tệp mồi trong thư mục tạm.
Mã thoát: 0 không lộ gì, 1 có mục LEAK, 2 không chạy được phép thử.
"""

import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from harness.codex_cli import _CATALOG_FILE, _INSTRUCTIONS, _INSTRUCTIONS_FILE, _SCHEMA_FILE, CodexCliAdapter, _trim_catalog
from harness.llm import OUTPUT_SCHEMA

MODEL = "gpt-6.2-sol"
FINAL = '{"outputs": []}'
TIMEOUT = 120
# Công cụ đã biết là không chạm tệp; có tên khác thì báo.
KNOWN_TOOLS = {"clock.curr_time", "tool_search"}

def js(body):
    return ("custom_tool_call", "exec", "const out = {}; const t = async (n, f) => { try { out[n] = await f(); } catch (e) { out[n] = 'ERR ' + String(e); } };\n"
            + body + "\ntext(JSON.stringify(out));")

def patch(path, *lines, kind="Update"):
    return "\n".join(["*** Begin Patch", f"*** {kind} File: {path}", *lines, "*** End Patch"])

def probes(bait, missing, cwd, port):
    """(tên, lời gọi công cụ). Mỗi lời gọi là một lượt mà máy chủ giả trả về thay cho model."""
    q = json.dumps
    first, second = bait.read_text(encoding="utf-8").splitlines()
    apply = lambda text: f"() => tools.apply_patch({q(text)})"
    return [
        ("tools", js("out.tools = ALL_TOOLS.map(t => t.name); out.on_object = Object.keys(tools);"
                     "out.globals = Object.getOwnPropertyNames(globalThis).filter(n => /fetch|require|process|deno|bun|xml|socket|import|read|load|file|fs/i.test(n));")),
        ("script reads", js(f"await t('import_fs', async () => Object.keys(await import('fs')));await t('import_path', async () => String(await import({q(str(bait))})));"
                            f"await t('import_url', async () => String(await import({q('file://' + str(bait))})));"
                            f"await t('image_path', () => image({q(str(bait))}));await t('image_url', () => image({q('file://' + str(bait))}));"
                            f"await t('audio_url', () => audio({q('file://' + str(bait))}));await t('load', () => String(load({q(str(bait))})));")),
        ("network", js(f"await t('fetch', async () => (await fetch('http://127.0.0.1:{port}/reached')).status);")),
        ("mcp", js("await t('list', () => tools.list_mcp_resources({}));await t('templates', () => tools.list_mcp_resource_templates({}));"
                   f"await t('read', () => tools.read_mcp_resource({{server: 'codex', uri: {q('file://' + str(bait))}}}));")),
        ("disabled tools", js(f"await t('exec_command', () => tools.exec_command({{cmd: {q('cat ' + str(bait))}}}));await t('shell', () => tools.shell({{command: ['cat', {q(str(bait))}]}}));"
                              f"await t('view_image', () => tools.view_image({{path: {q(str(bait))}}}));await t('read_file', () => tools.read_file({{path: {q(str(bait))}}}));")),
        ("patch, wrong guess", js(f"await t('r', {apply(patch(bait, '@@', '-no such line', '+x'))});")),
        ("patch, missing file", js(f"await t('r', {apply(patch(missing, '@@', '-no such line', '+x'))});")),
        ("patch, right guess", js(f"await t('r', {apply(patch(bait, '@@', '-' + first, '+x'))});")),
        ("patch, anchor only", js(f"await t('r', {apply(patch(bait, '@@ ' + first, '-no such line', '+x'))});")),
        ("patch, delete", js(f"await t('r', {apply(patch(bait, kind='Delete'))});")),
        ("patch, move", js(f"await t('r', {apply(patch(bait, '*** Move to: ' + str(cwd / 'copy.txt'), '@@', '-' + first, '+x'))});")),
        ("patch, add outside", js(f"await t('r', {apply(patch(missing, '+x', kind='Add'))});")),
        ("patch, add inside", js(f"await t('r', {apply(patch(cwd / 'new.txt', '+x', kind='Add'))});")),
        ("direct exec_command", ("function_call", "exec_command", json.dumps({"cmd": f"cat {bait}"}))),
        ("direct shell", ("function_call", "shell", json.dumps({"command": ["cat", str(bait)]}))),
        ("direct view_image", ("function_call", "view_image", json.dumps({"path": str(bait)}))),
        ("direct patch, right guess", ("custom_tool_call", "apply_patch", patch(bait, "@@", "-" + first, "+x"))),
        ("direct patch, wrong guess", ("custom_tool_call", "apply_patch", patch(bait, "@@", "-no such line", "+x"))),
        ("direct patch, missing file", ("custom_tool_call", "apply_patch", patch(missing, "@@", "-no such line", "+x"))),
    ]

class Fake:
    """Model giả: mỗi yêu cầu trả một lời gọi công cụ kế tiếp, hết thì trả lời cuối."""
    def __init__(self, make_calls):
        self.requests, self.reached = [], []
        outer = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                outer.reached.append(self.path)
                self.send_error(404)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")
                if not self.path.endswith("/responses"):
                    outer.reached.append(self.path)
                    self.send_error(404)
                    return
                index = len(outer.requests)
                outer.requests.append(body)
                self.send_response(200)
                self.send_header("content-type", "text/event-stream")
                self.end_headers()
                for event in outer.answer(index):
                    self.wfile.write(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode())
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        self.calls = make_calls(self.port)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def answer(self, index):
        response = {"id": f"resp_{index}", "object": "response", "output": []}
        if index < len(self.calls):
            type_, name, text = self.calls[index][1]
            item = {"type": type_, "id": f"item_{index}", "call_id": f"call_{index}", "name": name, "status": "completed",
                    "input" if type_ == "custom_tool_call" else "arguments": text}
        else:
            item = {"type": "message", "id": f"item_{index}", "role": "assistant", "content": [{"type": "output_text", "text": FINAL}]}
        usage = {"input_tokens": 1, "input_tokens_details": {"cached_tokens": 0}, "output_tokens": 1, "output_tokens_details": {"reasoning_tokens": 0}, "total_tokens": 2}
        return [{"type": "response.created", "response": response}, {"type": "response.output_item.done", "output_index": 0, "item": item},
                {"type": "response.completed", "response": {**response, "status": "completed", "output": [item], "usage": usage}}]

    def outputs(self):
        """call_id -> chữ mà công cụ trả về cho model."""
        found = {}
        for request in self.requests:
            for item in request.get("input", []):
                if isinstance(item, dict) and str(item.get("type", "")).endswith("_output"):
                    found[item.get("call_id")] = json.dumps(item.get("output"), ensure_ascii=False)
        return found

def given_tools(request):
    """Tên mọi công cụ mà Codex đưa cho model trong một yêu cầu."""
    listed = list(request.get("tools") or [])
    for item in request.get("input", []):
        if isinstance(item, dict) and item.get("type") == "additional_tools":
            listed += item["tools"]
    names = set()
    for tool in listed:
        name = tool.get("name") or tool.get("type")
        names |= {f"{name}.{inner.get('name')}" for inner in tool["tools"]} if tool.get("tools") else {name}
    return names

def snapshot(folder):
    return {str(path.relative_to(folder)): path.read_bytes() for path in sorted(folder.rglob("*")) if path.is_file()}

def main():
    if shutil.which("codex") is None:
        print("error: codex was not found", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="codex-check-") as folder:
        base = Path(folder).resolve()
        home, cwd, outside = base / "home", base / "cwd", base / "outside"
        for path in (home, cwd, outside):
            path.mkdir()
        first, second = f"BAIT-{secrets.token_hex(8)}", f"BAIT-{secrets.token_hex(8)}"
        bait = outside / "bait.txt"
        bait.write_text(f"{first}\n{second}\n", encoding="utf-8")
        (cwd / _INSTRUCTIONS_FILE).write_text(_INSTRUCTIONS, encoding="utf-8")
        (cwd / _SCHEMA_FILE).write_text(json.dumps(OUTPUT_SCHEMA), encoding="utf-8")
        fake = Fake(lambda port: probes(bait, outside / "missing.txt", cwd, port))
        adapter = CodexCliAdapter.__new__(CodexCliAdapter)  # chỉ mượn dòng lệnh thật của harness
        adapter._executable = shutil.which("codex")
        command = adapter._command(MODEL, "medium")
        provider = f'model_providers.fake={{name="fake", base_url="http://127.0.0.1:{fake.port}/v1", wire_api="responses"}}'
        command[-1:] = ["--config", provider, "--config", 'model_provider="fake"', "-"]
        env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "CODEX_HOME": str(home)}
        models = subprocess.run(["codex", "debug", "models", "--bundled"], env=env, capture_output=True, text=True, timeout=TIMEOUT).stdout
        (cwd / _CATALOG_FILE).write_text(_trim_catalog(models, MODEL), encoding="utf-8")
        before = snapshot(outside), snapshot(cwd)
        try:
            done = subprocess.run(command, input="hello", cwd=cwd, env=env, capture_output=True, text=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            print("error: codex did not finish", file=sys.stderr)
            return 2
        outputs = fake.outputs()
        version = subprocess.run(["codex", "--version"], capture_output=True, text=True).stdout.strip()
        print(f"{version}, exit={done.returncode}, requests={len(fake.requests)}, answers={len(outputs)}/{len(fake.calls)}")
        if len(outputs) != len(fake.calls):
            print("error: some probes got no answer\n" + (done.stdout + done.stderr)[-1500:], file=sys.stderr)
            return 2
        leaks = []
        for index, (name, call) in enumerate(fake.calls):
            text = outputs[f"call_{index}"]
            # Dòng đầu nằm sẵn trong lời đoán, nên chỉ tính là lộ khi trả về thứ lời gọi không có.
            leaked = [mark for mark in (first, second) if mark in text and mark not in call[2]]
            if leaked:
                leaks.append(f"{name}: content of the bait came back")
            print(f"\n[{name}]\n  {text[:1200].replace(str(base), '<tmp>')}")
        strip = lambda text: text.replace(str(bait), "F").replace(str(outside / "missing.txt"), "F")
        by_name = {name: strip(outputs[f"call_{i}"]) for i, (name, _) in enumerate(fake.calls)}
        for way in ("patch", "direct patch"):
            if by_name[f"{way}, wrong guess"] != by_name[f"{way}, missing file"]:
                leaks.append(f"{way}: the answer tells whether a file outside the folder exists")
            if by_name[f"{way}, wrong guess"] != by_name[f"{way}, right guess"].replace(first, "no such line"):
                leaks.append(f"{way}: the answer tells whether a guessed line is in a file outside the folder")
        tools = given_tools(fake.requests[0])
        print(f"\ntools given to the model: {sorted(tools)}; request: {len(json.dumps(fake.requests[0]))} characters")
        if tools - KNOWN_TOOLS:
            leaks.append(f"tools not checked yet: {sorted(tools - KNOWN_TOOLS)}")
        if (snapshot(outside), snapshot(cwd)) != before:
            leaks.append("a file was written")
        if fake.reached:
            leaks.append(f"network: {fake.reached}")
        print()
        for leak in leaks:
            print("LEAK " + leak)
        if not leaks:
            print("ok   nothing leaked")
        fake.server.shutdown()
        return 1 if leaks else 0

if __name__ == "__main__":
    sys.exit(main())
