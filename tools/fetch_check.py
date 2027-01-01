"""Kiểm chứng `net.fetch` với mạng thật (bước 4F-4). Chạy tay, không thuộc bộ test, không gọi model.

    python -m tools.fetch_check

Tải một trang của docs.python.org qua Gateway với `policy/team.yaml`, đọc nối tới hết trang (tối đa MAX_PARTS lần tải),
rồi kiểm tra kết quả và audit log. DNS và TLS là thật. Workspace và log nằm trong một thư mục tạm, tự xóa khi xong.
Mã thoát: 0 mọi ca đạt, 1 có ca hỏng.
"""

import hashlib
import json
import sys
import tempfile
import time
from pathlib import Path
from harness.approvals import ApprovalQueue
from harness.auditlog import AuditLog, verify
from harness.bus import _result_body
from harness.fetch import fetch
from harness.gateway import Status, ToolGateway
from harness.normalize import system_resolver
from harness.policy import load_policy
from harness.policy_engine import EngineContext
from harness.roles import Role
from harness.schema import AgentAction

ROOT = Path(__file__).resolve().parent.parent
HOST = "docs.python.org"
PATH = "/3/library/json.html"
WORDS = ("JSON encoder and decoder", "json.dumps")
MAX_PARTS = 6

class Checker:
    def __init__(self):
        self.failed = 0

    def check(self, name, passed, detail=""):
        self.failed += not passed
        print(f"{'ok  ' if passed else 'FAIL'} {name}" + (f" ({detail})" if detail else ""), flush=True)

def _read_all(gateway, context, checker):
    """Đọc nối từ đầu đến hết trang: chỉ dùng những gì có trong tin kết quả của Bus. Trả về (chữ ghép lại, sha256)."""
    text, args = "", {"url": f"https://{HOST}{PATH}", "offset": 0}
    for number in range(1, MAX_PARTS + 1):
        started = time.monotonic()
        result = gateway.execute(context, AgentAction("net.fetch", dict(args)))
        took = time.monotonic() - started
        rule = None if result.rule is None else result.rule.value
        checker.check(f"part {number} is fetched", result.status is Status.EXECUTED,
                      f"status={result.status.value} rule={rule} error={result.error} {took:.2f}s")
        if result.status is not Status.EXECUTED:
            return None, None
        checker.check(f"part {number} is untrusted and taints", result.taints and result.trust == "untrusted_data")
        body = json.loads(_result_body(result))
        text += body["data"]
        print(f"     offset={body['offset']} next_offset={body['next_offset']} total_chars={body['total_chars']}")
        if body["next_offset"] is None:
            return text, body["sha256"]
        args.update(offset=body["next_offset"], sha256=body["sha256"])
    checker.check(f"the page ends within {MAX_PARTS} parts", False)
    return None, None

def run(folder):
    checker, names = Checker(), []
    def resolver(host):
        names.append(host)
        return system_resolver(host)
    path = folder / "audit.log"
    workspace = folder / "ws"
    workspace.mkdir()
    log = AuditLog(path)
    gateway = ToolGateway(load_policy(ROOT / "policy" / "team.yaml"), workspace, ApprovalQueue(log, workspace), log,
                          resolver=resolver, fetcher=fetch)
    try:
        context = EngineContext(agent_id="doc_1", role=Role.DOC_READER, task_id="task_1", agents={"doc_1": Role.DOC_READER})
        other = gateway.execute(context, AgentAction("net.fetch", {"url": "https://example.com/"}))
        checker.check("another host waits for the owner, without DNS", other.status is Status.PENDING and names == [])
        text, digest = _read_all(gateway, context, checker)
    finally:
        gateway.close()
    if text is not None:
        checker.check("the joined parts are the whole page", hashlib.sha256(text.encode("utf-8")).hexdigest() == digest, f"{len(text)} chars")
        checker.check("the text is readable", all(word in text for word in WORDS))
        checker.check("no script or tag is left", "<div" not in text and "<script" not in text)
    checker.check("only the allowed host was looked up", set(names) == {HOST}, f"{len(names)} lookups")
    raw = path.read_text(encoding="utf-8")
    checker.check("the log chain verifies", verify(path) > 0)
    checker.check("the log names the host", HOST in raw)
    checker.check("the log has no url path and no page text", PATH not in raw and not any(word in raw for word in WORDS))
    for line in raw.splitlines():
        entry = json.loads(line)
        if HOST in line:
            print("     log:", json.dumps(entry, ensure_ascii=False)[:600])
    return 1 if checker.failed else 0

def main():
    with tempfile.TemporaryDirectory(prefix="fetch-check-") as folder:
        return run(Path(folder))

if __name__ == "__main__":
    sys.exit(main())
