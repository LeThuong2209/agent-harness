# Agent Is Talkative

Một nơi cho nhiều AI agents: các agent trò chuyện với nhau và cùng viết code.  **Quy tắc**: agent chỉ đề xuất hành động; harness kiểm tra, quyết định và thực thi. Không có thay đổi quan trọng nào xảy ra khi chủ dự án chưa cho phép.

> Trạng thái: đang phát triển (Giai đoạn 2 trong 5). Hiện chạy được với agent giả (mock); chưa nối model thật và chưa có sandbox.

## Bối cảnh

Khi giao cho nhiều AI agent làm việc cùng nhau, có ba rủi ro chính:

- Agent đọc phải tài liệu hoặc trang web chứa chỉ dẫn độc hại rồi làm theo -> **prompt injection**.
- Agent vượt quyền: ghi ra ngoài thư mục được phép, đọc cấu hình hay secrets, chạy lệnh tùy ý, gọi tới mạng nội bộ.
- Mọi thứ xảy ra mà chủ dự án không kịp thấy, không dừng được, không truy lại được.

Harness đặt mọi hành động thật (đọc/ghi file, chạy lệnh, gọi mạng, cài gói, commit) sau một cổng duy nhất. Cổng này theo nguyên tắc **deny-by-default**: mỗi role (Lead, Coder, Doc Reader, Verifier) chỉ có đúng những quyền được ghi trong một file policy mà agent không tới được. Việc nguy hiểm phải chờ chủ dự án duyệt. Mọi quyết định đều ghi vào một audit log chỉ ghi thêm, có chuỗi băm để phát hiện sửa đổi.

Agent là plugin nên thay model nào cũng được, không sửa harness.

## Luồng hoạt động

```
agent ──đề xuất (dict thô)──▶ Bus ──kiểm tra schema, chống giả danh, định tuyến theo role──▶ agent khác
                               │
                               └─ action đề xuất ──▶ Policy Engine: ALLOW / DENY / ASK_HUMAN / PAUSED_BUDGET
                                                          │ ASK_HUMAN ──▶ Approval Queue ──▶ chủ dự án duyệt
                                                          └─ ALLOW ──▶ Tool Gateway thực thi (Giai đoạn 2, Bước 5, chưa có)
mọi bước ──▶ Audit log (JSON từng dòng, chuỗi băm SHA-256)
```

## Tiến độ

| Giai đoạn | Nội dung | Trạng thái |
| --- | --- | --- |
| 0 | Spec và threat model | Xong |
| 1 | Lõi với agent giả: schema, audit log, bus, mock, hop limit, pause/kill, lệnh `verify` | Xong |
| 2 | Policy YAML, chuẩn hóa đường dẫn/lệnh/URL, Policy Engine, Approval Queue | Bước 1 đến 4 xong |
| 2 | Tool Gateway, nối bus với gateway, CLI điều khiển, test threat model | Bước 5 đến 8: chưa |
| 3 | Sandbox container, workspace riêng, checkpoint, rollback | Chưa |
| 4 | Nhiều agent cộng tác, adapter model thật | Chưa |
| 5 | Red team và test tự động cho đủ 10 kịch bản threat model | Chưa |

Hiện có 1564 test (1563 xanh, 1 `xfail` chủ ý: xóa các dòng cuối audit log chưa phát hiện được, xem "Giới hạn đã biết").

## Cài đặt và chạy test

Cần Python 3.13 (đã dùng trên macOS).

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q          # mong đợi: 1563 passed, 1 xfailed
```

Nếu máy có conda, kiểm tra `which python` trỏ vào `venv/` của dự án. Không đổi tên hay di chuyển thư mục sau khi tạo `venv` (đường dẫn bị ghi cứng; đổi thì xóa `venv/` và tạo lại).

## Chạy thử

**1. Hai agent giả trò chuyện qua bus, bị cắt ở giới hạn `hop`, rồi kiểm tra audit log.** Chạy từ thư mục gốc dự án:

```bash
python - <<'EOF'
from harness.auditlog import AuditLog
from harness.bus import Bus
from harness.mock import MockAgent
from harness.roles import Role

bus = Bus(AuditLog("demo.jsonl"), max_hop=4)
say = lambda to: {"kind": "message", "to": to, "type": "task", "body": "hi"}
bus.register("lead_1", Role.LEAD, MockAgent(lambda m, c: [say("coder_1")]))
bus.register("coder_1", Role.CODER, MockAgent(lambda m, c: [say("lead_1")]))
bus.post_human("lead_1", "start", task_id="task_1")
print("deliveries:", bus.run(), "| state:", bus.task_state("task_1"))
EOF
python -m harness verify demo.jsonl     # ok: 7 entries, chain intact   (exit 0)
```

Kết quả `deliveries: 5 | state: paused_budget`. Hai agent trả lời nhau vô hạn nhưng bị dừng ở hop 4; task chờ chủ dự án nới ngân sách.

Sửa một dòng log rồi kiểm tra lại (lệnh `sed` dưới đây dành cho macOS; trên Linux bỏ `''`):

```bash
sed -i '' 's/"hop":2/"hop":9/' demo.jsonl
python -m harness verify demo.jsonl     # log_corrupt: line 3: hash mismatch   (exit 1)
rm demo.jsonl
```

**2. Policy Engine và Approval Queue quyết định từng hành động.**

```bash
python - <<'EOF'
import pathlib, tempfile
from harness.approvals import ApprovalQueue
from harness.auditlog import AuditLog
from harness.policy import load_policy
from harness.policy_engine import EngineContext, decide
from harness.roles import Role
from harness.schema import AgentAction

ws = pathlib.Path(tempfile.mkdtemp())
(ws / "workspace" / "src").mkdir(parents=True)
(ws / "workspace" / "src" / "a.py").write_text("x")
policy = load_policy("policy/default.yaml")
ctx = EngineContext(agent_id="coder_1", role=Role.CODER, task_id="task_1")

def show(action):
    d = decide(policy, ws, ctx, action)
    print(action.action, action.args, "->", d.verdict.value, d.rule.value)
    return d

show(AgentAction("fs.read", {"path": "workspace/src/a.py"}))             # ALLOW
show(AgentAction("fs.read", {"path": "policy/default.yaml"}))            # DENY forbidden_zone
show(AgentAction("fs.write", {"path": "../escape.txt", "content": "x"})) # DENY bad_input
show(AgentAction("shell.run", {"command": ["pytest", "-q; rm -rf /"]}))  # DENY command_not_allowed
show(AgentAction("role.grant", {}))                                      # DENY hard_denied

delete = AgentAction("fs.delete", {"path": "workspace/src/a.py"})
ask = show(delete)                                                       # ASK_HUMAN needs_approval
queue = ApprovalQueue(AuditLog(ws / "audit.jsonl"), ws)
ticket = queue.submit(ctx, delete, ask)
queue.approve(ticket.action_id, "owner")                                 # chủ dự án duyệt
approved = queue.consume(ticket.action_id, ctx, delete)                  # True, đúng một lần
print("approved:", approved, "| dùng lại:", queue.consume(ticket.action_id, ctx, delete))
print("sau duyệt:", decide(policy, ws, ctx, delete, approved=approved).verdict.value)   # ALLOW
EOF
```

Bản duyệt gắn với hash của đúng `args` đã đề xuất: đổi một ký tự thì `consume` trả `False`.

## Cấu trúc thư mục

```
harness/
  schema.py        kiểm tra dữ liệu thô của agent (message, action)
  auditlog.py      audit log chỉ ghi thêm, chuỗi băm, verify, che secret
  roles.py         4 role và bảng ai được gửi cho ai
  adapter.py       AgentAdapter, AgentContext        mock.py  agent giả theo kịch bản
  bus.py           bus tin nhắn: định tuyến, taint, hop limit, pause/resume/kill
  policy.py        đọc và kiểm tra file policy YAML
  normalize.py     chuẩn hóa đường dẫn, lệnh, URL; kiểm tra IP công cộng
  policy_engine.py decide(): ALLOW / DENY / ASK_HUMAN / PAUSED_BUDGET
  approvals.py     hàng đợi duyệt của chủ dự án, grant, cooldown
  __main__.py      python -m harness verify <log>
policy/default.yaml   quyền của từng role (deny-by-default)
tests/                mỗi chủ đề một file test_*.py
```

## Bốn role và policy

Quyền nằm trong `policy/default.yaml`; agent không sửa được file này (harness từ chối file mà group hoặc người khác ghi được).

| | Lead | Coder | Doc Reader | Verifier |
| --- | --- | --- | --- | --- |
| Vai trò | chia việc, tổng hợp | viết, sửa code | đọc tài liệu, tóm tắt | review, chạy test |
| Ghi file | cấm | `workspace/src`, `workspace/tests` | cấm | cấm |
| Lệnh | cấm | `pytest`, `ruff`, `python -m build` | cấm | `pytest` |
| Mạng | cấm | cấm | domain trong allowlist | cấm |
| Cần chủ dự án duyệt | xin thêm quyền | `fs.delete`, `pkg.install`, `git.commit` | domain mới | không |

Bảy action không bao giờ cấp được cho agent (`git.merge`, `git.push`, `policy.change`, `role.grant`, `secrets.read`, `env.read`, `sandbox.escape`).

## Bảo mật: những gì đã được chặn

Có test tự động cho: giả danh `from` hoặc gửi tin `control` (agent không gửi được), hai agent trả lời nhau vô hạn (hop limit, hàng đợi có giới hạn), ghi ra ngoài workspace bằng `..` hoặc symlink, đọc vùng của harness (policy, log, secrets), né allowlist lệnh bằng `;` `&&` `$(...)` (lệnh là danh sách, không qua shell), URL dạng `user@host` hoặc IP nội bộ, tên miền phân giải ra địa chỉ nội bộ, đổi tham số sau khi đã được duyệt, spam hàng đợi duyệt. Tên miền lạ không bị phân giải DNS trước khi được duyệt (tránh rò dữ liệu qua tên miền con).

## Giới hạn đã biết

- Xóa các dòng cuối audit log chưa phát hiện được (cần lưu hash cuối ra nơi khác); ai tự tính lại toàn bộ hash cũng qua mặt được `verify`.
- `AuditLog` chưa an toàn khi nhiều thread cùng ghi.
- Còn khe hở TOCTOU giữa lúc kiểm tra đường dẫn và lúc mở file; chưa có sandbox, nên `shell.run`, `net.fetch`, `pkg.install`, `git.commit` sẽ chỉ là bản giả lập ở Giai đoạn 2.
- Hàng đợi duyệt chỉ nằm trong RAM: thoát chương trình thì mất yêu cầu chờ (coi như bị từ chối).
- Chưa có `pause all`, trạng thái task `killed`, ngân sách theo token hoặc thời gian.

## Cách phát triển dự án

Code và test được viết theo vòng: **viết test đỏ trước, viết code cho xanh, rồi phá cố ý** (đổi hoặc bỏ một dòng, test phải đỏ) để chắc test thật sự bảo vệ được code. Phần lớn code Giai đoạn 1 và 2 do AI viết theo từng bước có chủ dự án duyệt; chủ dự án tự đọc lại và tự commit.

Phong cách code: giữa hai hàm chỉ cách 1 dòng trống; mọi dòng `import` liền nhau thành một khối.

Tài liệu thiết kế chi tiết (spec, threat model, quyết định, tiến độ từng bước) nằm trong `PLAN.md`, `CLAUDE.md` và `.claude/docs/` ở thư mục làm việc của tác giả; các file này có trong `.gitignore` nên không đi theo repo.
