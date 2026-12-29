# Agent Is Talkative

Một nơi cho nhiều AI agents: các agent trò chuyện với nhau và cùng viết code.  **Quy tắc**: agent chỉ đề xuất hành động; harness kiểm tra, quyết định và thực thi. Không có thay đổi quan trọng nào xảy ra khi chủ dự án chưa cho phép.

> Trạng thái: đang phát triển (xong cả 5 giai đoạn theo kế hoạch, gồm red team). Chạy được với agent giả và với model thật (Claude Code CLI, Codex CLI, Ollama): có console điều khiển, bản nháp theo task, duyệt diff trước khi áp dụng, rollback, và `shell.run` trong container Docker khi bật `--sandbox`. `net.fetch` chỉ tải thật khi bật `--net`; `pkg.install`, `git.commit` vẫn là bản giả lập.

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
                               └─ action đề xuất ──▶ Tool Gateway ──▶ Policy Engine: ALLOW / DENY / ASK_HUMAN / PAUSED_BUDGET
                                                          │ ASK_HUMAN ──▶ Approval Queue ──▶ chủ dự án duyệt (qua bus)
                                                          └─ ALLOW ──▶ Gateway thực thi (ghi `decided` trước, rồi chạy)
                               ◀── tin `result` (từ id `harness`) về đúng agent đã đề xuất ◀──┘
mọi bước ──▶ Audit log (JSON từng dòng, chuỗi băm SHA-256)
```

## Tiến độ

| Giai đoạn | Nội dung | Trạng thái |
| --- | --- | --- |
| 0 | Spec và threat model | Xong |
| 1 | Lõi với agent giả: schema, audit log, bus, mock, hop limit, pause/kill, lệnh `verify` | Xong |
| 2 | Policy YAML, Policy Engine, Approval Queue, Tool Gateway, console điều khiển, adapter model thật (Claude CLI, Codex CLI, Ollama), test threat model | Xong |
| 3 | Sandbox Docker (tắt mặc định), bản nháp theo task, xem và áp dụng diff, checkpoint, rollback | Phần code xong |
| 4 | Đa agent: Lead kết thúc task, trần số lần gọi, Verifier trong `changes`/`apply`, `net.fetch` thật (`--net`) | Phần code xong; còn một vòng đủ bốn agent thật |
| 5 | Red team và test tự động cho đủ 10 kịch bản threat model | Xong |

Hiện có 7359 test (7358 xanh, 1 `xfail` chủ ý: xóa các dòng cuối audit log chưa phát hiện được, xem "Giới hạn đã biết").

## Cài đặt và chạy test

Cần Python 3.13 (đã dùng trên macOS).

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q          # mong đợi: 7358 passed, 1 xfailed (khoảng 4 đến 5 phút)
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

**3. Bus + Tool Gateway: agent giả đọc một file rồi xin xóa nó; chủ dự án duyệt.**

```bash
python - <<'EOF'
import json, pathlib, tempfile
from harness.approvals import ApprovalQueue
from harness.auditlog import AuditLog, verify
from harness.bus import Bus
from harness.gateway import ToolGateway
from harness.mock import MockAgent
from harness.policy import load_policy
from harness.roles import Role

ws = pathlib.Path(tempfile.mkdtemp())
(ws / "workspace" / "src").mkdir(parents=True)
(ws / "workspace" / "src" / "a.py").write_text("print('hi')")
log = AuditLog(ws / "audit.jsonl")
gateway = ToolGateway(load_policy("policy/default.yaml"), ws, ApprovalQueue(log, ws), log)
bus = Bus(log, gateway=gateway)
act = lambda name, **args: {"kind": "action", "action": name, "args": args}
script = {"go": [act("fs.read", path="workspace/src/a.py"), act("fs.delete", path="workspace/src/a.py")]}
coder = MockAgent(lambda m, c: script.get(m.body, []))
bus.register("coder_1", Role.CODER, coder)
bus.post_human("coder_1", "go", task_id="task_1")
bus.run()
reply = json.loads(coder.received[1][0].body)           # kết quả fs.read, gửi lại cho agent
print("đọc:", reply["status"], repr(reply["data"]))      # đọc: executed "print('hi')"
print(bus.task_state("task_1"), bus.pending_approvals()) # waiting_approval ['act_001']
print((ws / "workspace/src/a.py").exists())              # True: chưa có gì bị xóa
bus.approve(bus.pending_approvals()[0], "owner")         # chủ dự án duyệt; Gateway chạy tiếp
bus.run()
print((ws / "workspace/src/a.py").exists(), bus.task_state("task_1"))   # False running
print(verify(ws / "audit.jsonl"), "dòng log, chuỗi nguyên vẹn")
EOF
```

Mọi kết quả `fs.read` mang nhãn `untrusted_data`; đọc file khớp `taint_on_read` trong policy (mặc định `docs/**`, `snapshots/**`) thì task bị taint và mọi `shell.run` sau đó phải xin duyệt. Trước khi xóa, Gateway lưu bản cũ vào `.harness/undo/` (vùng agent không tới được).

**4. Phiên có console: Coder giả viết file vào bản nháp, Lead giả kết thúc task, chủ dự án xem rồi áp dụng.**

```bash
mkdir -p harness-demo/workspace/src && cat > harness-demo/scenario.yaml <<'YAML'
version: 1
agents:
  - id: coder_1
    role: coder
    kind: mock
    script:
      - - {kind: action, action: fs.write, args: {path: workspace/src/hello.py, content: "print('hello')\n"}}
        - {kind: message, to: lead_1, type: report, body: hello.py is ready}
  - id: lead_1
    role: lead
    kind: mock
    script:
      - - {kind: action, action: task.report, args: {body: hello.py was written}}
tasks:
  - {to: coder_1, task_id: task_1, body: write hello.py, max_calls: 6}
YAML
chmod 600 harness-demo/scenario.yaml
python -m harness run policy/team.yaml --scenario harness-demo/scenario.yaml --workspace harness-demo --log harness-demo/audit/run.log
```

Đợi dòng `report task_1 ...` rồi gõ `changes task_1`, `apply task_1`, `quit`. Gõ `help` để xem mọi lệnh. Thêm `--tui` vào lệnh `run` để có giao diện chia ô (hội thoại, chờ duyệt, hạn mức, kết quả); ở đó mọi lệnh bắt đầu bằng `/`, ví dụ `/approve act_001`, `/quit`. Lệnh `answer` hiện lại câu trả lời cuối của agent. Lỡ thoát khi chưa `apply` thì chạy lại đúng lệnh cũ kèm `--resume <task>`: bản nháp được nhận lại, agent không bị gọi lại từ đầu. Khi console in `approval needed: act_...`, trả lời bằng `approve <id>` hoặc `deny <id>`; agent đó chờ tới lúc bạn trả lời. Mỗi task đặt được `max_calls` (số lần gọi agent), `max_tokens` (tổng token vào và ra của mọi agent), `time_limit` (giây) và `max_hop` (số lượt chuyển tin, mặc định 10; nhóm bốn agent nên để 20). Dùng model thật thì đổi `kind: mock` thành `ollama`, `claude-cli` hoặc `codex-cli` kèm `options` (`model`; hai CLI cần thêm `effort`); lần gọi model sẽ tính vào hạn mức của bạn. Xong thì xóa `harness-demo/`.

**5. Giao việc bằng lời, không viết kịch bản cho từng task.** Viết `harness.yaml` một lần trong thư mục dự án:

```yaml
version: 1
policy: ../policy/dev-review.yaml      # tính từ thư mục chứa tệp này
agents:                                # như trong kịch bản
  - {id: lead_1, role: lead, kind: codex-cli, options: {model: gpt-6.2-sol, effort: medium, max_calls: 60}}
  - {id: coder_1, role: coder, kind: claude-cli, options: {model: claude-sonnet-5-6, effort: medium, max_calls: 60}}
new_task:                              # mọi việc mới đều nhận các trần và quy trình này
  to: lead_1
  max_calls: 14
  max_tokens: 50000
  max_hop: 20
  time_limit: 900
  rules: |
    lead_1 gives the work to coder_1, checks the changed files, then ends the task with a report.
```

Chạy `chmod 600 <thư mục>/harness.yaml`, rồi `python -m harness work <thư mục>` và gõ `/new Thêm nút Clear vào form`. Yêu cầu dài thì viết ra tệp và thêm `--task-file yeu-cau.md`. `/new` tự kèm tên các tệp mà agent được đọc, nên không cần gõ đường dẫn. `/usage` cho biết từng model đã dùng bao nhiêu token. Harness từ chối chạy nếu policy cho agent đọc hay ghi `harness.yaml`.

### Lệnh `harness` trong dự án bất kỳ

Nối lệnh một lần (đứng ở thư mục này): `ln -s "$PWD/bin/harness" ~/.local/bin/harness`. Sau đó:

```bash
cd ~/du-an-cua-ban
harness            # lần đầu: hiện cấu hình đề xuất, hỏi, ghi rồi mở; các lần sau mở luôn
harness init       # chỉ tạo harness.yaml và harness.policy.yaml
harness verify .harness/audit/work.log
```

Harness dò thư mục (không gọi model) để đề xuất agent được đọc và sửa ở đâu. Hãy đọc danh sách đó trước khi gõ `y`: tệp bí mật chỉ được nhận ra theo tên. Tệp đã có không bao giờ bị ghi đè.

Hai cờ bật hành động thật: `--sandbox` cho `shell.run` chạy trong Docker (cần `sandbox.yaml` cạnh file policy), `--net` cho `net.fetch` tải trang web (trong `policy/team.yaml` chỉ Doc Reader có quyền, chỉ với `docs.python.org`).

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
  gateway.py       Tool Gateway: nơi duy nhất thực thi, undo, ngân sách tool
  console.py       console của chủ dự án, đọc scenario      project.py  đọc `harness.yaml`
  llm.py ollama.py claude_cli.py codex_cli.py   adapter model thật
  snapshot.py draft.py review.py checkpoint.py  bản nháp, diff, áp dụng, rollback
  sandbox.py sandbox_config.py                  chạy lệnh trong container Docker
  fetch.py         tải một trang web cho net.fetch (chỉ https, chỉ chữ)
  text.py          làm sạch chữ trước khi in ra terminal
  style.py         màu, bảng và dòng hoạt động khi chạy trong terminal (NO_COLOR=1 để tắt màu)
  tui.py           giao diện chia ô của `run --tui`
  __main__.py      python -m harness verify | run | rollback | sandbox-status | sandbox-recover
policy/default.yaml   quyền của từng role, vùng cấm, taint_on_read (deny-by-default)
policy/dev-review.yaml  policy cho hai agent (Coder, Lead)      policy/team.yaml  policy cho bốn agent
sandbox/              Dockerfile của image chạy test
tests/                mỗi chủ đề một file test_*.py
tools/fetch_check.py  kiểm chứng net.fetch với mạng thật (chạy tay)      tools/sandbox_check.py  kiểm chứng Docker thật
tools/mutate.py       phá cố ý: sửa một dòng, test phải đỏ, tự khôi phục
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

Khóa tùy chọn `taint_on_read` ở cấp cao nhất của policy liệt kê các mẫu đường dẫn mà đọc vào thì task bị taint (nội dung không đáng tin, nên `shell.run` phải xin duyệt).

## Bảo mật: những gì đã được chặn

Có test tự động cho: giả danh `from` hoặc gửi tin `control` (agent không gửi được), giả danh người gửi `harness`, hai agent trả lời nhau vô hạn (hop limit, hàng đợi có giới hạn, kết quả action cũng tính hop), ghi ra ngoài workspace bằng `..` hoặc symlink (Gateway mở file từng cấp bằng `dir_fd` và `O_NOFOLLOW`, từ chối cả symlink trong workspace, hardlink và FIFO, và phát hiện file bị đổi giữa lúc kiểm tra và lúc mở), đọc vùng của harness (policy, log, secrets, `.harness`), prompt injection qua tài liệu (nhãn `untrusted_data`, taint, thu hồi grant), ghi log lỗi (không ghi được thì không chạy, hoặc Gateway dừng nhận việc), né allowlist lệnh bằng `;` `&&` `$(...)` (lệnh là danh sách, không qua shell), URL dạng `user@host` hoặc IP nội bộ, tên miền phân giải ra địa chỉ nội bộ, đổi tham số sau khi đã được duyệt, spam hàng đợi duyệt. Tên miền lạ không bị phân giải DNS trước khi được duyệt (tránh rò dữ liệu qua tên miền con).

## Giới hạn đã biết

- Xóa các dòng cuối audit log chỉ phát hiện được khi bạn lưu mốc `anchor` ở nơi khác và chạy `verify --anchor`; ai tự tính lại toàn bộ hash cũng qua mặt được `verify`.
- Bus và Gateway chỉ chạy một luồng; các agent làm lần lượt, không song song.
- Khe hở TOCTOU đã thu hẹp (`dir_fd`, `O_NOFOLLOW`) nhưng chưa xóa hẳn. Không có `--sandbox` thì `shell.run` chỉ là giả lập; không có `--net` thì `net.fetch` cũng vậy; `pkg.install`, `git.commit` luôn là giả lập.
- Adapter Codex CLI đã tắt công cụ shell; harness cũng bỏ các công cụ phụ khỏi danh mục model, chỉ còn `tool_search`; kiểm lại sau mỗi lần Codex cập nhật (`python -m tools.codex_tools_check`).
- Hàng đợi duyệt chỉ nằm trong RAM: thoát chương trình thì mất yêu cầu chờ (coi như bị từ chối). Bản nháp chưa áp dụng thì phiên sau chỉ bỏ được, không áp dụng được.
- `fs.read` trả tối đa 20.000 ký tự mỗi lần; phần sau đọc tiếp bằng `offset`. Thư mục `.harness/undo` và kho checkpoint có trần dung lượng nhưng chưa tự dọn.
- Chưa có trần theo token (đã có trần theo thời gian và số lần gọi cho mỗi task).

## Cách phát triển dự án

Code và test được viết theo vòng: **viết test đỏ trước, viết code cho xanh, rồi phá cố ý** (đổi hoặc bỏ một dòng, test phải đỏ; xem `tools/mutate.py`) để chắc test thật sự bảo vệ được code. Phần lớn code do AI viết theo từng bước có chủ dự án duyệt; chủ dự án tự đọc lại và tự commit.

Phong cách code: giữa hai hàm chỉ cách 1 dòng trống; mọi dòng `import` liền nhau thành một khối.

Tài liệu thiết kế chi tiết (spec, threat model, quyết định, tiến độ từng bước) nằm trong `PLAN.md`, `CLAUDE.md` và `.claude/docs/` ở thư mục làm việc của tác giả; các file này có trong `.gitignore` nên không đi theo repo.
