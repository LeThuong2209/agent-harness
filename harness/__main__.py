import os
import sys
from harness.approvals import ApprovalError, ApprovalQueue
from harness.auditlog import AuditLog, AuditLogError, chain_summary, parse_anchor
from harness.bus import Bus, BusError, TurnCancels
from harness.console import Console, ScenarioError, apply_overrides, build_adapter, load_scenario, start_reader
from harness.gateway import GatewayError, ToolGateway
from harness.llm import AdapterError
from harness.policy import PolicyError, load_policy
from harness.sandbox import SandboxError
from harness.sandbox_config import load_sandbox
from harness.schema import SchemaError

USAGE = (
    "usage: python -m harness verify <log> [--anchor <N>:<HASH>] [--milestones]\n"
    "       python -m harness run <policy> --scenario <file> [--log <file>] [--workspace <dir>]\n"
    "                             [--model <agent>=<model>]... [--effort <agent>=<level>]... [--log-content] [--sandbox]"
)
DEFAULT_LOG = "audit/run.log"
_OPTIONS = ("--scenario", "--log", "--workspace")
_LOG_CONTENT = "--log-content"
_SANDBOX = "--sandbox"
_OVERRIDES = {"--model": "models", "--effort": "efforts"}

def _override(text, seen):
    """`agent=giá trị` -> (agent, giá trị), hoặc None nếu sai dạng hay đặt hai lần cho một agent."""
    agent, sep, value = text.partition("=")
    if not (sep and agent and value) or agent in seen:
        return None
    return agent, value

def _parse_run(argv):
    """Trả về (policy, {option: giá trị}, {"models": {...}, "efforts": {...}}) hoặc None nếu dòng lệnh sai."""
    policy, options = None, {}
    overrides = {"models": {}, "efforts": {}}
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in (_LOG_CONTENT, _SANDBOX):
            if arg in options:
                return None
            options[arg] = True
            i += 1
        elif arg in _OPTIONS or arg in _OVERRIDES:
            if i + 1 >= len(argv) or arg in options:
                return None
            if arg in _OVERRIDES:
                target = overrides[_OVERRIDES[arg]]
                pair = _override(argv[i + 1], target)
                if pair is None:
                    return None
                target[pair[0]] = pair[1]
            else:
                options[arg] = argv[i + 1]
            i += 2
        elif arg.startswith("--") or policy is not None:
            return None
        else:
            policy = arg
            i += 1
    if policy is None or "--scenario" not in options:
        return None
    return policy, options, overrides

def _parse_verify(argv):
    """Trả về (log, anchor hoặc None, milestones) hoặc None nếu đối số sai. Cờ đứng trước hay sau đường dẫn đều được."""
    path, anchor, milestones = None, None, False
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--anchor":
            if anchor is not None or i + 1 >= len(argv):
                return None
            try:
                anchor = parse_anchor(argv[i + 1])
            except AuditLogError:
                return None
            i += 2
        elif arg == "--milestones":
            if milestones:
                return None
            milestones = True
            i += 1
        elif arg.startswith("--") or path is not None:
            return None
        else:
            path = arg
            i += 1
    return None if path is None else (path, anchor, milestones)

def _verify(argv):
    parsed = _parse_verify(argv)
    if parsed is None:
        print(USAGE, file=sys.stderr)
        return 2
    path, anchor, milestones = parsed
    try:
        summary = chain_summary(path, anchor, milestones)
    except AuditLogError as exc:
        # Chỉ in mã lỗi và vị trí, không chép nội dung dòng log.
        print(exc, file=sys.stderr)
        return 1
    except OSError:
        print("error: cannot read the log file", file=sys.stderr)
        return 2
    # Chỉ in sau khi mọi kiểm tra đã đạt: lỗi không để lại kết quả từng phần.
    print(f"ok: {summary.count} entries, chain intact")
    print(f"last_hash: {summary.last_hash}")
    if anchor is not None:
        if summary.after_anchor == 0:
            print(f"anchor: ok, {anchor[0]} matched, log ends at the anchor")
        else:
            print(f"anchor: ok, {anchor[0]} matched, {summary.after_anchor} entries after the anchor are not covered")
    for seq, digest in summary.milestones:
        print(f"milestone {seq} {digest}")
    return 0

def _print_milestone(seq, digest):
    """Mốc in ngay lúc chạy; chủ dự án lưu bản độc lập. Mốc chỉ bắt được cắt đuôi khi log còn ít dòng hơn `seq` của mốc."""
    print(f"milestone {seq} {digest}", flush=True)

def _open_log(path):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    return AuditLog(path, on_milestone=_print_milestone)

def _build(policy_path, options, overrides):
    """Dựng log, gateway, bus và đăng ký agent theo scenario. Lỗi cấu hình ném ra cho `_run` báo."""
    policy = load_policy(policy_path)
    scenario = load_scenario(options["--scenario"])
    workspace = options.get("--workspace", ".")
    # Sandbox dựng trước khi mở log: cấu hình sai thì dừng, không để lại gì và không bao giờ chạy lệnh trên máy.
    sandbox = load_sandbox(policy_path, workspace, policy.forbidden_paths) if _SANDBOX in options else None
    log = _open_log(options.get("--log", DEFAULT_LOG))
    gateway = ToolGateway(policy, workspace, ApprovalQueue(log, workspace), log, sandbox=sandbox)
    turns = TurnCancels()
    bus = Bus(log, gateway=gateway, log_content=_LOG_CONTENT in options, turns=turns)
    adapters = {}
    for spec in scenario.agents:
        role_policy = policy.roles.get(spec.role)
        actions = () if role_policy is None else role_policy.actions
        adapters[spec.agent_id] = build_adapter(spec, log=log, actions=actions)
        bus.register(spec.agent_id, spec.role, adapters[spec.agent_id])
    apply_overrides(adapters, log, overrides["models"], overrides["efforts"])
    for task in scenario.tasks:
        bus.post_human(task.to, task.body, task.task_id)
        if task.time_limit is not None:
            bus.set_task_time_limit(task.task_id, task.time_limit)
    return bus, gateway, log, adapters, turns

def _run(argv):
    parsed = _parse_run(argv)
    if parsed is None:
        print(USAGE, file=sys.stderr)
        return 2
    try:
        bus, gateway, log, adapters, turns = _build(*parsed)
    except (PolicyError, ScenarioError, AuditLogError, GatewayError, ApprovalError, BusError, SchemaError, AdapterError,
            SandboxError) as exc:
        # Chỉ in mã lỗi: các lỗi này không chép nội dung file hay nội dung agent.
        print(exc, file=sys.stderr)
        return 2
    except OSError:
        print("error: cannot open the log file", file=sys.stderr)
        return 2
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(errors="replace")
    console = Console(bus, gateway, log, sys.stdout, adapters, turns=turns)
    return console.serve(start_reader(sys.stdin, console.urgent))

def main(argv):
    if len(argv) >= 2 and argv[0] == "verify":
        return _verify(argv[1:])
    if argv and argv[0] == "run":
        return _run(argv[1:])
    print(USAGE, file=sys.stderr)
    return 2

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
