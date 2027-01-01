import contextlib
import fcntl
import io
import os
import queue
import re
import stat
import sys
import time
import weakref
from dataclasses import replace
from harness.approvals import ApprovalError, ApprovalQueue
from harness.auditlog import AuditLog, AuditLogError, chain_summary, parse_anchor
from harness.bus import HUMAN_ID, Bus, BusError, TurnCancels
from harness.console import Console, ScenarioError, apply_overrides, build_adapter, error_lines, kept_lines, load_scenario, set_limits, start_reader
from harness.fetch import fetch
from harness.gateway import GatewayError, ToolGateway
from harness.llm import AdapterError
from harness.policy import PolicyError, load_policy
from harness.project import FILE, check_exposure, load_project, read_task_text, shares_policy
from harness.sandbox import SandboxError
from harness.sandbox_config import load_sandbox
from harness.schema import SchemaError
from harness.style import Activity, WatchedGateway, WatchedTurns, style_for
from harness.text import sanitize
from harness import tui

USAGE = (
    "usage: python -m harness verify <log> [--anchor <N>:<HASH>] [--milestones]\n"
    "       python -m harness run <policy> --scenario <file> [--log <file>] [--workspace <dir>]\n"
    "                             [--model <agent>=<model>]... [--effort <agent>=<level>]... [--log-content] [--sandbox] [--net] [--draft | --no-draft] [--tui]\n"
    "                             [--resume <task>[@<draft>]]\n"
    "       python -m harness work <folder> [--task-file <file>] [--no-tui] [--log <file>] [--resume <task>[@<draft>]]\n"
    "                             [--model ...] [--effort ...] [--log-content] [--sandbox] [--net] [--no-draft]   (reads <folder>/harness.yaml)\n"
    "       python -m harness sandbox-status <policy> [--workspace <dir>]\n"
    "       python -m harness sandbox-recover <policy> [--workspace <dir>] [--log <file>] [--include-unknown]\n"
    "       python -m harness rollback <policy> <checkpoint> [--workspace <dir>] [--log <file>]"
)
DEFAULT_LOG = "audit/run.log"
_RECOVER_LOG = "audit/sandbox-recover.log"
_ROLLBACK_LOG = "audit/rollback.log"
_WORK_LOG = "audit/work.log"
_RESUME = "--resume"
_OPTIONS = ("--scenario", "--log", "--workspace", _RESUME)
_RESUMED = re.compile(r"([A-Za-z0-9_.-]{1,64})(?:@([0-9a-f]{16}))?")
_LOG_CONTENT = "--log-content"
_SANDBOX = "--sandbox"
_NET = "--net"
_DRAFT = "--draft"  # mặc định; vẫn nhận để lệnh cũ chạy được
_NO_DRAFT = "--no-draft"
_TUI = "--tui"
_NO_TUI = "--no-tui"
_TASK_FILE = "--task-file"
# Khóa nội bộ của `options`, không phải cờ.
_PROJECT = "project"
_GOAL = "goal"
_NOTES = "notes"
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
        if arg in (_LOG_CONTENT, _SANDBOX, _NET, _DRAFT, _NO_DRAFT, _TUI):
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
    if policy is None or "--scenario" not in options or (_DRAFT in options and _NO_DRAFT in options):
        return None
    if _RESUME in options and (_NO_DRAFT in options or not _RESUMED.fullmatch(options[_RESUME]) or options[_RESUME].startswith("-")):
        return None
    return policy, options, overrides

def _parse_work(argv):
    """Trả về (thư mục, options, overrides) như `_parse_run`, hoặc None nếu dòng lệnh sai."""
    rest, extra = [], {}
    args = iter(argv)
    for arg in args:
        if arg in ("--scenario", "--workspace", _TUI) or (arg in (_NO_TUI, _TASK_FILE) and arg in extra):
            return None
        if arg == _NO_TUI:
            extra[arg] = True
        elif arg == _TASK_FILE:
            extra[arg] = next(args, None)
            if not extra[arg]:
                return None
        else:
            rest.append(arg)
    parsed = _parse_run([*rest, "--scenario", FILE])
    if parsed is None or (_TASK_FILE in extra and _RESUME in parsed[1]):
        return None
    parsed[1].update(extra)
    if _NO_TUI not in extra:
        parsed[1][_TUI] = True
    return parsed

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
    # Giữ khóa tới hết phiên: hai tiến trình cùng ghi một log sẽ làm hỏng chuỗi hash.
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NONBLOCK, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        log = AuditLog(path, on_milestone=_print_milestone)
    except BaseException as exc:
        os.close(fd)
        if isinstance(exc, BlockingIOError):
            raise AuditLogError("busy", "the log is in use by another process") from None
        raise
    weakref.finalize(log, os.close, fd)
    return log

def _parse_sandbox(argv):
    recovering = argv[0] == "sandbox-recover"
    options = {}
    policy = None
    args = iter(argv[1:])
    for arg in args:
        if arg in options:
            return None
        if arg == "--workspace" or (recovering and arg == "--log"):
            value = next(args, None)
            if not value or value.startswith("-"):
                return None
            options[arg] = value
        elif recovering and arg == "--include-unknown":
            options[arg] = True
        elif not arg or arg.startswith("-") or policy is not None:
            return None
        else:
            policy = arg
    return (policy, options) if policy else None

def _counts(entries):
    return {"same": len(entries.same), "other": len(entries.other), "unknown": len(entries.unknown)}

def _print_names(group, names):
    print(group, len(names))
    for name in names:
        print("  " + "".join(c if c.isprintable() else ascii(c)[1:-1] for c in name))

def _sandbox_status(sandbox):
    entries = sandbox.pending_by_endpoint()
    print("note: pending entries may include an active run", file=sys.stderr)
    for group in _counts(entries):
        _print_names(group, getattr(entries, group))
    try:
        names = sandbox.strays()
    except (SandboxError, OSError):
        print("strays unavailable")
    else:
        _print_names("strays", names)
    return 0

def _recover_logged(sandbox, log, include_unknown):
    before = sandbox.pending_by_endpoint()
    log.append("sandbox_recover_started", {"include_unknown": include_unknown, **_counts(before)})
    error = None
    try:
        sandbox.recover(include_unknown=include_unknown)
    except SandboxError as exc:
        error = exc.code
    except OSError:
        error = "sandbox_unavailable"
    # Backend có thể dừng giữa chừng. Đối chiếu sổ để thấy cả phần đã dọn trước lỗi.
    try:
        after = sandbox.pending_by_endpoint()
    except (OSError, SandboxError, ValueError):
        counts = dict.fromkeys(_counts(before))
        resolved = None
        error = error or "sandbox_unavailable"
    else:
        counts = _counts(after)
        eligible = set(before.same)
        if include_unknown:
            eligible.update(before.unknown)
        resolved = [] if error == "busy" else sorted(eligible.difference(after.same, after.other, after.unknown))
        if not error and any(counts.values()):
            error = "cleanup_pending"
    failed_log = False
    try:
        log.append("sandbox_recover_finished", {"include_unknown": include_unknown, **counts,
                                               "resolved": resolved, "error": error})
    except (AuditLogError, OSError, ValueError):
        failed_log = True
        print("log error after recovery: final event may be missing", file=sys.stderr)
    print("resolved", len(resolved) if resolved is not None else "unavailable")
    for group, count in counts.items():
        print(group, count if count is not None else "unavailable")
    if error:
        print(error, file=sys.stderr)
    return 1 if failed_log or error else 0

def _with_log(path, run):
    """Chạy `run(AuditLog)` khi giữ khóa của tệp log. Lỗi thì in lý do và trả 1."""
    # Khóa trước khi AuditLog đọc đầu chuỗi và giữ đến khi ghi xong sự kiện cuối.
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("not a regular log file")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print("busy: the log is in use", file=sys.stderr)
                return 1
            return run(AuditLog(path))
        finally:
            os.close(fd)
    except (OSError, AuditLogError, ValueError):
        print("error: cannot read or write the log or the harness state", file=sys.stderr)
        return 1

def _sandbox_command(argv):
    parsed = _parse_sandbox(argv)
    if parsed is None:
        print(USAGE, file=sys.stderr)
        return 2
    policy_path, options = parsed
    try:
        policy = load_policy(policy_path)
        sandbox = load_sandbox(policy_path, options.get("--workspace", "."), policy.forbidden_paths)
    except (PolicyError, SandboxError) as exc:
        print(exc, file=sys.stderr)
        return 2
    except OSError:
        print("error: cannot read sandbox configuration", file=sys.stderr)
        return 2
    try:
        if argv[0] == "sandbox-status":
            return _sandbox_status(sandbox)
        return _with_log(options.get("--log", _RECOVER_LOG),
                         lambda log: _recover_logged(sandbox, log, "--include-unknown" in options))
    except (SandboxError, OSError, ValueError):
        print("error: cannot read sandbox ledger", file=sys.stderr)
        return 1

def _parse_rollback(argv):
    """Trả về (policy, checkpoint, {option: giá trị}) hoặc None nếu dòng lệnh sai."""
    names, options = [], {}
    args = iter(argv)
    for arg in args:
        if arg in ("--workspace", "--log"):
            value = next(args, None)
            if arg in options or not value or value.startswith("-"):
                return None
            options[arg] = value
        elif not arg or arg.startswith("-"):
            return None
        else:
            names.append(arg)
    return (*names, options) if len(names) == 2 else None

def _rollback(argv):
    """Rollback ngoài phiên, ví dụ khi phiên trước đã chết. Cùng đường đi và cùng kiểm tra như lệnh trong phiên."""
    parsed = _parse_rollback(argv)
    if parsed is None:
        print(USAGE, file=sys.stderr)
        return 2
    policy_path, checkpoint_id, options = parsed
    try:
        policy = load_policy(policy_path)
    except PolicyError as exc:
        print(exc, file=sys.stderr)
        return 2
    except OSError:
        print("error: cannot read the policy", file=sys.stderr)
        return 2
    workspace = options.get("--workspace", ".")

    def run(log):
        try:
            gateway = ToolGateway(policy, workspace, ApprovalQueue(log, workspace), log)
            files = gateway.rollback(checkpoint_id, HUMAN_ID)
            kept = gateway.kept_folders(checkpoint_id)
        except ValueError as exc:
            print("\n".join(error_lines(exc)), file=sys.stderr)
            return 1
        print("\n".join([f"ok rollback {checkpoint_id} files={files}", *kept_lines(kept)]))
        return 0

    return _with_log(options.get("--log", _ROLLBACK_LOG), run)

def _announce(gateway, mark):
    """Báo thứ phiên trước để lại. Chỉ cảnh báo: không tự khôi phục, không tự xóa."""
    try:
        left = gateway.leftovers()
    except ValueError:
        print("warning: cannot read what earlier sessions left in .harness", file=sys.stderr)
        return
    if left.drafts:
        names = ", ".join(f"{name} ({left.drafts.count(name)})" for name in sorted(set(left.drafts)))
        print(f"note: drafts of earlier sessions: {names}; go on with {_RESUME} <task>, or remove with {mark}discard <task>", file=sys.stderr)
    if left.unknown:
        print(f"note: {left.unknown} unnamed drafts of earlier sessions in .harness/drafts", file=sys.stderr)
    if left.checkpoints:
        print(f"warning: unfinished checkpoints: {', '.join(left.checkpoints)}; apply is blocked, use {mark}rollback <checkpoint>", file=sys.stderr)

def _resume(gateway, bus, task_id, draft_id, mark):
    try:
        resumed = bus.resume_draft(task_id, draft_id, HUMAN_ID)
    except GatewayError as exc:
        if exc.code == "many_drafts":
            items = gateway.old_drafts(task_id)
            for item in [item for item in items if item.files != 0] or items:
                when = "unknown time" if item.started is None else time.strftime("%Y-%m-%d %H:%M", time.localtime(item.started))
                size = "unreadable" if item.files is None else f"{item.files} file(s) changed"
                print(f"  {_RESUME} {task_id}@{item.id}  {when}  {size}", file=sys.stderr)
        elif exc.code == "draft_scope":
            print("note: files of this draft could get lost; if you changed the policy after it was made, put the earlier fs_read, fs_write and forbidden_paths back, "
                  "apply the draft, then change the policy again; otherwise copy what you need from its folder in .harness/drafts, "
                  f"or start without {_RESUME} and use {mark}discard {task_id}, which deletes every earlier draft of {task_id}", file=sys.stderr)
        raise
    print(f"note: resumed {task_id}, {resumed.files} file(s) changed; no agent was called, and agents remember nothing of the earlier session", file=sys.stderr)
    if resumed.skipped:
        print(f"note: skipped {resumed.skipped} earlier draft(s) of {task_id} without changes", file=sys.stderr)
    print(f"next: {mark}changes {task_id}, or {mark}say <agent> {task_id} <text> with everything the agent needs to know", file=sys.stderr)

def _greeted(options):
    """Giao diện chia ô có mở ra lúc chưa có việc nào trong một dự án không."""
    return _TUI in options and options.get(_PROJECT) is not None and _RESUME not in options and _GOAL not in options

def _build(policy_path, options, overrides, watch=None):
    """Dựng log, gateway, bus và đăng ký agent theo scenario. Lỗi cấu hình ném ra cho `_run` báo.

    `watch` (`Activity`): báo từng việc của agent ra màn hình; không có thì dùng đúng các lớp gốc.
    """
    project = options.get(_PROJECT)
    policy = load_policy(policy_path, shared=project is not None and shares_policy(project))
    if project is None:
        scenario = load_scenario(options["--scenario"])
    else:
        check_exposure(policy, project)
        scenario = project.scenario
    for note in options.get(_NOTES, ()):
        print(note, file=sys.stderr)
    workspace = options.get("--workspace", ".")
    # Sandbox dựng trước khi mở log: cấu hình sai thì dừng, không để lại gì và không bao giờ chạy lệnh trên máy.
    sandbox = load_sandbox(policy_path, workspace, policy.forbidden_paths) if _SANDBOX in options else None
    if sandbox is not None:
        try:
            count = len(sandbox.pending())
        except (OSError, ValueError):
            raise SandboxError("sandbox_unavailable", "the ledger cannot be read") from None
        if count:
            print(f"warning: {count} sandbox entries pending; see sandbox-status", file=sys.stderr)
    drafts = _NO_DRAFT not in options
    mark = tui.MARK if _TUI in options else ""
    # Lời chào của giao diện chia ô đã nói cả hai điều dưới đây.
    greeted = _greeted(options)
    if drafts and not greeted:
        print(f"note: draft mode, agents write to .harness/drafts; use {mark}changes, {mark}apply and {mark}discard (--no-draft turns it off)", file=sys.stderr)
    # Không có cờ thì Gateway không có hàm tải: `net.fetch` chỉ là stub.
    fetcher = fetch if _NET in options else None
    if fetcher is not None:
        print("note: network on, net.fetch downloads https pages for the roles that have it", file=sys.stderr)
    log = _open_log(options.get("--log", DEFAULT_LOG))
    if project is not None and project.allowed is not None:
        log.append("control", {"command": "allow_shared_folder", "answer": project.allowed, "by": HUMAN_ID})
    settings = {"sandbox": sandbox, "drafts": drafts, "fetcher": fetcher}
    queue = ApprovalQueue(log, workspace)
    if watch is None:
        gateway, turns = ToolGateway(policy, workspace, queue, log, **settings), TurnCancels()
    else:
        gateway, turns = WatchedGateway(policy, workspace, queue, log, watch=watch, **settings), WatchedTurns(watch)
    bus = Bus(log, gateway=gateway, log_content=_LOG_CONTENT in options, turns=turns)
    adapters = {}
    for spec in scenario.agents:
        role_policy = policy.roles.get(spec.role)
        actions, zones, asks = ((), ((), ()), ()) if role_policy is None else (role_policy.actions, (role_policy.fs_read, role_policy.fs_write), role_policy.needs_approval)
        adapters[spec.agent_id] = build_adapter(spec, log=log, actions=actions, zones=zones, asks=asks)
        bus.register(spec.agent_id, spec.role, adapters[spec.agent_id])
    apply_overrides(adapters, log, overrides["models"], overrides["efforts"])
    tasks = scenario.tasks
    if _RESUME in options:
        task_id, draft_id = _RESUMED.fullmatch(options[_RESUME]).groups()
        _resume(gateway, bus, task_id, draft_id, mark)
        tasks = [task for task in tasks if task.task_id == task_id][:1] if project is None else [project.task(task_id, "")]
    elif project is not None and _GOAL not in options and not greeted:
        how = "what you want, in your own words," if mark else "new <what you want>"
        print(f"note: type {how} to start a task", file=sys.stderr)
    _announce(gateway, mark)
    for task in tasks:
        # Mở lại thì chỉ lấy các trần: gửi lại đề bài sẽ làm agent bắt đầu từ đầu.
        if _RESUME not in options:
            bus.post_human(task.to, task.body, task.task_id)
        set_limits(bus, task)
    return bus, gateway, log, adapters, turns

def _start(parsed, watch):
    """Như `_build`, nhưng báo lỗi cấu hình ra stderr và trả `None`."""
    try:
        return _build(*parsed, watch=watch)
    except (PolicyError, ScenarioError, AuditLogError, GatewayError, ApprovalError, BusError, SchemaError, AdapterError,
            SandboxError) as exc:
        # Chỉ in mã lỗi: các lỗi này không chép nội dung file hay nội dung agent.
        print(exc, file=sys.stderr)
    except OSError:
        print("error: cannot open the log file", file=sys.stderr)
    return None

def _open_project(console, options):
    """Nối `harness.yaml` vào console, và giao luôn việc trong `--task-file` nếu có. Trả về False nếu không giao được."""
    console.project = options.get(_PROJECT)
    if console.project is not None and _RESUME in options:
        console.talk = _RESUMED.fullmatch(options[_RESUME])[1]
    if _GOAL in options:
        try:
            console.new_task(options[_GOAL])
        except ValueError as exc:
            print("\n".join(["error: the request was not sent", *error_lines(exc)]), file=sys.stderr)
            return False
    return True

def _run_tui(parsed):
    if not tui.usable():
        hint = f"; {_NO_TUI} runs without one" if _PROJECT in parsed[1] else ""
        print(f"error: --tui needs a terminal{hint}", file=sys.stderr)
        return 2
    events, notes = queue.Queue(), io.StringIO()
    def post(*event):
        events.put(event)
    # Màn hình sắp che hết những gì đã in: giữ lại để hiện trong ô Hội thoại.
    with contextlib.redirect_stderr(notes):
        built = _start(parsed, tui.ScreenActivity(post))
    if built is None:
        print(notes.getvalue(), end="", file=sys.stderr)
        return 2
    for line in notes.getvalue().splitlines():
        post("chat", sanitize(line, 2000))
    bus, gateway, log, adapters, turns = built
    console = tui.TuiConsole(bus, gateway, log, adapters, turns, post=post)
    if not _open_project(console, parsed[1]):
        return 2
    if _greeted(parsed[1]):
        for line in tui.welcome(console.project, _NO_DRAFT not in parsed[1]):
            post("chat", line)
    return tui.run(console, events, sys.stdout, color=not os.environ.get("NO_COLOR"))

def _run(argv):
    return _usage() if (parsed := _parse_run(argv)) is None else _session(parsed)

def _usage():
    print(USAGE, file=sys.stderr)
    return 2

def _work(argv, allowed=None, prepare=None):
    """`allowed`: câu trả lời của chủ dự án cho ổ đĩa không giữ quyền tệp (`harness.launch`).

    `prepare(project, options)`: quyết định có chạy test thật và có mạng trong phiên này không (`harness.update_rules.for_session`)."""
    parsed = _parse_work(argv)
    if parsed is None:
        return _usage()
    folder, options, overrides = parsed
    try:
        project = load_project(folder, allowed)
        if _TASK_FILE in options:
            options[_GOAL] = read_task_text(options[_TASK_FILE], allowed is not None)
        if prepare is not None:
            found = prepare(project, options)
            agents = [agent for agent in project.scenario.agents if agent.agent_id not in found.without]
            project = replace(project, scenario=replace(project.scenario, agents=agents))
            options[_NOTES] = found.notes
            if found.sandbox:
                options[_SANDBOX] = True
            if found.network:
                options[_NET] = True
    except (ScenarioError, PolicyError) as exc:
        print(exc, file=sys.stderr)
        return 2
    options[_PROJECT] = project
    options["--workspace"] = folder
    options.setdefault("--log", os.path.join(folder, _WORK_LOG))
    return _session((project.policy, options, overrides))

def _session(parsed):
    if _TUI in parsed[1]:
        return _run_tui(parsed)
    style = style_for(sys.stdout, os.environ)
    built = _start(parsed, None if style is None else Activity(lambda text: print(style.paint(text), flush=True)))
    if built is None:
        return 2
    bus, gateway, log, adapters, turns = built
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(errors="replace")
    console = Console(bus, gateway, log, sys.stdout, adapters, turns=turns, style=style)
    if not _open_project(console, parsed[1]):
        return 2
    return console.serve(start_reader(sys.stdin, console.urgent))

def main(argv):
    if argv and argv[0] in ("sandbox-status", "sandbox-recover"):
        return _sandbox_command(argv)
    if argv and argv[0] == "rollback":
        return _rollback(argv[1:])
    if len(argv) >= 2 and argv[0] == "verify":
        return _verify(argv[1:])
    if argv and argv[0] == "run":
        return _run(argv[1:])
    if argv and argv[0] == "work":
        return _work(argv[1:])
    print(USAGE, file=sys.stderr)
    return 2

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
