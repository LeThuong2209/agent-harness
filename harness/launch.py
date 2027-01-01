"""Lệnh `harness`: mở dự án ở thư mục đang đứng, hoặc đề xuất cấu hình cho dự án chưa có (`harness.init`)."""

import contextlib
import os
import shutil
import sys
from pathlib import Path
from harness import init, setup_docs, setup_tests, trust, update_rules
from harness.__main__ import USAGE, _parse_work, _work
from harness.__main__ import main as run_command
from harness.console import ScenarioError
from harness.project import FILE

_HOME_OF_HARNESS = Path(__file__).resolve().parent.parent
_COMMANDS = ("run", "work", "verify", "sandbox-status", "sandbox-recover", "rollback")
_YES = "--yes"
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
HELP = (
    "usage: harness [the options of work]   open the project of this folder; the first time, propose a configuration\n"
    "       harness init [--yes]            only create harness.yaml and harness.policy.yaml in this folder\n"
    "       harness setup-tests [--yes]     let an agent run the tests of this project, in Docker\n"
    "       harness setup-docs [--yes]      let an agent look things up in documentation on the web\n"
    "       harness update-rules [--yes]    bring the instructions and permissions of the agents up to this version\n"
    "       harness <command> ...           any command below, for example: harness verify .harness/audit/work.log\n\n"
) + USAGE.replace("python -m harness", "harness")

def _same(path, others):
    return any(os.path.samefile(path, other) for other in others)

def _home():
    return Path(os.path.realpath(os.path.expanduser("~")))

def _climb(start):
    """Thư mục đang đứng rồi các thư mục cha, dừng trước thư mục nhà và sau gốc của kho git đầu tiên."""
    start = Path(os.path.realpath(start))
    home = _home()
    for folder in (start, *start.parents):
        if folder == folder.parent or (home.exists() and _same(folder, [home])):
            return
        yield folder
        if os.path.lexists(folder / ".git"):
            return

def find_project(start):
    return next((folder for folder in _climb(start) if os.path.lexists(folder / FILE)), None)

def _new_root(start):
    """Nơi đặt cấu hình mới: gốc kho git nếu đang ở trong một kho, không thì thư mục đang đứng."""
    return next((folder for folder in _climb(start) if os.path.lexists(folder / ".git")), Path(os.path.realpath(start)))

def check_folder(folder):
    """Từ chối nơi mà agent sẽ với tới cả máy hoặc mã của chính harness."""
    home = _home()
    if _same(folder, [path for path in (home, *home.parents) if path.exists()]):
        raise ScenarioError("folder_refused", "the home folder and the folders above it cannot be a project")
    if _same(folder, (_HOME_OF_HARNESS, *_HOME_OF_HARNESS.parents)):
        raise ScenarioError("folder_refused", "the folder of the harness cannot be a project")

def _check_new(folder):
    check_folder(folder)
    if _same(_HOME_OF_HARNESS, Path(folder).parents):
        raise ScenarioError("folder_refused", "a folder inside the harness cannot become a project")

def prepare_state(folder):
    """Tạo `.harness/` riêng tư, tự được git bỏ qua. Trả về đường dẫn log của dự án."""
    state, audit = Path(folder) / ".harness", Path(folder) / ".harness" / "audit"
    try:
        for path in (state, audit):
            with contextlib.suppress(FileExistsError):
                os.mkdir(path, 0o700)
            os.close(os.open(path, _DIR))
        with contextlib.suppress(FileExistsError):
            init.write_new(state / ".gitignore", "*\n")
    except OSError:
        raise ScenarioError("state_unusable", "cannot use the .harness folder of the project") from None
    own, old = audit / "work.log", Path(folder) / "audit" / "work.log"
    # Dự án đã chạy bằng `python -m harness work` thì ghi tiếp chuỗi log cũ.
    return str(old if old.is_file() and not own.exists() else own)

def _agree(question):
    try:
        return input(question).strip().lower() in ("y", "yes")
    except EOFError:
        return False

def _ask():
    return _agree("Create these two files? [y/N] ")

def _choose():
    """`once`, `always`, hoặc None khi chủ dự án không đồng ý."""
    try:
        return {"1": "once", "2": "always"}.get(input("[1] Allow once  [2] Always allow this folder  [n] No: ").strip())
    except EOFError:
        return None

def _allow_shared(folder, choose):
    """(được mở không, câu trả lời). Chỉ hỏi khi ổ đĩa không giữ quyền tệp; ổ thường thì để bước nạp cấu hình từ chối."""
    if not trust.open_to_others(folder / FILE) or trust.keeps_permissions(folder):
        return True, None
    if trust.is_trusted(folder):
        return True, "always"
    print("This drive does not keep file permissions, so other accounts and programs on this computer may be able to change\n"
          f"{FILE} and {init.POLICY_FILE}, which decide what agents may do.")
    if choose is None:
        if not sys.stdin.isatty():
            raise ScenarioError("folder_shared", "opening a project on this drive needs a terminal to ask you first")
        choose = _choose
    answer = choose()
    if answer is None:
        print("nothing was opened")
        return False, None
    if answer == "always":
        trust.remember(folder)
    return True, answer

def _set_up(folder, yes, ask):
    """Hiện đề xuất rồi ghi nếu chủ dự án đồng ý. Trả về mã thoát, 0 là đã ghi."""
    _check_new(folder)
    init.check_free(folder)
    plan = init.propose(folder, [name for name in init.PROGRAMS if shutil.which(name)])
    print(init.describe(plan), flush=True)
    if not yes:
        if ask is None:
            if not sys.stdin.isatty():
                print("error: cannot ask without a terminal; use harness init --yes to create the files", file=sys.stderr)
                return 2
            ask = _ask
        if not ask():
            print("nothing was written")
            return 1
    init.create(plan)
    print(f"created {FILE} and {init.POLICY_FILE}; only you should edit them")
    return 0

def _here():
    folder = find_project(os.getcwd())
    if folder is None:
        raise ScenarioError("no_project", f"there is no {FILE} here yet; run harness once in the folder of your project")
    check_folder(folder)
    return folder

def _asker(command, yes, ask):
    """Hàm nhận câu hỏi và trả về có đồng ý không."""
    if yes:
        return lambda question: True
    if ask is not None:
        return lambda question: ask()
    if not sys.stdin.isatty():
        raise ScenarioError("no_terminal", f"cannot ask without a terminal; use harness {command} --yes")
    return _agree

def _set_up_tests(yes, ask):
    folder = _here()
    prepare_state(folder)
    return setup_tests.run(folder, _asker("setup-tests", yes, ask))

def _change(command, run, yes, ask, choose):
    """Chạy một lệnh sửa cấu hình, kể cả trên ổ đĩa không giữ quyền tệp nếu chủ dự án đồng ý."""
    folder = _here()
    asker = _asker(command, yes, ask)
    ready, allowed = _allow_shared(folder, choose)
    if not ready:
        return 1
    prepare_state(folder)
    return run(folder, asker, allowed)

def _open(argv, ask, choose):
    if _parse_work([".", *argv]) is None:
        print(HELP, file=sys.stderr)
        return 2
    start = os.getcwd()
    folder = find_project(start)
    if folder is None:
        folder = _new_root(start)
        if (code := _set_up(folder, False, ask)) != 0:
            return code
    check_folder(folder)
    ready, allowed = _allow_shared(folder, choose)
    if not ready:
        return 1
    log = [] if "--log" in argv else ["--log", prepare_state(folder)]
    return _work([str(folder), *argv, *log], allowed=allowed, prepare=update_rules.for_session)

def main(argv, ask=None, choose=None):
    if argv in (["-h"], ["--help"]):
        print(HELP)
        return 0
    if argv and argv[0] in _COMMANDS:
        return run_command(argv)
    try:
        if argv in (["init"], ["init", _YES]):
            return _set_up(Path(os.path.realpath(os.getcwd())), _YES in argv, ask)
        if argv in (["setup-tests"], ["setup-tests", _YES]):
            return _set_up_tests(_YES in argv, ask)
        if argv in (["update-rules"], ["update-rules", _YES]):
            return _change("update-rules", update_rules.run, _YES in argv, ask, choose)
        if argv in (["setup-docs"], ["setup-docs", _YES]):
            return _change("setup-docs", setup_docs.run, _YES in argv, ask, choose)
        if not argv or argv[0].startswith("-"):
            return _open(argv, ask, choose)
    except ScenarioError as exc:
        print(exc, file=sys.stderr)
        return 2
    except OSError:
        print("error: cannot read this folder", file=sys.stderr)
        return 2
    print(HELP, file=sys.stderr)
    return 2
