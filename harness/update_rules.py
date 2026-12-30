"""`harness update-rules`: thay lời hướng dẫn agent trong `harness.yaml` bằng bản của harness đang cài.

Chỉ thay khi lời đang có đúng nguyên văn một bản mà harness từng sinh ra (`init.KNOWN_RULES`). Lời do chủ dự án viết hay sửa thì để nguyên.
"""

import dataclasses
import difflib
import hashlib
import re
from harness import init, setup_tests
from harness.console import load_yaml, read_config
from harness.policy import load_policy
from harness.project import FILE, load_project, shares_policy
from harness.roles import Role

_MAX_BYTES = 1_000_000
_NOTE = "note: the instructions for the agents in harness.yaml are from an older version; harness update-rules shows and installs the new ones"

def _known(rules):
    return hashlib.sha256(rules.encode("utf-8")).hexdigest() in init.KNOWN_RULES

def _current(project):
    """Lời hướng dẫn mà bản harness này viết cho đội hình và ngôn ngữ của dự án."""
    policy = load_policy(project.policy, shared=shares_policy(project))
    verifier = policy.roles.get(Role.VERIFIER) if any(agent.role is Role.VERIFIER for agent in project.scenario.agents) else None
    if verifier is None or not {"pytest", "npm"} & {rule.program for rule in verifier.shell_allow}:
        return init._RULES
    return init.test_rules(setup_tests.test_language(project.folder, policy))

def for_session(project, options):
    """Như `setup_tests.for_session`, thêm lời nhắc khi lời hướng dẫn là bản cũ."""
    session = setup_tests.for_session(project, options)
    if _known(project.rules) and project.rules != _current(project).strip():
        return dataclasses.replace(session, notes=(*session.notes, _NOTE))
    return session

def _sentences(text):
    return [part for line in text.strip().splitlines() for part in re.split(r"(?<=[.]) ", line)]

def _changes(old, new):
    return [f"{line[0]} {line[1:]}" for line in list(difflib.unified_diff(_sentences(old), _sentences(new), lineterm="", n=0))[2:] if line[0] in "+-"]

def _write(folder, text, allowed):
    path = folder / FILE
    raw = path.read_bytes()
    setup_tests.keep(folder, path, raw)
    setup_tests.replace_file(path, text)
    try:
        load_project(folder, allowed)
    except BaseException:
        setup_tests.replace_file(path, raw.decode("utf-8"))
        raise

def run(folder, ask, allowed=None):
    """Trả về mã thoát. `allowed`: câu trả lời của chủ dự án cho ổ đĩa không giữ quyền tệp."""
    project = load_project(folder, allowed)
    new = _current(project)
    if project.rules == new.strip():
        print("the instructions for the agents are already the newest ones")
        return 0
    if not _known(project.rules):
        print("The instructions in harness.yaml are your own, so nothing was changed. These are the ones of this version, to compare:\n")
        print(new)
        return 0
    print("Changes to the instructions for the agents, in harness.yaml:", *_changes(project.rules, new), "", sep="\n")
    print("Nothing else in the file changes. The old file is kept in .harness/backup; comments you added are only there.", flush=True)
    if not ask("Replace the instructions now? [y/N] "):
        print("nothing was changed")
        return 1
    data = load_yaml(read_config(folder / FILE, "project", FILE, _MAX_BYTES, allowed is not None), "project", FILE)
    data["new_task"]["rules"] = new
    _write(folder, init._dump(init.PROJECT_NOTE, data), allowed)
    print("the instructions were replaced; tasks started from now on use them")
    return 0
