"""`harness update-rules`: thay lời hướng dẫn agent trong `harness.yaml` bằng bản của harness đang cài, thêm quyền `fs.edit` vào policy, thêm quyền `fs.search`, và cho Lead xin phép trước khi đọc tệp.

Lời hướng dẫn: chỉ thay khi lời đang có đúng nguyên văn một bản mà harness từng sinh ra (`init.KNOWN_RULES`). Lời do chủ dự án viết hay sửa thì để nguyên.
Policy: chỉ thêm cho role đã được đọc và ghi, và chỉ khi tệp nằm ngay trong dự án (tệp ở nơi khác có thể dùng chung). Mỗi việc hỏi riêng.
"""

import dataclasses
import difflib
import hashlib
import os
import re
from harness import init, setup_docs, setup_tests
from harness.console import ScenarioError, load_yaml
from harness.policy import PolicyError, load_policy
from harness.project import FILE, load_project, shares_policy
from harness.roles import Role

_NOTE = "note: the instructions for the agents in harness.yaml are from an older version; harness update-rules shows and installs the new ones"

_EDIT_NOTE = "note: agents rewrite a whole file for every small change; harness update-rules offers to let them change only part of a file"

_SEARCH_NOTE = "note: agents open files one by one to find something; harness update-rules offers to let them search all files at once"

def _known(rules):
    return hashlib.sha256(rules.encode("utf-8")).hexdigest() in init.KNOWN_RULES

def _current(project):
    """Lời hướng dẫn mà bản harness này viết cho đội hình và ngôn ngữ của dự án."""
    policy = load_policy(project.policy, shared=shares_policy(project))
    verifier = policy.roles.get(Role.VERIFIER) if any(agent.role is Role.VERIFIER for agent in project.scenario.agents) else None
    if verifier is None or not {"pytest", "npm"} & {rule.program for rule in verifier.shell_allow}:
        return init._RULES
    return init.test_rules(setup_tests.test_language(project.folder, policy))

def _own_policy(project):
    return not project.policy.is_symlink() and os.path.realpath(project.policy.parent) == os.path.realpath(project.folder)

def _without_edit(project):
    """Tên các role được đọc và ghi tệp mà chưa có `fs.edit`; rỗng nếu tệp policy không phải của riêng dự án này."""
    if not _own_policy(project):
        return []
    roles = load_policy(project.policy, shared=shares_policy(project)).roles
    return sorted(name.value for name, role in roles.items() if {"fs.read", "fs.write"} <= role.actions and "fs.edit" not in role.actions)

def _without_search(project):
    """Lead, Coder được đọc tệp mà chưa có `fs.search`."""
    if not _own_policy(project):
        return []
    roles = load_policy(project.policy, shared=shares_policy(project)).roles
    return [name.value for name in (Role.CODER, Role.LEAD) if name in roles and "fs.read" in roles[name].actions and "fs.search" not in roles[name].actions]

def for_session(project, options):
    """Như `setup_tests.for_session` và `setup_docs.for_session`, thêm lời nhắc khi lời hướng dẫn là bản cũ hoặc policy chưa có `fs.edit`."""
    session = setup_docs.for_session(project, options, setup_tests.for_session(project, options))
    notes = [_NOTE] if _known(project.rules) and project.rules != _current(project).strip() else []
    if _without_edit(project):
        notes.append(_EDIT_NOTE)
    if _without_search(project):
        notes.append(_SEARCH_NOTE)
    return dataclasses.replace(session, notes=(*session.notes, *notes)) if notes else session

def _sentences(text):
    return [part for line in text.strip().splitlines() for part in re.split(r"(?<=[.]) ", line)]

def _changes(old, new):
    return [f"{line[0]} {line[1:]}" for line in list(difflib.unified_diff(_sentences(old), _sentences(new), lineterm="", n=0))[2:] if line[0] in "+-"]

def _write(folder, path, text, allowed, seen):
    """`seen`: nội dung lúc đọc để hỏi chủ dự án."""
    setup_tests.require_same({path: seen})
    raw = seen
    setup_tests.keep(folder, path, raw)
    setup_tests.replace_file(path, text)
    try:
        project = load_project(folder, allowed)
        load_policy(project.policy, shared=shares_policy(project))
    except BaseException:
        setup_tests.replace_file(path, raw.decode("utf-8"))
        raise

def run(folder, ask, allowed=None):
    """Trả về mã thoát: 1 nếu chủ dự án từ chối ít nhất một việc. `allowed`: câu trả lời của họ cho ổ đĩa không giữ quyền tệp."""
    seen = setup_tests.read_files([folder / FILE])[folder / FILE]
    project = load_project(folder, allowed)
    try:
        # Làm hết, kể cả khi việc trước bị từ chối.
        return max([_update_rules(project, ask, seen), _add_edit(project, ask), _add_search(project, ask), _add_asking(project, ask)])
    except PolicyError as exc:
        raise ScenarioError(exc.code, exc.detail) from None

def _add_edit(project, ask):
    return _add_action(project, ask, _without_edit, "fs.edit", "fs.write", "change part of a file instead of writing all of it again.",
                       "It works only on files that the role may already read and write.")

def _add_search(project, ask):
    return _add_action(project, ask, _without_search, "fs.search", "fs.read", "find words in all files at once instead of opening them one by one.",
                       "It works only on files that the role may already read; a role that asks you before it reads also asks before it searches.")

def _add_action(project, ask, missing, action, after, what, where):
    """Thêm `action` ngay sau `after` cho các role mà `missing` kể tên."""
    seen = setup_tests.read_files([project.policy])[project.policy]
    roles = missing(project)
    if not roles:
        return 0
    print(f"A new permission, in {init.POLICY_FILE}: {what}", where, *(f"+ {name}: {action}" for name in roles), "", sep="\n")
    print("Nothing else in the file changes. The old file is kept in .harness/backup; comments you added are only there.", flush=True)
    if not ask("Add this permission now? [y/N] "):
        print("the permission was not added; the agents go on as before")
        return 1
    data = load_yaml(seen, "policy", init.POLICY_FILE)
    for name in roles:
        actions = data["roles"][name]["actions"]
        actions.insert(actions.index(after) + 1, action)
    _write(project.folder, project.policy, init._dump(init.POLICY_NOTE, data), project.allowed, seen)
    print("the permission was added")
    return 0

def _add_asking(project, ask):
    """Dự án đã bật test thì Verifier kiểm thay đổi, nên Lead chỉ còn đọc tệp để trả lời chủ dự án: hỏi họ trước."""
    tested = os.path.lexists(setup_tests.sandbox_file(project)) and any(agent.role is Role.VERIFIER for agent in project.scenario.agents)
    if not tested or not _own_policy(project):
        return 0
    seen = setup_tests.read_files([project.policy])[project.policy]
    data = load_yaml(seen, "policy", init.POLICY_FILE)
    if not setup_tests.ask_to_read(data):
        return 0
    print(f"A new question, set in {init.POLICY_FILE}: {setup_tests.READ_NOTE}.", "If you refuse, it asks the coder instead, which costs more tokens.", "", sep="\n")
    print("Nothing else in the file changes. The old file is kept in .harness/backup; comments you added are only there.", flush=True)
    if not ask("Let the lead ask first? [y/N] "):
        print("nothing was changed; the lead reads files without asking")
        return 1
    _write(project.folder, project.policy, init._dump(init.POLICY_NOTE, data), project.allowed, seen)
    print("from now on the lead asks you before it reads files")
    return 0

def _update_rules(project, ask, seen):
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
    data = load_yaml(seen, "project", FILE)
    data["new_task"]["rules"] = new
    _write(project.folder, project.folder / FILE, init._dump(init.PROJECT_NOTE, data), project.allowed, seen)
    print("the instructions were replaced; tasks started from now on use them")
    return 0
