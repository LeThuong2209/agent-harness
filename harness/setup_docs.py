"""`harness setup-docs`: thêm vào dự án một agent chỉ tra tài liệu trên web (`doc_1`), và quyết định khi nào `harness` tự bật mạng.

Agent này không đọc, không ghi tệp nào và không chạy gì, nên một trang web độc không lấy được gì của dự án. Mạng chỉ tự bật khi policy
đúng là như vậy và mọi trang vào thẳng đều nằm trong `HOSTS`: dự án tải về có thể mang sẵn cấu hình, rộng hơn thì chủ dự án phải gõ `--net`.
"""

import copy
import dataclasses
import os
from harness import init, setup_tests
from harness.console import ScenarioError, load_yaml
from harness.policy import PolicyError, load_policy
from harness.project import FILE, load_project, shares_policy
from harness.roles import Role

# Chỉ các trang tài liệu chính thức: người lạ không đăng được nội dung lên đó.
HOSTS = ("docs.python.org", "developer.mozilla.org", "nodejs.org")
_ID, _ROLE, _FETCH = "doc_1", Role.DOC_READER.value, "net.fetch"
_OFFLINE = frozenset({"msg.send", "task.report"})
_MAX_PAGES = 30
_OFF = ("note: the network is off: the policy lets agents do more online than harness setup-docs allows; "
        "read harness.policy.yaml, then start with harness --net if you want that")

def _reader(agents):
    """Agent tra tài liệu: Claude nếu dự án đang dùng nó, không thì cùng chương trình với agent đầu tiên."""
    kind, model = init._CODER
    if any(agent["kind"] == kind for agent in agents):
        options = {"model": model, "effort": "low", "max_calls": 60, "timeout_s": 180}
    else:
        kind, options = agents[0]["kind"], copy.deepcopy(agents[0]["options"])
        if "effort" in options:
            options["effort"] = "low"
    return {"id": _ID, "role": _ROLE, "kind": kind, "options": options}

def _own_policy(project):
    return not project.policy.is_symlink() and os.path.realpath(project.policy.parent) == os.path.realpath(project.folder)

def _describe(reader):
    options = reader["options"]
    effort = f", effort {options['effort']}" if "effort" in options else ""
    return "\n".join([
        "An agent that looks things up in documentation on the web:",
        f"  {_ID} ({_ROLE}): {reader['kind']} {options['model']}{effort}",
        f"  It opens pages of {', '.join(HOSTS[:-1])} and {HOSTS[-1]}; for any other site it must ask you first.",
        "  It cannot read or change your files, and runs nothing. It has no search engine: it must know the address, or you give it one.",
        "  Once it has read a page, every command, such as running the tests, needs your approval in that conversation; /new starts a fresh one.",
        "From then on harness uses the network in this project. The old files are kept in .harness/backup; comments you added are only there.",
    ])

def run(folder, ask, allowed=None):
    """Trả về mã thoát. `allowed`: câu trả lời của chủ dự án cho ổ đĩa không giữ quyền tệp."""
    try:
        seen = setup_tests.read_files([folder / FILE])
        project = load_project(folder, allowed)
        if not _own_policy(project):
            raise ScenarioError("docs_by_hand", "the policy is not a file of this project alone; add the role doc_reader to it by hand")
        seen.update(setup_tests.read_files([project.policy]))
        load_policy(project.policy, shared=shares_policy(project))
        data, policy = load_yaml(seen[folder / FILE], "project", FILE), load_yaml(seen[project.policy], "policy", "the policy")
        no_agent, no_role = all(agent["role"] != _ROLE for agent in data["agents"]), _ROLE not in policy["roles"]
        if not no_agent and not no_role:
            print("this project already has an agent that reads documentation; nothing was changed")
            return 0
        if no_agent and any(agent["id"] == _ID for agent in data["agents"]):
            raise ScenarioError("docs_by_hand", f"another agent is already called {_ID}; add an agent with the role doc_reader to {FILE} by hand")
        reader = _reader(data["agents"]) if no_agent else next(agent for agent in data["agents"] if agent["role"] == _ROLE)
        print(_describe(reader), flush=True)
        if not ask("Add this agent now? [y/N] "):
            print("nothing was changed")
            return 1
        texts = {}
        if no_role:
            policy["roles"][_ROLE] = {"actions": ["msg.send", _FETCH], "net_domains": list(HOSTS), "max_tool_calls": _MAX_PAGES}
            texts[project.policy] = init._dump(init.POLICY_NOTE, policy)
        if no_agent:
            data["agents"].append(reader)
            texts[folder / FILE] = init._dump(init.PROJECT_NOTE, data)
        setup_tests.write_checked(project, texts, seen)
    except PolicyError as exc:
        raise ScenarioError(exc.code, exc.detail) from None
    print(f"the agent was added; the lead asks it when a fact is missing, or write @{reader['id']} and your question")
    return 0

def _as_set_up(policy):
    """Chỉ Doc Reader có mạng, nó không làm được gì khác, và chỉ vào thẳng các trang trong `HOSTS`."""
    online = {name: role for name, role in policy.roles.items() if _FETCH in role.actions}
    return set(online) == {Role.DOC_READER} and online[Role.DOC_READER].actions <= _OFFLINE | {_FETCH} and set(online[Role.DOC_READER].net_domains) <= set(HOSTS)

def for_session(project, options, session):
    """`session` của `setup_tests.for_session`, thêm việc phiên này có tự bật mạng không; không thì bỏ Doc Reader nào chỉ biết đọc web."""
    readers = [agent for agent in project.scenario.agents if agent.role is Role.DOC_READER]
    if "--net" in options or not readers:
        return session
    policy = load_policy(project.policy, shared=shares_policy(project))
    role = policy.roles.get(Role.DOC_READER)
    if role is None or _FETCH not in role.actions:
        return session
    if _as_set_up(policy):
        return dataclasses.replace(session, network=True)
    idle = tuple(agent.agent_id for agent in readers if role.actions <= _OFFLINE | {_FETCH} and agent.agent_id != project.to)
    return dataclasses.replace(session, without=(*session.without, *idle), notes=(*session.notes, _OFF))
