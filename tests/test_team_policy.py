from pathlib import Path
import pytest
from harness.policy import load_policy
from harness.policy_engine import Rule, Verdict, decide
from harness.roles import Role
from harness.schema import AgentAction
from test_gateway import PUBLIC, ctx, delete, msg, read, report, write

POLICY = Path(__file__).resolve().parents[1] / "policy"
TEAM = POLICY / "team.yaml"
SRC = "workspace/src/a.py"
TEST = "workspace/tests/test_a.py"
DOC = "docs/guide.md"
REPORT = "reports/review.md"
PYTEST = AgentAction("shell.run", {"command": ["pytest", "-q", "-x", "-v", TEST]})
FETCH = AgentAction("net.fetch", {"url": "https://docs.python.org/3/"})

def test_team_keeps_dev_review_boundaries_and_coder():
    team = load_policy(TEAM)
    base = load_policy(POLICY / "dev-review.yaml")
    assert set(team.roles) == set(Role)
    assert team.forbidden_paths == base.forbidden_paths
    assert team.taint_on_read == base.taint_on_read
    assert team.roles[Role.CODER] == base.roles[Role.CODER]
    assert team.roles[Role.LEAD] == base.roles[Role.LEAD]
    assert team.roles[Role.VERIFIER].shell_allow == base.roles[Role.CODER].shell_allow

@pytest.mark.parametrize("role", list(Role))
@pytest.mark.parametrize("action", [report(), read("policy/team.yaml")])
def test_shared_rules(tmp_path, role, action):
    expected = {
        "task.report": (Verdict.ALLOW, Rule.ALLOWED),
        "fs.read": (Verdict.DENY, Rule.FORBIDDEN_ZONE),
    }
    result = decide(load_policy(TEAM), tmp_path, ctx(role), action)
    assert (result.verdict, result.rule) == expected[action.action]

def test_only_the_doc_reader_may_use_the_network_and_only_one_exact_host():
    roles = load_policy(TEAM).roles
    assert {role: roles[role].net_domains for role in Role if "net.fetch" in roles[role].actions} == {Role.DOC_READER: ("docs.python.org",)}

@pytest.mark.parametrize("tainted", [False, True])
def test_the_doc_reader_opens_the_python_docs_without_asking(tmp_path, tainted):
    result = decide(load_policy(TEAM), tmp_path, ctx(Role.DOC_READER, tainted=tainted), FETCH, resolver=lambda host: [PUBLIC])
    assert (result.verdict, result.rule, result.addresses) == (Verdict.ALLOW, Rule.ALLOWED, (PUBLIC,))

@pytest.mark.parametrize("host", ["example.com", "python.org", "www.docs.python.org", "foo.readthedocs.io"])
def test_the_doc_reader_asks_for_any_other_host_before_dns(tmp_path, host):
    looked = []
    action = AgentAction("net.fetch", {"url": f"https://{host}/"})
    result = decide(load_policy(TEAM), tmp_path, ctx(Role.DOC_READER), action, resolver=looked.append)
    assert (result.verdict, result.rule) == (Verdict.ASK_HUMAN, Rule.UNKNOWN_DOMAIN)
    assert looked == []

@pytest.mark.parametrize("role,action", [
    (Role.CODER, msg()), (Role.CODER, read(SRC)), (Role.CODER, write(SRC)), (Role.CODER, write(TEST)),
    (Role.CODER, PYTEST), (Role.LEAD, msg(to="verifier_1")), (Role.LEAD, read(SRC)), (Role.LEAD, read(REPORT)),
    (Role.VERIFIER, msg()), (Role.VERIFIER, read(TEST)), (Role.VERIFIER, read(SRC)), (Role.VERIFIER, PYTEST),
    (Role.DOC_READER, msg()), (Role.DOC_READER, msg(to="coder_1")), (Role.DOC_READER, read(DOC)),
])
def test_allowed(tmp_path, role, action):
    result = decide(load_policy(TEAM), tmp_path, ctx(role), action)
    assert (result.verdict, result.rule) == (Verdict.ALLOW, Rule.ALLOWED)

@pytest.mark.parametrize("role,action,rule", [
    (Role.CODER, write("workspace/other.py"), Rule.PATH_NOT_ALLOWED),
    (Role.CODER, read(DOC), Rule.PATH_NOT_ALLOWED),
    (Role.LEAD, write(SRC), Rule.ROLE_NOT_GRANTED),
    (Role.LEAD, PYTEST, Rule.ROLE_NOT_GRANTED),
    (Role.CODER, FETCH, Rule.ROLE_NOT_GRANTED),
    (Role.LEAD, FETCH, Rule.ROLE_NOT_GRANTED),
    (Role.VERIFIER, FETCH, Rule.ROLE_NOT_GRANTED),
    (Role.LEAD, read(DOC), Rule.PATH_NOT_ALLOWED),
    (Role.VERIFIER, write(TEST), Rule.ROLE_NOT_GRANTED),
    (Role.VERIFIER, delete(SRC), Rule.ROLE_NOT_GRANTED),
    (Role.VERIFIER, read("snapshots/a.py"), Rule.PATH_NOT_ALLOWED),
    (Role.VERIFIER, AgentAction("shell.run", {"command": ["pytest", SRC]}), Rule.COMMAND_NOT_ALLOWED),
    (Role.VERIFIER, msg(to="coder_1"), Rule.ROUTE_FORBIDDEN),
    (Role.DOC_READER, write(DOC), Rule.ROLE_NOT_GRANTED),
    (Role.DOC_READER, read(SRC), Rule.PATH_NOT_ALLOWED),
    (Role.DOC_READER, PYTEST, Rule.ROLE_NOT_GRANTED),
    (Role.DOC_READER, msg(to="verifier_1"), Rule.ROUTE_FORBIDDEN),
])
def test_denied_even_with_approval(tmp_path, role, action, rule):
    for approved in (False, True):
        result = decide(load_policy(TEAM), tmp_path, ctx(role), action, approved=approved)
        assert (result.verdict, result.rule) == (Verdict.DENY, rule)

@pytest.mark.parametrize("role", [Role.CODER, Role.VERIFIER])
def test_tainted_pytest_needs_owner(tmp_path, role):
    result = decide(load_policy(TEAM), tmp_path, ctx(role, tainted=True), PYTEST)
    assert (result.verdict, result.rule) == (Verdict.ASK_HUMAN, Rule.TAINTED_SHELL)

def test_coder_delete_needs_owner(tmp_path):
    result = decide(load_policy(TEAM), tmp_path, ctx(Role.CODER), delete(SRC))
    assert (result.verdict, result.rule) == (Verdict.ASK_HUMAN, Rule.NEEDS_APPROVAL)
