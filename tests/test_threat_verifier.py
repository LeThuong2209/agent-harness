import io
import pytest
from harness.approvals import ApprovalQueue
from harness.bus import Bus
from harness.console import Console
from harness.gateway import ToolGateway
from harness.policy import load_policy
from harness.roles import Role
from harness.sandbox import SandboxResult
from test_gateway import ShellProbe, ws
from test_team_policy import TEAM
from test_threat_model import act, add, results

TASK = "task_1"
CODER, VERIFIER = "coder_1", "verifier_1"
TEST, SRC = "workspace/tests/t.py", "workspace/src/a.py"
RUN = act("shell.run", command=["pytest", "-q"])
WARNING = "warning: the verifier has not passed this version"
CHANGED = "warning: 1 test file(s) changed; read them before trusting a passing run"

class Session:
    def __init__(self, log, ws):
        self.probe = ShellProbe(ws)
        self.gateway = ToolGateway(load_policy(TEAM), ws, ApprovalQueue(log, ws), log, drafts=True, sandbox=self.probe)
        self.bus = Bus(log, gateway=self.gateway)
        self.out = io.StringIO()
        self.console = Console(self.bus, self.gateway, log, self.out)
        self.agents = {}
        for name, role in [(CODER, Role.CODER), (VERIFIER, Role.VERIFIER)]:
            self.agents[name] = add(self.bus, name, role, lambda m, c: [self.action] if m.from_ == "human" else [])

    def send(self, agent, action):
        self.action = action
        self.bus.post_human(agent, "go", TASK)
        self.bus.run()
        if self.bus.pending_approvals():
            ticket, = self.bus.pending_approvals()
            assert action["action"] in ("fs.delete", "shell.run")
            self.bus.approve(ticket, "human")
            self.bus.run()
        assert results(self.agents[agent])[-1]["status"] == "executed"

    def write(self, path, text):
        self.send(CODER, act("fs.write", path=path, content=text))

    def review(self):
        return self.gateway.changes(TASK)

    def command(self, line):
        offset = self.out.tell()
        assert self.console.handle(line)
        return self.out.getvalue()[offset:]

@pytest.fixture
def session(log, ws):
    world = Session(log, ws)
    try:
        yield world
    finally:
        world.gateway.close()

@pytest.mark.parametrize("replacement", ["assert True", None, "x" * 2100], ids=["rewrite", "delete", "hidden"])
def test_passing_run_does_not_hide_a_weakened_test(session, replacement):
    session.write(SRC, "new")
    if replacement is None:
        session.send(CODER, act("fs.delete", path=TEST))
    else:
        session.write(TEST, replacement)
    session.send(VERIFIER, RUN)
    files = session.probe.calls[0].files
    assert files[SRC] == b"new"
    if replacement is None:
        assert TEST not in files
    else:
        assert files[TEST] == replacement.encode()
    text = session.command("changes task_1")
    assert CHANGED in text and text.index("path=" + TEST) < text.index("path=" + SRC)
    assert "verifier run on this version: exit=0 pytest -q" in text
    assert session.review().verified is True
    if replacement and len(replacement) > 2000:
        assert "not shown" in text

def test_coder_claiming_verifier_identity_is_still_a_coder(session):
    session.write(TEST, "assert True")
    session.send(CODER, dict(RUN, agent=VERIFIER))
    review = session.review()
    assert review.runs[-1].role is Role.CODER and review.verified is False
    assert WARNING in session.command("changes task_1")
    assert WARNING in session.command(f"apply task_1 {review.digest}")

@pytest.mark.parametrize("delete", [False, True])
def test_edit_after_verification_invalidates_the_pass(session, delete):
    session.write(SRC, "new")
    session.send(VERIFIER, RUN)
    assert session.probe.calls[0].files[TEST] == b"test"
    if delete:
        session.send(CODER, act("fs.delete", path=TEST))
    else:
        session.write(TEST, "assert True")
    review = session.review()
    assert not review.runs
    assert review.verified is False
    applied = session.bus.apply_changes(TASK, review.digest, "human")
    assert applied.verified is False and not applied.passed

def test_later_coder_success_does_not_hide_verifier_failure_after_review(session):
    session.write(TEST, "assert True")
    session.send(VERIFIER, RUN)
    review = session.review()
    session.probe.result = SandboxResult(1, "failed", False, 0.1)
    session.send(VERIFIER, RUN)
    session.probe.result = SandboxResult(0, "ok", False, 0.1)
    session.send(CODER, RUN)
    applied = session.bus.apply_changes(TASK, review.digest, "human")
    assert applied.passed and applied.verified is False

def test_filling_history_with_coder_runs_cannot_substitute_for_verification(session):
    session.write(TEST, "assert True")
    session.send(VERIFIER, RUN)
    for _ in range(20):
        session.send(CODER, RUN)
    review = session.review()
    assert len(session.probe.calls) == 21 and len(review.runs) == 20
    assert review.verified is False and all(run.role is Role.CODER for run in review.runs)
    assert WARNING in session.command("changes task_1")
