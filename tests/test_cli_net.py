"""Cờ `run --net` (4F-3): chỉ khi có cờ thì `net.fetch` mới tải thật. DNS và máy chủ đều giả, không test nào ra mạng."""

import socket
from types import SimpleNamespace
import pytest
from harness.__main__ import USAGE, _build, _parse_run, main
from harness.bus import HUMAN_ID
from test_fetch import reply, site
from test_gateway import PUBLIC
from test_team_policy import TEAM
from test_threat_model import results

PAGE = "https://docs.python.org/3/"
UNKNOWN = "https://example.com/a"
DEFAULT = TEAM.with_name("default.yaml")
BASE = ["policy.yaml", "--scenario", "s.yaml"]
NOTE = "note: network on"

def scenario_text(agent, role, url):
    return f"""
version: 1
agents:
  - id: {agent}
    role: {role}
    kind: mock
    script:
      - - {{kind: action, action: net.fetch, args: {{url: "{url}"}}}}
tasks:
  - to: {agent}
    task_id: task_1
    body: start
"""

@pytest.fixture
def session(tmp_path, monkeypatch, site):
    """Dựng phiên đúng như lệnh `run` với `policy/team.yaml`, rồi chạy tới khi hết việc."""
    names, gateways = [], []
    def lookup(host, *args, **kwargs):
        names.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, 0))]
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    root = tmp_path / "ws"
    root.mkdir()
    def start(*flags, agent="doc_1", role="doc_reader", url=PAGE, policy=TEAM):
        scenario = tmp_path / "scenario.yaml"
        scenario.write_text(scenario_text(agent, role, url), encoding="utf-8")
        scenario.chmod(0o600)
        parsed = _parse_run([str(policy), "--scenario", str(scenario), "--log", str(tmp_path / "run.log"), "--workspace", str(root), *flags])
        assert parsed is not None
        bus, gateway, _, adapters, _ = _build(*parsed)
        gateways.append(gateway)
        bus.run()
        return SimpleNamespace(bus=bus, agent=adapters[agent], names=names, site=site)
    yield start
    for gateway in gateways:
        gateway.close()

# ---------- dòng lệnh ----------

def test_the_usage_mentions_the_net_flag():
    assert "[--net]" in USAGE

def test_the_net_flag_takes_no_value_and_is_off_by_default():
    assert _parse_run([*BASE, "--net"])[1]["--net"] is True
    assert "--net" not in _parse_run(BASE)[1]

def test_the_net_flag_can_come_with_the_other_flags():
    options = _parse_run(["policy.yaml", "--net", "--sandbox", "--scenario", "s.yaml", "--log-content"])[1]
    assert options["--net"] is options["--sandbox"] is options["--log-content"] is True

@pytest.mark.parametrize("extra", [["--net", "--net"], ["--net", "docs.python.org"], ["--net=on"]])
def test_a_malformed_net_flag_exits_2_with_usage(capsys, extra):
    assert main(["run", *BASE, *extra]) == 2
    assert "usage:" in capsys.readouterr().err

# ---------- chạy ----------

def test_without_the_flag_nothing_is_fetched(session, capsys):
    world = session()
    assert results(world.agent)[0]["status"] == "stubbed"
    assert world.site.dials == []
    assert NOTE not in capsys.readouterr().err

@pytest.mark.parametrize("policy, url", [(TEAM, PAGE), (DEFAULT, "https://s3cr3t.readthedocs.io/")])
def test_without_the_flag_no_name_leaves_the_machine(session, policy, url):
    world = session(policy=policy, url=url)
    assert results(world.agent)[0]["status"] == "stubbed"
    assert world.names == []

def test_with_the_flag_a_page_reaches_the_doc_reader(session, site, capsys):
    site.serve(reply(b"hello"))
    world = session("--net")
    result, = results(world.agent)
    assert (result["status"], result["data"], result["next_offset"]) == ("executed", "hello", None)
    assert world.names == ["docs.python.org"] and len(site.dials) == 1
    assert NOTE in capsys.readouterr().err

def test_with_the_flag_another_host_still_waits_for_the_owner(session, site):
    site.serve(reply(b"hello"))
    world = session("--net", url=UNKNOWN)
    action_id, = world.bus.pending_approvals()
    assert world.names == [] and site.dials == []
    world.bus.approve(action_id, HUMAN_ID)
    world.bus.run()
    assert results(world.agent)[-1]["data"] == "hello"
    assert world.names == ["example.com"] and len(site.dials) == 1

@pytest.mark.parametrize("agent, role", [("coder_1", "coder"), ("lead_1", "lead"), ("verifier_1", "verifier")])
def test_the_flag_gives_no_other_role_the_network(session, agent, role):
    world = session("--net", agent=agent, role=role)
    result, = results(world.agent)
    assert (result["status"], result["rule"]) == ("denied", "role_not_granted")
    assert world.names == [] and world.site.dials == []
