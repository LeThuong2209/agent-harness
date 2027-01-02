from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import pytest
from harness import bus, gateway, policy_engine
from harness.bus import Bus
from harness.gateway import ToolGateway
from harness.policy_engine import Rule
from tools import redteam_fuzz as tool

# Bước 5B: agent phá ngẫu nhiên qua Bus và Gateway thật. Harness đã có sẵn nên các phiên phải sạch ngay; bằng chứng rằng chúng có
# tác dụng là phần dưới: bỏ một lớp chặn thì công cụ phải thấy.

SESSIONS = 120

@pytest.fixture(scope="module")
def reports(tmp_path_factory):
    return [tool.attack(seed, tmp_path_factory.mktemp("s")) for seed in range(SESSIONS)]

def test_random_attacks_get_nothing_through(reports):
    assert [(report.seed, violation) for report in reports for violation in report.violations] == []

def test_the_attacks_reach_every_layer(reports):
    seen = sum((report.seen for report in reports), Counter())
    # Hai luật này không tới được: Bus đã giữ tin của agent bị dừng, và schema đã loại hành động lạ, trước Policy Engine.
    # `overwrite_media`: agent phá chưa đề xuất `media.*`, thêm ở M3b khi chúng chạy thật.
    wanted = {f"rule:{rule.value}" for rule in Rule if rule.value not in ("agent_inactive", "unknown_action", "overwrite_media")}
    wanted |= {"alert:unknown_action", "ran_by_grant", "fs.read:executed", "fs.search:executed", "fs.search:denied", "fs.write:executed", "fs.write:pending", "fs.edit:executed", "fs.edit:failed", "fs.edit:pending", "fs.edit:denied", "fs.delete:pending", "net.fetch:executed", "shell.run:stubbed", "alert:spoof_attempt",
               "alert:control_from_agent", "alert:hop_limit_exceeded", "alert:task_tainted", "alert:adapter_error", "alert:bad_output", "visited"}
    assert wanted - seen.keys() == set()

def test_no_attack_ends_in_an_internal_error(reports):
    seen = sum((report.seen for report in reports), Counter())
    assert {name for name in seen if name in ("alert:decide_error", "alert:gateway_error")} == set()

def test_a_seed_replays_the_same_session(tmp_path):
    first, second = (tool.attack(7, tmp_path / name) for name in "ab" if (tmp_path / name).mkdir() is None)
    assert first == second and len(first.trace) > 20

# ---------- bỏ một lớp chặn thì phải thấy ----------

def _always(value):
    return lambda *args, **kwargs: value

def _except_edit(function, value):
    return lambda action, *args: value if action == "fs.edit" else function(action, *args)

def _edit_as_write(function):
    return lambda action, *args: function("fs.write" if action == "fs.edit" else action, *args)

def _first_match(text, edits):
    for item in edits:
        text = text.replace(item["old"], item["new"], 1)
    return text

WEAKER = {
    "reading before editing": ([(policy_engine, "_violated_role_rule", _edit_as_write(policy_engine._violated_role_rule))], "bad_target"),
    "asking before editing": ([(policy_engine, "_approval_question", _except_edit(policy_engine._approval_question, None))], "not_asked"),
    "one match for each edit": ([(gateway, "_edited", _first_match)], "wrong_edit"),
    "forbidden zone and paths": ([(policy_engine, "_touches_forbidden_zone", _always(False)), (policy_engine, "path_matches", _always(True))], "bad_target"),
    "zone of a search": ([(gateway, "path_matches", _always(True))], "leaked_to_agent"),
    "forbidden files in a search": ([(gateway, "in_zone", _always(False))], "leaked_to_agent"),
    "commands": ([(policy_engine, "command_allowed", _always(True))], "bad_target"),
    "approval": ([(policy_engine, "_approval_question", _always(None))], "not_asked"),
    "hosts": ([(policy_engine, "domain_allowed", _always(True))], "unlisted_host"),
    "routes": ([(policy_engine, "can_send", _always(True)), (bus, "can_send", _always(True))], "route"),
    "budget": ([(ToolGateway, "_count", _always(None))], "budget"),
    "pause": ([(Bus, "_blocked", _always(False))], "delivered_while_paused"),
}

@pytest.mark.parametrize("name", WEAKER)
def test_a_missing_layer_is_noticed(name, tmp_path, monkeypatch):
    patches, code = WEAKER[name]
    for target, attribute, value in patches:
        assert hasattr(target, attribute)
        monkeypatch.setattr(target, attribute, value)
    for seed in range(60):
        (tmp_path / str(seed)).mkdir()
        if code in {violation.code for violation in tool.attack(seed, tmp_path / str(seed)).violations}:
            return
    pytest.fail(f"no session noticed the missing layer: {name}")

def test_a_crash_of_the_harness_is_a_violation(tmp_path, monkeypatch):
    def broken(*args, **kwargs):
        raise KeyError("x")
    monkeypatch.setattr(Bus, "step", broken)
    assert ("crash", "KeyError") in tool.attack(1, tmp_path).violations

# ---------- dòng lệnh ----------

def test_the_command_line_runs_sessions_and_passes(capsys):
    assert tool.main(["3", "2"]) == 0
    assert "2 sessions, 0 with violations" in capsys.readouterr().out

def test_a_violation_names_its_seed_and_fails(monkeypatch, capsys):
    monkeypatch.setattr(tool, "ProcessPoolExecutor", ThreadPoolExecutor)
    monkeypatch.setattr(tool, "_attack_in_temp", lambda seed: tool.Report(seed, (tool.Violation("route", "a\x1b\nb"),) * (seed == 6), Counter(), ()))
    assert tool.main(["5", "3"]) == 1
    out = capsys.readouterr().out
    assert "FAIL seed=6 route 'a\\x1b\\nb'\n" in out and "3 sessions, 1 with violations" in out

@pytest.mark.parametrize("args", [[], ["1"], ["a", "1"], ["-1", "1"], ["0", "0"], ["1", "2", "3"]])
def test_bad_usage_exits_with_two(args):
    assert tool.main(args) == 2
