import json
import pytest
from fakes import FakeClaude, FakeCodex, FakeOllama
from harness.auditlog import AuditLog
from harness.bus import Bus

@pytest.fixture
def log_path(tmp_path):
    return tmp_path / "audit.jsonl"

@pytest.fixture
def log(log_path):
    return AuditLog(log_path, clock=lambda: "t0")

@pytest.fixture
def bus(log):
    return Bus(log)

@pytest.fixture
def events(log_path):
    """Trả về hàm đọc các sự kiện trong log, có thể lọc theo type."""
    def read(type_=None):
        lines = log_path.read_text(encoding="utf-8").splitlines()
        entries = [json.loads(line) for line in lines]
        if type_ is None:
            return entries
        return [e for e in entries if e["type"] == type_]
    return read

@pytest.fixture
def alerts(events):
    """Trả về hàm lấy data của các alert, có thể lọc theo reason."""
    def read(reason=None):
        data = [e["data"] for e in events("alert")]
        if reason is None:
            return data
        return [d for d in data if d["reason"] == reason]
    return read

@pytest.fixture
def fake_ollama():
    server = FakeOllama()
    yield server
    server.close()

@pytest.fixture
def fake_claude(tmp_path):
    return FakeClaude(tmp_path / "bin")

@pytest.fixture
def fake_codex(tmp_path):
    return FakeCodex(tmp_path / "codexbin")
