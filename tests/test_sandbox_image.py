import shlex
from pathlib import Path
import pytest

SANDBOX = Path(__file__).resolve().parents[1] / "sandbox"
BASE = "python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
# PyPI /pypi/<gói>/<phiên bản>/json, 2026-12-22. Wheel py3-none-any, riêng PyYAML cp313 manylinux aarch64.
WHEELS = {
    "iniconfig==2.3.1": "9121e2c1fdb355232495be3194c8dfe87ccc2d5dee45947b78e68f499790d7a7",
    "packaging==26.4": "81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2",
    "pluggy==1.7.0": "7dd7b0d8832ba3cb632c306926ded123429211b83641b35dc5c41ad2d34f9bec",
    "Pygments==2.21.0": "2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9",
    "pytest==9.2.0": "07acdcf88ec174f907dc01af70bf52d49b014bbab03faeeade31c96b18c2e588",
    "PyYAML==6.0.4": "41b4669c3a8fd5750e594dff59d3e62d40e321fec467b50449603710ed0a68f3",
}

def instructions():
    lines = (SANDBOX / "Dockerfile").read_text(encoding="utf-8").replace("\\\n", " ").splitlines()
    return [shlex.split(line) for line in lines if line.strip() and not line.lstrip().startswith("#")]

def requirements():
    lines = (SANDBOX / "requirements.txt").read_text(encoding="utf-8").splitlines()
    return [line.split() for line in lines if line.strip() and not line.lstrip().startswith("#")]

def test_image_uses_only_the_pinned_base_and_no_extra_instructions():
    steps = instructions()
    assert steps[0] == ["FROM", BASE]
    assert [step[0] for step in steps] == ["FROM", "COPY", "RUN", "USER"]

def test_image_copies_only_the_dependency_list():
    assert [step for step in instructions() if step[0] == "COPY"] == [["COPY", "requirements.txt", "/tmp/requirements.txt"]]

def test_image_installs_only_hashed_wheels_at_build_time():
    (step,) = [step for step in instructions() if step[0] == "RUN"]
    assert step[:5] == ["RUN", "python", "-m", "pip", "install"]
    assert sorted(step[5:-2]) == sorted(["--no-cache-dir", "--require-hashes", "--only-binary=:all:"])
    assert step[-2:] == ["-r", "/tmp/requirements.txt"]

def test_image_defaults_to_the_sandbox_user():
    assert instructions()[-1] == ["USER", "65534:65534"]

def test_image_has_exactly_the_linux_python_313_dependency_set():
    assert sorted(row[0] for row in requirements()) == sorted(WHEELS)

@pytest.mark.parametrize("pin", WHEELS)
def test_image_pins_the_pypi_wheel_digest(pin):
    (row,) = [row for row in requirements() if row[0] == pin]
    assert row == [pin, "--hash=sha256:" + WHEELS[pin]]
