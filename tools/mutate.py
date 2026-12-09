"""Phá cố ý (mutation) có sao lưu và tự khôi phục. Xem `.claude/docs/workflow.md` mục 3.

Cách dùng (từ thư mục gốc dự án, đã `source venv/bin/activate`):

    python tools/mutate.py <file_mutants.py> [chỉ_số ...]

`file_mutants.py` do người dùng script viết, định nghĩa danh sách `MUTANTS`; mỗi phần tử là
`(đường_dẫn_tương_đối, tên, đoạn_cũ, đoạn_mới)`. `đoạn_cũ` phải xuất hiện **đúng một lần** trong file,
nếu không lần phá đó bị báo NOT APPLICABLE (không tính là bị diệt). Ví dụ:

    MUTANTS = [
        ("harness/gateway.py", "cap exclusive", "if len(body) > self._max_write:", "if len(body) >= self._max_write:"),
    ]

Với mỗi lần phá, script ghi file đã sửa, xóa `__pycache__`, chạy cả bộ test (`pytest -x`), rồi luôn
khôi phục nguyên văn file (kể cả khi bị ngắt). Một lần phá mà bộ test vẫn xanh là SURVIVED: phân loại
(test yếu, mã thừa, mutant tương đương) trước khi làm gì. Script từ chối chạy nếu bộ test chưa xanh,
vì khi đó mọi lần phá đều "bị diệt" một cách vô nghĩa.
"""

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TIMEOUT = 300

def run_tests():
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider"],
            cwd=ROOT, capture_output=True, text=True, timeout=TIMEOUT, env=env,
        )
    except subprocess.TimeoutExpired:
        return False, "timeout"
    lines = proc.stdout.strip().splitlines()
    return proc.returncode == 0, (lines[-1] if lines else proc.stderr.strip()[-200:])

def clear_bytecode():
    for folder in ("harness", "tests"):
        for cache in (ROOT / folder).rglob("__pycache__"):
            shutil.rmtree(cache, ignore_errors=True)

def load_mutants(path):
    spec = importlib.util.spec_from_file_location("mutants_file", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return list(module.MUTANTS)

def main(argv):
    if not argv:
        print(__doc__)
        return 2
    mutants = load_mutants(argv[0])
    only = {int(item) for item in argv[1:]} or None
    green, tail = run_tests()
    if not green:
        print(f"Bộ test chưa xanh ({tail}); sửa trước khi phá cố ý.")
        return 2
    originals = {}
    survivors = []
    for index, (relative, name, old, new) in enumerate(mutants):
        if only is not None and index not in only:
            continue
        path = ROOT / relative
        if relative not in originals:
            originals[relative] = path.read_text(encoding="utf-8")
        original = originals[relative]
        if original.count(old) != 1:
            print(f"[{index}] NOT APPLICABLE ({original.count(old)} matches): {name}")
            survivors.append((index, name, "not applicable"))
            continue
        try:
            path.write_text(original.replace(old, new), encoding="utf-8")
            clear_bytecode()
            green, tail = run_tests()
        finally:
            path.write_text(original, encoding="utf-8")
        print(f"[{index}] {'SURVIVED' if green else 'KILLED  '} {name}  | {tail}")
        if green:
            survivors.append((index, name, tail))
    for relative, text in originals.items():
        if (ROOT / relative).read_text(encoding="utf-8") != text:
            print(f"KHÔI PHỤC LỖI: {relative}")
            return 1
    clear_bytecode()
    print(f"Đã khôi phục nguyên văn mọi file. Sống sót hoặc không áp dụng được: {len(survivors)}")
    for index, name, tail in survivors:
        print(f"  [{index}] {name}: {tail}")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
