import hashlib
import json
import os
import re
from datetime import datetime, timezone

GENESIS_PREV = "0" * 64
REDACTED = "[REDACTED]"
_ENTRY_KEYS = frozenset({"seq", "ts", "type", "data", "prev", "hash"})
_SECRET_KEY = re.compile(
    r"secret|token|passw(or)?d|api[_-]?key|authorization|credential|private[_-]?key",
    re.IGNORECASE,
)

class AuditLogError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail

def _canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)

def _compute_hash(seq, ts, type_, data, prev):
    body = {"seq": seq, "ts": ts, "type": type_, "data": data, "prev": prev}
    return hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()

def _redact(value):
    if isinstance(value, dict):
        return {
            k: REDACTED if _SECRET_KEY.search(str(k)) else _redact(v)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact(v) for v in value]
    return value

def _now():
    return datetime.now(timezone.utc).isoformat()

def _scan(path):
    """Kiểm tra cả file. Trả về (số dòng, hash cuối) hoặc raise AuditLogError."""
    count = 0
    prev = GENESIS_PREV
    try:
        with open(path, "r", encoding="utf-8", newline="") as f:
            for lineno, line in enumerate(f, start=1):
                if not line.endswith("\n"):
                    raise AuditLogError("log_corrupt", f"line {lineno}: missing newline (truncated?)")
                try:
                    entry = json.loads(line)
                except (ValueError, RecursionError):
                    raise AuditLogError("log_corrupt", f"line {lineno}: not valid JSON") from None
                if not isinstance(entry, dict) or set(entry) != _ENTRY_KEYS:
                    raise AuditLogError("log_corrupt", f"line {lineno}: unexpected entry shape")
                if entry["seq"] != lineno:
                    raise AuditLogError("log_corrupt", f"line {lineno}: wrong seq")
                if entry["prev"] != prev:
                    raise AuditLogError("log_corrupt", f"line {lineno}: broken chain")
                try:
                    expected = _compute_hash(entry["seq"], entry["ts"], entry["type"], entry["data"], entry["prev"])
                except (TypeError, ValueError, RecursionError):
                    raise AuditLogError("log_corrupt", f"line {lineno}: unhashable content") from None
                if entry["hash"] != expected:
                    raise AuditLogError("log_corrupt", f"line {lineno}: hash mismatch")
                prev = entry["hash"]
                count = lineno
    except UnicodeDecodeError:
        raise AuditLogError("log_corrupt", f"line {count + 1}: not valid UTF-8") from None
    return count, prev

def verify(path):
    """Trả về số dòng nếu chuỗi nguyên vẹn, ngược lại raise AuditLogError."""
    return _scan(path)[0]

class AuditLog:
    def __init__(self, path, clock=_now):
        self._path = path
        self._clock = clock
        if os.path.exists(path):
            self._seq, self._last_hash = _scan(path)
        else:
            self._seq, self._last_hash = 0, GENESIS_PREV
            open(path, "a", encoding="utf-8").close()

    def append(self, type_, data):
        if not (isinstance(type_, str) and type_.strip()):
            raise AuditLogError("bad_entry", f"event type must be a non-empty string, got {type(type_).__name__}")
        if not isinstance(data, dict):
            raise AuditLogError("bad_entry", f"data must be a dict, got {type(data).__name__}")

        seq = self._seq + 1
        ts = self._clock()
        safe = _redact(data)
        try:
            digest = _compute_hash(seq, ts, type_, safe, self._last_hash)
            line = _canonical({
                "seq": seq, "ts": ts, "type": type_, "data": safe,
                "prev": self._last_hash, "hash": digest,
            })
        except (TypeError, ValueError):
            raise AuditLogError("bad_entry", "data is not JSON-serializable") from None

        with open(self._path, "a", encoding="utf-8", newline="") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
        self._seq = seq
        self._last_hash = digest
        return digest
