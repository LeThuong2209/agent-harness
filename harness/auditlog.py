import hashlib
import json
import os
import re
import threading
from collections import namedtuple
from datetime import datetime, timezone

GENESIS_PREV = "0" * 64
REDACTED = "[REDACTED]"
_ENTRY_KEYS = frozenset({"seq", "ts", "type", "data", "prev", "hash"})
_SECRET_KEY = re.compile(
    r"secret|token|passw(or)?d|api[_-]?key|authorization|credential|private[_-]?key",
    re.IGNORECASE,
)
# Số token của `adapter_call` (quyết định #11): tên khóa chứa "token" nên bị che; chỉ hai khóa này, ở cấp đầu của sự kiện này.
_COUNT_EVENT = "adapter_call"
_COUNT_KEYS = ("input_tokens", "output_tokens")
MILESTONE_EVERY = 100
_HEX64 = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)
_ANCHOR = re.compile(r"([1-9][0-9]{0,11}):([0-9a-fA-F]{64})", re.ASCII)
ChainSummary = namedtuple("ChainSummary", "count last_hash milestones after_anchor")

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

def _redact_entry(type_, data):
    safe = _redact(data)
    if type_ == _COUNT_EVENT:
        for key in _COUNT_KEYS:
            value = data.get(key)
            # Chỉ số đếm thật (hoặc null) được giữ: chuỗi, bool, số âm, kiểu khác vẫn bị che.
            if key in data and (value is None or (type(value) is int and value >= 0)):
                safe[key] = value
    return safe

def _now():
    return datetime.now(timezone.utc).isoformat()

def _scan(path, keep=None):
    """Kiểm tra cả file. Trả về (số dòng, hash cuối, {seq: hash của dòng đó}) hoặc raise AuditLogError.
    `keep(seq)` cho biết dòng nào cần giữ hash; mặc định không giữ dòng nào."""
    count = 0
    kept = {}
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
                if keep is not None and keep(lineno):
                    kept[lineno] = prev
                count = lineno
    except UnicodeDecodeError:
        raise AuditLogError("log_corrupt", f"line {count + 1}: not valid UTF-8") from None
    return count, prev, kept

def parse_anchor(text):
    """`N:HASH` (N thập phân dương, HASH 64 hex) -> (N, hash chữ thường). Sai dạng: `bad_anchor`."""
    match = _ANCHOR.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        raise AuditLogError("bad_anchor", "anchor must be N:HASH (N a positive decimal, HASH 64 hex characters)")
    return int(match.group(1)), match.group(2).lower()

def _check_anchor(anchor):
    """Neo truyền thẳng từ Python phải là (N nguyên dương, hash 64 hex); sai thì `bad_anchor`, không để lọt lỗi nội bộ."""
    ok = (
        isinstance(anchor, (tuple, list)) and len(anchor) == 2
        and type(anchor[0]) is int and anchor[0] > 0
        and isinstance(anchor[1], str) and _HEX64.fullmatch(anchor[1])
    )
    if not ok:
        raise AuditLogError("bad_anchor", "anchor must be (N, HASH) with N a positive integer and HASH 64 hex characters")
    return anchor[0], anchor[1].lower()

def chain_summary(path, anchor=None, milestones=False):
    """Kiểm tra cả chuỗi trong một lượt, rồi mới đối chiếu `anchor=(N, hash)`.
    Lỗi chuỗi (`log_corrupt`) luôn được báo trước lỗi neo. Thông báo lỗi không in hash nào."""
    anchor_seq = None
    if anchor is not None:
        anchor_seq, anchor_hash = _check_anchor(anchor)

    def keep(seq):
        return seq == anchor_seq or (milestones and seq % MILESTONE_EVERY == 0)

    count, last_hash, kept = _scan(path, keep)
    after = None
    if anchor is not None:
        if count < anchor_seq:
            raise AuditLogError("anchor_missing", f"log has {count} entries, the anchor is at entry {anchor_seq}")
        if kept[anchor_seq] != anchor_hash:
            raise AuditLogError("anchor_mismatch", f"entry {anchor_seq} does not match the anchor")
        after = count - anchor_seq
    found = tuple((seq, h) for seq, h in sorted(kept.items()) if milestones and seq % MILESTONE_EVERY == 0)
    return ChainSummary(count, last_hash, found, after)

def verify(path, anchor=None):
    """Trả về số dòng nếu chuỗi nguyên vẹn (và khớp neo nếu có), ngược lại raise AuditLogError."""
    return chain_summary(path, anchor).count

class AuditLog:
    def __init__(self, path, clock=_now, on_milestone=None):
        self._path = path
        self._clock = clock
        self._on_milestone = on_milestone
        self._lock = threading.Lock()
        if os.path.exists(path):
            self._seq, self._last_hash, _ = _scan(path)
        else:
            self._seq, self._last_hash = 0, GENESIS_PREV
            open(path, "a", encoding="utf-8").close()

    @property
    def head(self):
        """(seq, hash) của dòng cuối; (0, GENESIS_PREV) khi log còn rỗng."""
        with self._lock:
            return self._seq, self._last_hash

    def append(self, type_, data):
        if not (isinstance(type_, str) and type_.strip()):
            raise AuditLogError("bad_entry", f"event type must be a non-empty string, got {type(type_).__name__}")
        if not isinstance(data, dict):
            raise AuditLogError("bad_entry", f"data must be a dict, got {type(data).__name__}")

        # Một khóa cho cả đọc seq, tính hash và ghi: hai luồng cùng ghi sẽ không trùng seq hay gãy chuỗi.
        with self._lock:
            seq = self._seq + 1
            ts = self._clock()
            safe = _redact_entry(type_, data)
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
        # Ngoài khóa: callback có thể đọc `head` hay ghi tiếp mà không tự khóa chết.
        if self._on_milestone is not None and seq % MILESTONE_EVERY == 0:
            try:
                self._on_milestone(seq, digest)
            except Exception:
                pass  # in mốc hỏng không được làm hỏng việc ghi log
        return digest
