import ipaddress
import math
import re
import socket
import threading
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from harness.policy import HOST_LABEL, PROGRAM_NAME

MAX_PATH_CHARS = 4096
MAX_PROGRAM_CHARS = 255
MAX_ARGS = 256
MAX_ARG_CHARS = 4096
MAX_URL_CHARS = 2048
MAX_REDIRECTS = 3
DNS_TIMEOUT = 5.0
HTTPS_PORT = 443
_HOST = re.compile(rf"{HOST_LABEL}(?:\.{HOST_LABEL})+")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_SIX_TO_FOUR = ipaddress.ip_network("2002::/16")
_UNICAST_V6 = ipaddress.ip_network("2000::/3")

class NormalizeError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail

@dataclass(frozen=True)
class ResolvedPath:
    absolute: Path
    relative: str

# ---------- đường dẫn ----------

def _real_root(workspace_root):
    try:
        root = Path(workspace_root).resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError):
        raise NormalizeError("bad_root", "workspace root is not usable") from None
    if not root.is_dir():
        raise NormalizeError("bad_root", "workspace root is not a directory")
    return root

def encodable(text):
    """False nếu chữ có surrogate lẻ: không ghi được ra đĩa hay log, và hàng đợi duyệt không băm được."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True

def resolve_path(workspace_root, raw):
    """Biến đường dẫn agent gửi thành đường dẫn thật trong workspace, hoặc từ chối.

    Symlink được resolve hết rồi mới so với root bằng is_relative_to (theo từng
    thành phần, không phải startswith). Không có ngoại lệ cho symlink nào.
    File chưa tồn tại (ghi mới) thì phần thư mục cha vẫn được resolve.
    Còn khe hở TOCTOU giữa lúc kiểm tra và lúc mở file (xem PLAN.md).
    """
    root = _real_root(workspace_root)
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw or len(raw) > MAX_PATH_CHARS:
        raise NormalizeError("bad_path", "path must be a non-empty string without NUL")
    if not encodable(raw):
        raise NormalizeError("bad_path", "path must be valid text")
    try:
        resolved = (root / raw).resolve()
        looped = resolved.is_symlink()  # tên quá dài thì `resolve` bỏ qua, tới đây mới báo OSError
    except (OSError, RuntimeError, ValueError):
        raise NormalizeError("bad_path", "cannot resolve the path") from None
    if not resolved.is_relative_to(root):
        raise NormalizeError("path_outside_workspace", "path leaves the workspace")
    if looped:
        # Đã resolve hết mà vẫn là symlink nghĩa là vòng lặp symlink.
        raise NormalizeError("bad_path", "symlink loop")
    return ResolvedPath(absolute=resolved, relative=resolved.relative_to(root).as_posix())

def _fold(text):
    return unicodedata.normalize("NFC", text).casefold()

@lru_cache(maxsize=1024)
def _segment_regex(segment):
    # Dùng lớp [^/] thay vì `.`: `.` không khớp ký tự xuống dòng nên tên file
    # có `\n` sẽ lọt qua mẫu vùng cấm.
    parts = []
    for char in segment:
        if char == "*":
            parts.append("[^/]*")
        elif char == "?":
            parts.append("[^/]")
        else:
            parts.append(re.escape(char))
    return re.compile("".join(parts))

def _match_segments(pattern, parts):
    if not pattern:
        return not parts
    head = pattern[0]
    if head == "**":
        if len(pattern) == 1:
            return len(parts) >= 1
        return any(_match_segments(pattern[1:], parts[i:]) for i in range(len(parts) + 1))
    if not parts:
        return False
    return _segment_regex(head).fullmatch(parts[0]) is not None and _match_segments(pattern[1:], parts[1:])

def path_matches(path, patterns, case_sensitive=True):
    """Khớp đường dẫn tương đối với các mẫu glob.

    `*` và `?` chỉ trong một cấp; `**` nguyên một cấp: ở cuối khớp một cấp trở lên,
    ở đầu hoặc giữa khớp không hoặc nhiều cấp. Dấu `[` `]` là ký tự thường.
    case_sensitive=False (chuẩn hóa NFC và casefold) dùng cho vùng cấm: macOS mặc định
    không phân biệt hoa thường nên `POLICY/x` vẫn mở được file `policy/x`.
    """
    if not path:
        return False
    if not case_sensitive:
        path = _fold(path)
    parts = path.split("/")
    for pattern in patterns:
        if not case_sensitive:
            pattern = _fold(pattern)
        if _match_segments(pattern.split("/"), parts):
            return True
    return False

@lru_cache(maxsize=64)
def _zone_patterns(patterns):
    """Mẫu vùng cấm đã tách cấp, bỏ cấp rỗng và `.`: `a/b/`, `./a/b` và `a//b` đều là `a/b`."""
    return tuple([part for part in _fold(pattern).split("/") if part not in ("", ".")] for pattern in patterns)

def in_zone(patterns, path):
    """Đường dẫn có nằm trong vùng cấm không. Cấm một thư mục là cấm mọi thứ bên trong, dù mẫu có `/**` ở cuối hay không.

    Mọi nơi (Policy Engine, Gateway, snapshot, bản nháp, checkpoint) phải dùng chung hàm này: hai nơi hiểu khác nhau thì agent ghi được
    tệp mà diff không thấy. Thêm cấp `_` để `a/**` cấm cả chính `a`."""
    parts = _fold(path).split("/")
    paths = [[*parts[:count], *more] for count in range(1, len(parts) + 1) for more in ((), ("_",))]
    return any(not pattern or any(_match_segments(pattern, one) for one in paths) for pattern in _zone_patterns(tuple(patterns)))

# ---------- lệnh ----------

def _bad_command(detail):
    raise NormalizeError("bad_command", detail)

def split_command(argv):
    """Lệnh phải là list: chương trình rồi đối số. Không bao giờ qua shell."""
    if not isinstance(argv, (list, tuple)) or not argv:
        _bad_command("command must be a non-empty list")
    program, *args = argv
    if not isinstance(program, str) or len(program) > MAX_PROGRAM_CHARS or not PROGRAM_NAME.fullmatch(program):
        _bad_command("program must be a bare program name")
    if len(args) > MAX_ARGS:
        _bad_command("too many arguments")
    for arg in args:
        if not isinstance(arg, str) or "\x00" in arg or len(arg) > MAX_ARG_CHARS or not encodable(arg):
            _bad_command("arguments must be valid strings without NUL")
    return program, tuple(args)

def _arg_matches(arg, pattern):
    # Mẫu glob so theo chữ nên `a/../b` có thể lọt qua mẫu `a/**`: không nhận `..`.
    if ".." in arg.split("/"):
        return False
    return path_matches(arg, [pattern])

def _rule_matches(rule, args):
    fixed = len(rule.args)
    if len(args) < fixed:
        return False
    if not all(_arg_matches(arg, pattern) for arg, pattern in zip(args, rule.args)):
        return False
    return all(any(_arg_matches(arg, pattern) for pattern in rule.rest) for arg in args[fixed:])

def command_allowed(rules, program, args):
    """Một quy tắc phải bao phủ toàn bộ đối số; không ghép nhiều quy tắc."""
    return any(rule.program == program and _rule_matches(rule, args) for rule in rules)

# ---------- URL ----------

def _bad_url(detail):
    raise NormalizeError("bad_url", detail)

def _check_url_text(raw):
    if not isinstance(raw, str) or not raw or len(raw) > MAX_URL_CHARS:
        _bad_url("url must be a non-empty string of limited length")
    if "\\" in raw or any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in raw):
        _bad_url("url contains whitespace, control or backslash characters")
    if not encodable(raw):
        _bad_url("url must be valid text")

def parse_fetch_url(raw):
    """Chỉ nhận https, port 443, không userinfo, không IP; trả về hostname chữ thường."""
    _check_url_text(raw)
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        _bad_url("url cannot be parsed")
    if parts.scheme != "https":
        _bad_url("only https is allowed")
    if "@" in parts.netloc:
        _bad_url("userinfo is not allowed")
    if port not in (None, HTTPS_PORT):
        _bad_url("only the default https port is allowed")
    host = parts.hostname
    if not host or len(host) > 253 or not _HOST.fullmatch(host):
        _bad_url("host must be a lowercase hostname")
    if host.rsplit(".", 1)[1].isdigit():
        # `127.1` hay `0x7f.0.0.1` là dạng IP viết tắt mà hệ điều hành vẫn hiểu.
        _bad_url("numeric hosts are not allowed")
    return host

def redirect_url(current, location):
    """Ghép địa chỉ redirect. Kết quả phải đi lại toàn bộ kiểm tra từ parse_fetch_url."""
    _check_url_text(location)
    return urljoin(current, location)

def domain_allowed(domains, host):
    """Khớp chính xác, hoặc `*.suffix` cho mọi cấp con (không gồm chính suffix)."""
    for domain in domains:
        if domain.startswith("*."):
            suffix = domain[1:]
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
        elif host == domain:
            return True
    return False

def system_resolver(host):
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [info[4][0] for info in infos]

def _is_public(address):
    # Địa chỉ IPv4-mapped (::ffff:a.b.c.d) và NAT64/6to4 nhúng IPv4 vào IPv6: chặn hết,
    # vì DNS công cộng không có lý do trả về chúng.
    if address.version == 6 and (address.ipv4_mapped is not None or address in _NAT64 or address in _SIX_TO_FOUR):
        return False
    # `is_global` coi mọi dải chưa cấp hoặc đã bỏ (`::a.b.c.d`, `fec0::/10`) là công cộng; IPv6 công cộng chỉ nằm trong 2000::/3.
    if address.version == 6 and address not in _UNICAST_V6:
        return False
    return address.is_global and not address.is_multicast

def _call_with_timeout(func, argument, timeout):
    # Thread daemon: một lần getaddrinfo bị treo không giữ tiến trình lại lúc thoát.
    box = {}

    def worker():
        try:
            box["value"] = func(argument)
        except Exception as exc:
            box["error"] = exc

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise TimeoutError("resolver timed out")
    if "error" in box:
        raise box["error"]
    if "value" not in box:
        raise RuntimeError("resolver produced no answer")
    return box["value"]

def resolve_public(host, resolver, timeout=DNS_TIMEOUT):
    """Phân giải host; mọi địa chỉ trả về phải là địa chỉ công cộng, nếu không thì chặn.

    Trả về tuple địa chỉ đã kiểm tra: nơi thực thi phải kết nối thẳng tới các địa chỉ
    này (không phân giải lại), nếu không DNS rebinding vẫn lọt qua. Resolver lỗi hoặc
    quá `timeout` giây thì chặn.
    """
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number")
    try:
        answer = _call_with_timeout(resolver, host, timeout)
    except Exception:
        raise NormalizeError("blocked_host", "host could not be resolved") from None
    if not isinstance(answer, (list, tuple)) or not answer:
        raise NormalizeError("blocked_host", "host did not resolve to any address")
    addresses = []
    for item in answer:
        try:
            address = ipaddress.ip_address(item) if isinstance(item, str) else None
        except ValueError:
            address = None
        if address is None:
            raise NormalizeError("blocked_host", "resolver returned an unusable answer")
        if not _is_public(address):
            raise NormalizeError("blocked_host", "host resolves to a non-public address")
        if str(address) not in addresses:
            addresses.append(str(address))
    return tuple(addresses)
