"""Tải một trang web cho `net.fetch` (4F-1): chỉ `GET` qua https, chỉ chữ, có trần thời gian và dung lượng.

Không biết gì về policy: bên gọi đưa địa chỉ IP đã kiểm, và hàm `authorize` quyết định từng redirect. Lỗi chỉ mang mã
cố định, không chép gì máy chủ gửi về.
"""

import hashlib
import http.client
import selectors
import socket
import ssl
import string
import threading
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from os import strerror
from urllib.parse import quote, urlsplit
from harness.normalize import HTTPS_PORT, MAX_REDIRECTS, NormalizeError, parse_fetch_url, redirect_url
from harness.pages import MAX_HEADINGS, markdown_headings

FETCH_TIMEOUT = 20.0
MAX_FETCH_BYTES = 1_048_576
USER_AGENT = "Mozilla/5.0 (compatible; doc-reader)"
_POLL = 0.05
_OK = 200
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_HTML, _JSON = "text/html", "application/json"
_TYPES = frozenset({_HTML, "text/plain", "text/markdown", _JSON})
_CHARSETS = {
    "utf-8": "utf-8-sig", "utf8": "utf-8-sig", "ascii": "ascii", "us-ascii": "ascii",
    "iso-8859-1": "latin-1", "latin-1": "latin-1", "latin1": "latin-1",
}
_BLOCKS = frozenset({
    "address", "article", "aside", "blockquote", "body", "br", "caption", "dd", "details", "div", "dl", "dt", "fieldset",
    "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "head", "header", "hr", "html", "legend", "li",
    "main", "nav", "ol", "option", "p", "pre", "section", "summary", "table", "tbody", "tfoot", "thead", "title", "tr", "ul",
})
_CELLS = frozenset({"td", "th"})
_RAW = frozenset({"script", "style"})
_LEVELS = {f"h{level}": level for level in range(1, 7)}

class FetchError(ValueError):
    """`connected`: đã nối được tới một máy chủ ở bất kỳ chặng nào. `address`: địa chỉ đã nối của host hiện tại, nếu có."""
    def __init__(self, code, *, status=None, redirects=0, address=None, connected=False):
        super().__init__(code)
        self.code = code
        self.status = status
        self.redirects = redirects
        self.address = address
        self.connected = connected

@dataclass(frozen=True)
class Page:
    """`length` và `sha256` tính trên byte gốc máy chủ gửi, không phải trên `text` đã rút. `headings`: (vị trí trong `text`, cấp)."""
    text: str
    host: str
    status: int
    redirects: int
    address: str
    length: int
    sha256: str
    headings: tuple = ()

# ---------- HTML thành chữ ----------

class _TextParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = []
        self.headings = []
        self._size = 0
        self._level = None
        self._break = False
        self._space = False
        self._pre = 0
        self._templates = 0
        self._raw = None

    def handle_startendtag(self, tag, attrs):
        # HTML bỏ qua dấu `/` cuối thẻ: `<script/>` vẫn là thẻ mở, nên không được coi là đã đóng.
        self.handle_starttag(tag, attrs)

    def handle_starttag(self, tag, attrs):
        if self._raw is not None:
            return
        if tag in _RAW:
            self._raw = tag
        elif tag == "template":
            self._templates += 1
        elif not self._templates:
            if tag == "pre":
                self._pre += 1
            self._level = _LEVELS.get(tag, self._level)
            self._separate(tag)

    def handle_endtag(self, tag):
        if self._raw is not None:
            if tag == self._raw:
                self._raw = None
        elif tag == "template":
            self._templates = max(0, self._templates - 1)
        elif not self._templates:
            if tag == "pre":
                self._pre = max(0, self._pre - 1)
            if tag in _LEVELS:
                # Tiêu đề rỗng: chữ đứng sau nó không phải tiêu đề.
                self._level = None
            self._separate(tag)

    def handle_data(self, data):
        # Rỗng khi đoạn chữ chỉ gồm mã ký tự không hợp lệ, ví dụ `&#1;`.
        if not data or self._raw is not None or self._templates:
            return
        if self._pre:
            self._emit(data)
            return
        words = data.split()
        self._space = self._space or data[0].isspace()
        if words:
            self._emit(" ".join(words))
            self._space = data[-1].isspace()

    def _separate(self, tag):
        if tag in _BLOCKS:
            self._break = True
        elif tag in _CELLS:
            self._space = True

    def _emit(self, text):
        if self.out:
            if self._break:
                if not self.out[-1].endswith("\n"):
                    self._put("\n")
            elif self._space:
                self._put(" ")
        self._break = self._space = False
        if self._level is not None:
            if len(self.headings) < MAX_HEADINGS:
                self.headings.append((self._size, self._level))
            self._level = None
        self._put(text)

    def _put(self, text):
        self.out.append(text)
        self._size += len(text)

def read_html(source):
    """(chữ nhìn thấy được của trang, các tiêu đề): mỗi khối một dòng, `pre` giữ nguyên; bỏ script, style, template và chú thích."""
    parser = _TextParser()
    parser.feed(source)
    parser.close()
    return "".join(parser.out), tuple(parser.headings)

def html_text(source):
    return read_html(source)[0]

# ---------- kết nối ----------

def _context():
    return ssl.create_default_context()

def _dial(address, timeout, cancel):
    """Nối TCP tới đúng một IP, không phân giải tên. Hết giờ hoặc bị hủy thì `TimeoutError`."""
    deadline = time.monotonic() + timeout
    sock = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        with selectors.DefaultSelector() as selector:
            try:
                sock.connect((address, HTTPS_PORT))
            except BlockingIOError:
                selector.register(sock, selectors.EVENT_WRITE)
                while not selector.select(_POLL):
                    if cancel.is_set() or time.monotonic() >= deadline:
                        raise TimeoutError("connection attempt stopped") from None
        error = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if error:
            raise OSError(error, strerror(error))
        sock.setblocking(True)
        return sock
    except BaseException:
        sock.close()
        raise

class _Trip:
    """Một lần tải, kể cả redirect: hạn chung, việc hủy, và những gì cần báo khi lỗi.

    Hạn của socket chỉ tính cho từng lần đọc, nên một luồng canh đóng kết nối khi hết giờ hoặc bị hủy. Bị đóng như vậy có
    thể trông giống hết trang bình thường: sau mỗi lần đọc phải gọi `check`.
    """
    def __init__(self, cancel):
        self.cancel = cancel
        self.status = None
        self.redirects = 0
        self.address = None
        self.connected = False
        self._deadline = time.monotonic() + FETCH_TIMEOUT
        self._sock = None
        self._lock = threading.Lock()
        self._done = False

    def __enter__(self):
        threading.Thread(target=self._watch, name="fetch-watch", daemon=True).start()
        return self

    def __exit__(self, *exc):
        self._done = True

    def left(self):
        return self._deadline - time.monotonic()

    def error(self, code):
        return FetchError(code, status=self.status, redirects=self.redirects, address=self.address, connected=self.connected)

    def check(self):
        if self.cancel.is_set():
            raise self.error("cancelled")
        if self.left() <= 0:
            raise self.error("timeout")

    def hold(self, sock):
        with self._lock:
            self._sock = sock

    def _watch(self):
        while not self._done:
            if self.cancel.wait(max(0, min(_POLL, self.left()))) or self.left() <= 0:
                break
        # Lặp lại: kết nối có thể được giao cho luồng này giữ ngay sau lần đóng đầu.
        while not self._done:
            with self._lock:
                if self._sock is not None:
                    try:
                        # Không dùng `SSLSocket.shutdown`: nó gỡ lớp TLS trong khi luồng kia còn đang đọc.
                        socket.socket.shutdown(self._sock, socket.SHUT_RDWR)
                    except OSError:
                        pass
            time.sleep(_POLL)

def _connect(trip, addresses):
    for index, address in enumerate(addresses):
        trip.check()
        try:
            # Chia đều thời gian còn lại: một địa chỉ không trả lời không được dùng hết phần của các địa chỉ sau.
            sock = _dial(address, trip.left() / (len(addresses) - index), trip.cancel)
        except OSError:
            continue
        trip.address = address
        trip.connected = True
        return sock
    trip.check()
    raise trip.error("connect_failed")

def _secure(trip, context, raw, host):
    # Báo EOF thiếu `close_notify`, nếu không một trang bị cắt giữa chừng trông như đã hết.
    try:
        sock = context.wrap_socket(raw, server_hostname=host, do_handshake_on_connect=False, suppress_ragged_eofs=False)
    except (OSError, ValueError):
        raw.close()
        raise trip.error("tls_failed") from None
    trip.hold(sock)
    try:
        sock.do_handshake()
    except (OSError, ValueError):
        _drop(trip, sock)
        trip.check()
        raise trip.error("tls_failed") from None
    return sock

def _drop(trip, sock):
    # Thôi giữ trước khi đóng: luồng canh không được chạm vào một fd đã trả lại cho hệ điều hành.
    trip.hold(None)
    sock.close()

# ---------- HTTP ----------

def _target(url):
    parts = urlsplit(url)
    try:
        path, query = (quote(part, safe=string.punctuation) for part in (parts.path or "/", parts.query))
    except UnicodeEncodeError:
        raise NormalizeError("bad_url", "url contains characters that cannot be encoded") from None
    return f"{path}?{query}" if query else path

def _send(conn, host, target):
    conn.putrequest("GET", target, skip_host=True, skip_accept_encoding=True)
    for name, value in (("Host", host), ("User-Agent", USER_AGENT), ("Accept-Encoding", "identity"), ("Connection", "close")):
        conn.putheader(name, value)
    conn.endheaders()

def _codec(trip, headers):
    """Kiểm loại nội dung và bảng mã trước khi đọc body; trả `(loại, codec)`."""
    # Không dùng `get_content_type`: thiếu hoặc sai header thì nó tự coi là text/plain.
    type_ = headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    if type_ not in _TYPES:
        raise trip.error("bad_content_type")
    codec = _CHARSETS.get(headers.get_content_charset("utf-8"))
    if codec is None or headers.get("Content-Encoding") is not None:
        raise trip.error("bad_encoding")
    return type_, codec

def _body(trip, response):
    # Đọc từng phần bằng `read1`: với cỡ chunk âm, `read(n)` của http.client bỏ qua `n` và đọc không giới hạn.
    parts, size = [], 0
    while part := response.read1(MAX_FETCH_BYTES + 1 - size):
        parts.append(part)
        size += len(part)
        if size > MAX_FETCH_BYTES:
            raise trip.error("too_large")
    trip.check()
    # Máy chủ đóng sớm không gây lỗi; `length` là số byte còn thiếu so với `Content-Length`.
    if response.length:
        raise trip.error("bad_response")
    return b"".join(parts)

def _answer(trip, conn, host, target):
    """Trả `Page`, hoặc giá trị `Location` khi máy chủ chuyển hướng."""
    _send(conn, host, target)
    with conn.getresponse() as response:
        trip.check()
        trip.status = response.status
        if response.status in _REDIRECTS:
            location = response.headers.get("Location")
            if location is None:
                raise trip.error("bad_response")
            return location
        if response.status != _OK:
            raise trip.error("http_status")
        type_, codec = _codec(trip, response.headers)
        raw = _body(trip, response)
    try:
        text = raw.decode(codec)
    except UnicodeDecodeError:
        raise trip.error("bad_encoding") from None
    text, headings = read_html(text) if type_ == _HTML else (text, () if type_ == _JSON else markdown_headings(text))
    return Page(text=text, host=host, status=trip.status, redirects=trip.redirects, address=trip.address, length=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(), headings=headings)

def _visit(trip, context, host, target, addresses):
    sock = _secure(trip, context, _connect(trip, addresses), host)
    conn = http.client.HTTPConnection(host)
    # Không bao giờ để `http.client` tự nối lại: nó sẽ phân giải tên và không có TLS.
    conn.auto_open = 0
    conn.sock = sock
    try:
        return _answer(trip, conn, host, target)
    except FetchError:
        raise
    except (OSError, http.client.HTTPException, ValueError):
        trip.check()
        raise trip.error("bad_response") from None
    finally:
        _drop(trip, sock)

def fetch(url, addresses, *, authorize, cancel=None):
    """Tải `url` qua các IP đã kiểm. `authorize(url mới)` trả các IP được phép cho một redirect, hoặc `None` để từ chối."""
    host, target = parse_fetch_url(url), _target(url)
    context = _context()
    with _Trip(threading.Event() if cancel is None else cancel) as trip:
        while True:
            answer = _visit(trip, context, host, target, addresses)
            if isinstance(answer, Page):
                return answer
            if trip.redirects == MAX_REDIRECTS:
                raise trip.error("too_many_redirects")
            try:
                url = redirect_url(url, answer)
                host, target = parse_fetch_url(url), _target(url)
            except ValueError:
                raise trip.error("redirect_refused") from None
            addresses = authorize(url)
            if addresses:
                # Từ đây là host mới: địa chỉ của host cũ không được đứng cạnh tên nó trong log.
                trip.address = None
            trip.check()
            if not addresses:
                raise trip.error("redirect_refused")
            trip.redirects += 1
            trip.status = None
