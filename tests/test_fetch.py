"""Tải trang web (4F-1): `harness/fetch.py` với kết nối giả. Không test nào ra mạng hay phân giải DNS.

`_dial` (nối TCP) và `_context` (cấu hình TLS) là hai chỗ được thay; phần HTTP chạy thật trên `socketpair`.
"""

import ast
import errno
import hashlib
import re
import selectors
import socket
import ssl
import threading
import time
import traceback
from pathlib import Path
import pytest
from harness import fetch as web
from harness.fetch import FetchError, fetch, html_text
from harness.normalize import MAX_REDIRECTS, NormalizeError

URL = "https://docs.example.org/3/library/os.html"
HOST = "docs.example.org"
IP = "93.184.216.34"
IP2 = "93.184.216.35"
MARKER = "s3cr3t-from-server"
HOLD = object()
RESET = object()

class FakeTls(socket.socket):
    """Như SSLSocket: lấy hẳn fd của socket gốc, bắt tay riêng, và có thể báo EOF thiếu `close_notify`."""
    def __init__(self, raw, context):
        timeout = raw.gettimeout()
        super().__init__(fileno=raw.detach())
        self.settimeout(timeout)
        self._context = context

    def shutdown(self, how):
        # SSLSocket thật gỡ lớp TLS ở đây, nên luồng khác không được gọi trong lúc đang đọc.
        self._context.tls_shutdowns += 1
        super().shutdown(how)

    def do_handshake(self):
        if self._context.handshake_error is not None:
            raise self._context.handshake_error

    def recv_into(self, *args):
        count = super().recv_into(*args)
        if count == 0 and self._context.ragged:
            raise ssl.SSLEOFError(ssl.SSL_ERROR_EOF, MARKER)
        return count

class FakeContext:
    def __init__(self):
        self.wraps = []
        self.tls_shutdowns = 0
        self.wrap_error = None
        self.handshake_error = None
        self.ragged = False

    def wrap_socket(self, sock, **kwargs):
        self.wraps.append(kwargs)
        if self.wrap_error is not None:
            raise self.wrap_error
        return FakeTls(sock, self)

class Site:
    """Máy chủ giả: mỗi lần nối lấy một kịch bản đã xếp. Nối nhiều hơn số kịch bản là test đỏ."""
    def __init__(self):
        self.context = FakeContext()
        self.dials = []
        self.requests = []
        self.stalled = threading.Event()
        self.closed = []
        self._scripts = []

    def serve(self, *steps):
        """`steps`: bytes, số giây nghỉ, HOLD (im lặng tới khi khách đóng), RESET, hoặc iterable các bước đó."""
        self._scripts.append(steps)

    def refuse(self, error):
        self._scripts.append(error)

    def dial(self, address, timeout, cancel):
        self.dials.append((address, timeout))
        assert self._scripts, "unexpected connection"
        script = self._scripts.pop(0)
        if isinstance(script, Exception):
            raise script
        if callable(script):
            return script(timeout, cancel)
        client, server = socket.socketpair()
        closed = threading.Event()
        self.closed.append(closed)
        threading.Thread(target=self._run, args=(server, script, closed), name="site", daemon=True).start()
        return client

    def on_dial(self, func):
        self._scripts.append(func)

    @property
    def addresses(self):
        return [address for address, _ in self.dials]

    def _run(self, sock, steps, closed):
        with sock:
            sock.settimeout(5)
            try:
                self.requests.append(self._read_request(sock))
                if self._play(sock, steps):
                    sock.shutdown(socket.SHUT_WR)
                    self._wait_close(sock)
            except TimeoutError:
                return
            except OSError:
                pass
            closed.set()

    def _read_request(self, sock):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        return data

    def _wait_close(self, sock):
        while sock.recv(65536):
            pass

    def _play(self, sock, steps):
        for step in steps:
            if step is HOLD:
                self.stalled.set()
                self._wait_close(sock)
                return False
            if step is RESET:
                return False
            if isinstance(step, bytes):
                sock.sendall(step)
            elif isinstance(step, float):
                time.sleep(step)
            elif not self._play(sock, step):
                return False
        return True

@pytest.fixture(autouse=True)
def no_dns(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("DNS must not be used")
    monkeypatch.setattr(socket, "getaddrinfo", refuse)

@pytest.fixture
def site(monkeypatch):
    fake = Site()
    monkeypatch.setattr(web, "_dial", fake.dial)
    monkeypatch.setattr(web, "_context", lambda: fake.context)
    return fake

@pytest.fixture
def short(monkeypatch):
    monkeypatch.setattr(web, "FETCH_TIMEOUT", 0.3)

def head(status=200, reason="OK", **headers):
    lines = [f"HTTP/1.1 {status} {reason}"]
    lines += [f"{name.replace('_', '-')}: {value}" for name, value in headers.items()]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")

def reply(body=b"hello", type_="text/plain", status=200, **headers):
    if type_ is not None:
        headers["Content_Type"] = type_
    return head(status, Content_Length=len(body), **headers) + body

def moved(location, status=302):
    return head(status, "Found", Location=location, Content_Length=0)

def drip(seconds=4.0):
    for _ in range(int(seconds / 0.02)):
        yield b"a"
        yield 0.02

def never(url):
    raise AssertionError("authorize must not be called")

def allow(*addresses):
    return lambda url: addresses or (IP2,)

def get(url=URL, addresses=(IP,), authorize=never, cancel=None):
    return fetch(url, addresses, authorize=authorize, cancel=cancel)

def fails(code, **kwargs):
    with pytest.raises(FetchError) as caught:
        get(**kwargs)
    assert caught.value.code == code
    return caught.value

def request_line(raw):
    return raw.split(b"\r\n", 1)[0].decode("ascii")

def request_headers(raw):
    lines = raw.decode("ascii").split("\r\n\r\n", 1)[0].split("\r\n")[1:]
    return [tuple(line.split(": ", 1)) for line in lines]

# ---------- kết quả và yêu cầu ----------

def test_a_page_carries_text_and_what_the_log_needs(site):
    site.serve(reply(b"hello"))
    page = get()
    assert (page.text, page.host, page.status, page.redirects, page.address) == ("hello", HOST, 200, 0, IP)
    assert (page.length, page.sha256) == (5, hashlib.sha256(b"hello").hexdigest())

def test_length_and_hash_cover_the_raw_bytes_not_the_extracted_text(site):
    raw = "<p>é</p>".encode()
    site.serve(reply(raw, "text/html"))
    page = get()
    assert (page.text, page.length, page.sha256) == ("é", len(raw), hashlib.sha256(raw).hexdigest())

def test_the_hash_covers_bytes_that_are_not_utf_8(site):
    site.serve(reply(b"\xe9", "text/plain; charset=latin-1"))
    page = get()
    assert (page.length, page.sha256) == (1, hashlib.sha256(b"\xe9").hexdigest())

def test_the_request_is_a_get_with_only_the_fixed_headers(site):
    site.serve(reply())
    get()
    assert request_line(site.requests[0]) == "GET /3/library/os.html HTTP/1.1"
    assert sorted((name.lower(), value) for name, value in request_headers(site.requests[0])) == [
        ("accept-encoding", "identity"), ("connection", "close"), ("host", HOST), ("user-agent", web.USER_AGENT),
    ]

def test_the_user_agent_does_not_name_the_project_or_the_runtime():
    assert web.USER_AGENT
    assert not re.search("harness|python|claude|codex", web.USER_AGENT, re.IGNORECASE)

@pytest.mark.parametrize("url, target", [
    (f"https://{HOST}", "/"),
    (f"https://{HOST}?q=1", "/?q=1"),
    (f"https://{HOST}/a?q=1&r=2", "/a?q=1&r=2"),
    (f"https://{HOST}/a#part", "/a"),
    (f"https://{HOST}:443/a", "/a"),
    (f"https://{HOST}/é?q=ộ", "/%C3%A9?q=%E1%BB%99"),
    (f"https://{HOST}/a%20b%2Fc?q=%C3%A9", "/a%20b%2Fc?q=%C3%A9"),
])
def test_request_target(site, url, target):
    site.serve(reply())
    get(url)
    assert request_line(site.requests[0]) == f"GET {target} HTTP/1.1"

def test_proxy_variables_are_ignored(site, monkeypatch):
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    site.serve(reply())
    get()
    assert site.addresses == [IP]
    assert request_line(site.requests[0]).startswith("GET /3/")

@pytest.mark.parametrize("url", ["http://docs.example.org/", "https://127.0.0.1/", "https://u:p@docs.example.org/", "https://docs.example.org:8443/"])
def test_an_invalid_first_url_never_connects(site, url):
    with pytest.raises(NormalizeError):
        get(url)
    assert site.dials == []

def test_a_url_that_cannot_be_encoded_never_connects(site):
    with pytest.raises(NormalizeError) as caught:
        get(f"https://{HOST}/\ud800")
    assert caught.value.code == "bad_url"
    assert site.dials == []

def test_the_module_does_not_import_policy_or_gateway():
    tree = ast.parse(Path(web.__file__).read_text(encoding="utf-8"))
    names = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    names |= {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    assert "harness.normalize" in names
    assert not names & {"harness", "harness.policy", "harness.policy_engine", "harness.gateway", "harness.approvals"}

# ---------- kết nối ----------

def test_the_next_address_is_tried_when_a_connection_is_refused(site):
    site.refuse(ConnectionRefusedError())
    site.serve(reply())
    assert get(addresses=(IP, IP2)).address == IP2
    assert site.addresses == [IP, IP2]

def test_only_the_first_working_address_is_used(site):
    site.serve(reply())
    assert get(addresses=(IP, IP2)).address == IP
    assert site.addresses == [IP]

def test_all_addresses_failing_is_connect_failed(site):
    site.refuse(ConnectionRefusedError(MARKER))
    site.refuse(OSError(MARKER))
    error = fails("connect_failed", addresses=(IP, IP2))
    assert (error.connected, error.address, error.status, error.redirects) == (False, None, None, 0)
    assert site.addresses == [IP, IP2]

def test_no_address_is_connect_failed(site):
    assert fails("connect_failed", addresses=()).connected is False
    assert site.dials == []

def test_every_address_shares_one_time_limit(site, short):
    def slow(timeout, cancel):
        time.sleep(0.1)
        raise ConnectionRefusedError
    for _ in range(10):
        site.on_dial(slow)
    fails("timeout", addresses=(IP,) * 10)
    given = [timeout for _, timeout in site.dials]
    assert 2 <= len(given) <= 4
    assert given == sorted(given, reverse=True) and given[0] <= 0.3 and given[1] <= 0.21

def hang(timeout, cancel):
    time.sleep(timeout)
    raise TimeoutError

def test_an_address_that_never_answers_leaves_time_for_the_next(site, monkeypatch):
    monkeypatch.setattr(web, "FETCH_TIMEOUT", 1.0)
    site.on_dial(hang)
    site.serve(reply())
    assert get(addresses=(IP, IP2)).address == IP2
    assert site.addresses == [IP, IP2]

def test_addresses_that_never_answer_get_equal_shares(site, monkeypatch):
    monkeypatch.setattr(web, "FETCH_TIMEOUT", 0.9)
    for _ in range(3):
        site.on_dial(hang)
    fails("timeout", addresses=(IP,) * 3)
    assert [timeout for _, timeout in site.dials] == pytest.approx([0.3] * 3, abs=0.1)

def test_time_an_address_did_not_use_goes_to_the_next(site):
    site.refuse(ConnectionRefusedError())
    site.serve(reply())
    get(addresses=(IP, IP2))
    limit = web.FETCH_TIMEOUT
    assert [timeout for _, timeout in site.dials] == pytest.approx([limit / 2, limit], abs=1)

def test_a_connection_that_hangs_is_a_timeout(site, short):
    site.on_dial(hang)
    assert fails("timeout").connected is False

@pytest.mark.parametrize("family, address", [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")])
def test_dial_connects_to_the_given_address(monkeypatch, family, address):
    with socket.socket(family) as server:
        server.bind((address, 0))
        server.listen()
        monkeypatch.setattr(web, "HTTPS_PORT", server.getsockname()[1])
        with web._dial(address, 2.0, threading.Event()) as client:
            assert client.getpeername()[:2] == server.getsockname()[:2]
            assert client.getblocking() is True

def test_dial_reports_a_refused_connection(monkeypatch):
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        monkeypatch.setattr(web, "HTTPS_PORT", unused.getsockname()[1])
        with pytest.raises(OSError):
            web._dial("127.0.0.1", 2.0, threading.Event())

class NeverReady(selectors.DefaultSelector):
    def select(self, timeout=None):
        time.sleep(0.01)
        return []

@pytest.fixture
def stuck(monkeypatch):
    """Một lần nối TCP không bao giờ xong (cổng có thật trên loopback, nhưng không bao giờ báo sẵn sàng)."""
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        monkeypatch.setattr(web, "HTTPS_PORT", server.getsockname()[1])
        monkeypatch.setattr(web.selectors, "DefaultSelector", NeverReady)
        yield

def test_dial_reports_a_connection_refused_later_and_closes_the_socket(monkeypatch):
    made = []
    class Late(socket.socket):
        def __init__(self, *args):
            super().__init__(*args)
            made.append(self)

        def connect(self, address):
            raise BlockingIOError

        def getsockopt(self, *args):
            return errno.ECONNREFUSED
    class Ready(selectors.DefaultSelector):
        def select(self, timeout=None):
            return [True]
    monkeypatch.setattr(web.selectors, "DefaultSelector", Ready)
    monkeypatch.setattr(web.socket, "socket", Late)
    with pytest.raises(ConnectionRefusedError):
        web._dial("127.0.0.1", 1.0, threading.Event())
    assert [sock.fileno() for sock in made] == [-1]

def test_dial_gives_up_at_its_time_limit(stuck):
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        web._dial("127.0.0.1", 0.2, threading.Event())
    assert 0.2 <= time.monotonic() - started < 1

def test_dial_can_be_cancelled(stuck):
    cancel = threading.Event()
    threading.Timer(0.1, cancel.set).start()
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        web._dial("127.0.0.1", 5.0, cancel)
    assert time.monotonic() - started < 1

# ---------- TLS ----------

def test_the_tls_context_verifies_certificate_and_name():
    context = web._context()
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2

def test_tls_uses_the_host_name_and_reports_a_ragged_end(site):
    site.serve(reply())
    get()
    [kwargs] = site.context.wraps
    assert kwargs["server_hostname"] == HOST
    assert kwargs["suppress_ragged_eofs"] is False

@pytest.mark.parametrize("error", [ssl.SSLCertVerificationError(MARKER), ssl.SSLError(MARKER), ConnectionResetError(MARKER)])
def test_a_tls_failure_stops_without_trying_the_next_address(site, error):
    site.context.handshake_error = error
    site.serve(reply())
    failure = fails("tls_failed", addresses=(IP, IP2))
    assert (failure.connected, failure.address) == (True, IP)
    assert site.addresses == [IP]
    assert site.closed[0].wait(2)

@pytest.mark.parametrize("error", [ValueError(MARKER), OSError(MARKER)])
def test_a_tls_setup_error_is_a_tls_failure(site, error):
    site.context.wrap_error = error
    site.serve(reply())
    failure = fails("tls_failed")
    assert MARKER not in "".join(traceback.format_exception(failure))
    assert site.closed[0].wait(2)

def test_a_connection_made_at_the_last_moment_cannot_hang(site, short, monkeypatch):
    monkeypatch.setattr(web, "_context", ssl.create_default_context)
    client, server = socket.socketpair()
    def late(timeout, cancel):
        time.sleep(0.5)
        return client
    site.on_dial(late)
    with server:
        started = time.monotonic()
        fails("timeout")
        assert time.monotonic() - started < 2

def test_a_server_that_does_not_speak_tls_is_refused(site, monkeypatch):
    monkeypatch.setattr(web, "_context", ssl.create_default_context)
    client, server = socket.socketpair()
    site.on_dial(lambda timeout, cancel: client)
    with server:
        server.sendall(b"HTTP/1.1 200 OK\r\n\r\nhello")
        assert fails("tls_failed").connected is True

def test_a_silent_tls_handshake_is_a_timeout(site, short, monkeypatch):
    monkeypatch.setattr(web, "_context", ssl.create_default_context)
    client, server = socket.socketpair()
    site.on_dial(lambda timeout, cancel: client)
    with server:
        started = time.monotonic()
        fails("timeout")
        assert time.monotonic() - started < 2

def test_a_tls_handshake_can_be_cancelled(site, monkeypatch):
    monkeypatch.setattr(web, "_context", ssl.create_default_context)
    client, server = socket.socketpair()
    site.on_dial(lambda timeout, cancel: client)
    cancel = threading.Event()
    with server:
        threading.Timer(0.1, cancel.set).start()
        started = time.monotonic()
        fails("cancelled", cancel=cancel)
        assert time.monotonic() - started < 2

# ---------- thời gian và hủy ----------

def test_the_limits_are_the_approved_ones():
    assert (web.FETCH_TIMEOUT, web.MAX_FETCH_BYTES) == (20.0, 1_048_576)

SLOW = {
    "silent": lambda: (HOLD,),
    "header drip": lambda: (b"HTTP/1.1 200 OK\r\nX-Pad: ", drip()),
    "body drip": lambda: (head(Content_Type="text/plain", Content_Length=100_000), drip()),
    "body drip without a length": lambda: (head(Content_Type="text/plain"), drip()),
    "body stops": lambda: (head(Content_Type="text/plain", Content_Length=10) + b"abc", HOLD),
}

@pytest.mark.parametrize("name", SLOW)
def test_a_slow_server_cannot_outlast_the_time_limit(site, short, name):
    site.serve(*SLOW[name]())
    started = time.monotonic()
    error = fails("timeout")
    assert time.monotonic() - started < 2
    assert error.connected is True

@pytest.mark.parametrize("name", SLOW)
def test_cancel_stops_a_running_fetch(site, name):
    site.serve(*SLOW[name]())
    cancel = threading.Event()
    threading.Timer(0.15, cancel.set).start()
    started = time.monotonic()
    error = fails("cancelled", cancel=cancel)
    assert time.monotonic() - started < 2
    assert error.connected is True

def test_a_cancelled_fetch_never_connects(site):
    cancel = threading.Event()
    cancel.set()
    assert fails("cancelled", cancel=cancel).connected is False
    assert site.dials == []

def test_cancel_reaches_a_connection_attempt(site):
    def hang(timeout, cancel):
        cancel.wait(3)
        raise TimeoutError
    site.on_dial(hang)
    cancel = threading.Event()
    threading.Timer(0.1, cancel.set).start()
    started = time.monotonic()
    fails("cancelled", cancel=cancel, addresses=(IP, IP2))
    assert time.monotonic() - started < 2
    assert site.addresses == [IP]

def test_cancel_closes_the_connection(site):
    site.serve(HOLD)
    cancel = threading.Event()
    threading.Thread(target=lambda: (site.stalled.wait(3), cancel.set()), daemon=True).start()
    error = fails("cancelled", cancel=cancel)
    assert site.closed[0].wait(2), error
    assert site.context.tls_shutdowns == 0

def test_a_finished_fetch_closes_the_connection_and_leaves_no_thread(site):
    before = set(threading.enumerate())
    site.serve(reply())
    get()
    assert site.closed[0].wait(2)
    left = [t for t in threading.enumerate() if t not in before and t.name != "site"]
    for thread in left:
        thread.join(1)
    assert not any(thread.is_alive() for thread in left)

# ---------- dung lượng và phản hồi hỏng ----------

@pytest.fixture
def small(monkeypatch):
    monkeypatch.setattr(web, "MAX_FETCH_BYTES", 1000)

def chunked(body):
    return head(Content_Type="text/plain", Transfer_Encoding="chunked") + b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)

def until_close(body):
    return head(Content_Type="text/plain") + body

FRAMINGS = [reply, chunked, until_close]

@pytest.mark.parametrize("frame", FRAMINGS)
def test_a_page_of_exactly_the_limit_is_accepted(site, small, frame):
    site.serve(frame(b"a" * 1000))
    assert get().length == 1000

@pytest.mark.parametrize("frame", FRAMINGS)
def test_one_byte_over_the_limit_is_refused(site, small, frame):
    site.serve(frame(b"a" * 1001))
    assert fails("too_large").status == 200

def test_an_endless_body_is_cut_off_by_the_limit(site, small):
    site.serve(head(Content_Type="text/plain"), (b"a" * 500 for _ in range(100_000)))
    fails("too_large")
    assert site.closed[0].wait(2)

def test_a_negative_chunk_size_cannot_bypass_the_limit(site, small):
    sent = []
    def endless():
        for _ in range(500):
            sent.append(1)
            yield b"a" * 100_000
    site.serve(head(Content_Type="text/plain", Transfer_Encoding="chunked") + b"-1\r\n", endless())
    fails("too_large")
    assert len(sent) < 50

BROKEN = {
    "shorter than declared": reply(b"abc").replace(b"Content-Length: 3", b"Content-Length: 10"),
    "far shorter than declared": reply(b"abc").replace(b"Content-Length: 3", b"Content-Length: 999999999999"),
    "chunk cut": head(Content_Type="text/plain", Transfer_Encoding="chunked") + b"64\r\nabc",
    "bad chunk size": head(Content_Type="text/plain", Transfer_Encoding="chunked") + b"zz\r\nabc\r\n0\r\n\r\n",
    "negative chunk size": head(Content_Type="text/plain", Transfer_Encoding="chunked") + b"-5\r\nabc\r\n0\r\n\r\n",
    "not http": f"{MARKER}\r\n\r\n".encode(),
    "empty": b"",
    "line too long": b"HTTP/1.1 200 OK\r\nX: " + b"a" * 70_000 + b"\r\n\r\n",
    "too many headers": b"HTTP/1.1 200 OK\r\n" + b"X: a\r\n" * 200 + b"\r\n",
}

@pytest.mark.parametrize("name", BROKEN)
def test_a_broken_response_is_an_error_not_a_partial_page(site, name):
    site.serve(BROKEN[name])
    error = fails("bad_response")
    assert (error.connected, error.address) == (True, IP)

def test_a_connection_dropped_before_the_answer_is_a_bad_response(site):
    site.serve(RESET)
    fails("bad_response")

def test_a_body_ended_without_a_tls_close_is_a_bad_response(site):
    site.context.ragged = True
    site.serve(until_close(b"abc"))
    fails("bad_response")

def test_a_complete_body_does_not_need_a_tls_close(site):
    site.context.ragged = True
    site.serve(reply(b"abc"))
    assert get().text == "abc"

# ---------- mã HTTP, loại nội dung, bảng mã ----------

@pytest.mark.parametrize("status", [201, 204, 206, 300, 304, 400, 401, 403, 404, 429, 500, 503])
def test_only_200_is_a_page(site, status):
    site.serve(reply(b"", "image/png", status))
    error = fails("http_status")
    assert (error.status, error.connected) == (status, True)

@pytest.mark.parametrize("type_", [
    "text/html", "text/plain", "text/markdown", "application/json", "TEXT/Plain", "text/plain; charset=utf-8",
    'text/plain;charset="UTF-8"', "text/plain; format=flowed",
])
def test_accepted_content_types(site, type_):
    site.serve(reply(b"hello", type_))
    assert get().text == "hello"

@pytest.mark.parametrize("type_", [None, "", "image/png", "application/pdf", "application/octet-stream", "application/xhtml+xml", "text/css", "text/htmlx", "text"])
def test_refused_content_types(site, type_):
    site.serve(reply(b"hello", type_))
    assert fails("bad_content_type").status == 200

@pytest.mark.parametrize("type_, body, text", [
    ("text/plain", "ộ".encode(), "ộ"),
    ("text/plain; charset=UTF-8", "ộ".encode(), "ộ"),
    ("text/plain; charset=utf-8", b"\xef\xbb\xbfhi", "hi"),
    ("text/plain; charset=us-ascii", b"hi", "hi"),
    ("text/plain; charset=ascii", b"hi", "hi"),
    ("text/plain; charset=ISO-8859-1", b"\xe9", "é"),
    ("text/plain; charset=latin-1", b"\xe9", "é"),
])
def test_accepted_charsets(site, type_, body, text):
    site.serve(reply(body, type_))
    assert get().text == text

@pytest.mark.parametrize("type_, body", [
    ("text/plain", b"ok \xe9"),
    ("text/plain; charset=utf-8", b"ok \xff"),
    ("text/plain; charset=us-ascii", "é".encode()),
    ("text/plain; charset=utf-16", "hi".encode("utf-16")),
    ("text/plain; charset=utf-7", b"hi"),
    ("text/plain; charset=nonsense", b"hi"),
])
def test_wrong_bytes_or_unknown_charsets_are_refused(site, type_, body):
    site.serve(reply(body, type_))
    fails("bad_encoding")

def test_a_charset_name_that_breaks_the_header_parser_is_a_bad_response(site):
    site.serve(reply(b"hi", "text/plain; charset*=a\x00b'en'%ff"))
    fails("bad_response")

@pytest.mark.parametrize("encoding", ["gzip", "br", "deflate", "GZIP", "identity"])
def test_a_compressed_body_is_refused(site, encoding):
    site.serve(reply(b"hello", Content_Encoding=encoding))
    fails("bad_encoding")

@pytest.mark.parametrize("code, headers", [
    ("http_status", {"status": 404, "Content_Type": "text/plain"}),
    ("bad_content_type", {"Content_Type": "image/png"}),
    ("bad_encoding", {"Content_Type": "text/plain", "Content_Encoding": "gzip"}),
    ("bad_encoding", {"Content_Type": "text/plain; charset=utf-16"}),
])
def test_a_refused_page_is_refused_before_its_body(site, short, code, headers):
    site.serve(head(Content_Length=100, **headers), HOLD)
    fails(code)

@pytest.mark.parametrize("type_", ["text/plain", "text/markdown", "application/json"])
def test_only_html_is_rewritten(site, type_):
    body = '{"a":  "<b>x</b> &amp;"}\n\n  end\n'
    site.serve(reply(body.encode(), type_))
    assert get().text == body

# ---------- redirect ----------

@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_is_followed_to_the_authorized_address(site, status):
    asked = []
    site.serve(moved("https://other.example.net/new", status))
    site.serve(reply())
    page = get(authorize=lambda url: asked.append(url) or (IP2,))
    assert asked == ["https://other.example.net/new"]
    assert (page.host, page.address, page.redirects, page.status) == ("other.example.net", IP2, 1, 200)
    assert site.addresses == [IP, IP2]
    assert [kwargs["server_hostname"] for kwargs in site.context.wraps] == [HOST, "other.example.net"]

@pytest.mark.parametrize("location, url", [
    ("/new", f"https://{HOST}/new"),
    ("new.html", f"https://{HOST}/3/library/new.html"),
    ("?q=1", f"https://{HOST}/3/library/os.html?q=1"),
    ("//other.example.net/x", "https://other.example.net/x"),
])
def test_a_relative_redirect_is_resolved_before_it_is_authorized(site, location, url):
    asked = []
    site.serve(moved(location))
    site.serve(reply())
    get(authorize=lambda new: asked.append(new) or (IP,))
    assert asked == [url]

def test_a_redirect_request_has_no_referer_or_cookie(site):
    site.serve(head(302, "Found", Location="/new", Set_Cookie=f"id={MARKER}", Content_Length=0))
    site.serve(reply())
    get(authorize=allow())
    names = [name.lower() for name, _ in request_headers(site.requests[1])]
    assert sorted(names) == ["accept-encoding", "connection", "host", "user-agent"]

@pytest.mark.parametrize("answer", [None, (), []])
def test_an_unauthorized_redirect_never_connects(site, answer):
    site.serve(moved("https://other.example.net/"))
    error = fails("redirect_refused", authorize=lambda url: answer)
    assert (error.connected, error.address, error.redirects, error.status) == (True, IP, 0, 302)
    assert site.addresses == [IP]

@pytest.mark.parametrize("location", [
    "http://docs.example.org/", "https://127.0.0.1/", "https://u:p@docs.example.org/", "https://docs.example.org:8443/",
    "file:///etc/passwd", "https://docs.example.org/a b", "https://[bad/", "",
])
def test_an_invalid_redirect_is_refused_even_if_authorize_would_accept(site, location):
    site.serve(moved(location))
    fails("redirect_refused", authorize=allow())
    assert site.addresses == [IP]

def test_a_redirect_without_a_location_is_a_bad_response(site):
    site.serve(head(302, "Found", Content_Length=0))
    fails("bad_response", authorize=never)

def test_the_last_allowed_redirect_is_followed(site):
    for i in range(MAX_REDIRECTS):
        site.serve(moved(f"/{i}"))
    site.serve(reply())
    assert get(authorize=allow()).redirects == MAX_REDIRECTS

def test_one_redirect_too_many_is_not_even_authorized(site):
    asked = []
    for i in range(MAX_REDIRECTS + 1):
        site.serve(moved(f"/{i}"))
    error = fails("too_many_redirects", authorize=lambda url: asked.append(url) or (IP,))
    assert error.redirects == MAX_REDIRECTS
    assert len(asked) == MAX_REDIRECTS and len(site.dials) == MAX_REDIRECTS + 1

def test_the_body_of_a_redirect_is_not_read(site, short):
    site.serve(head(302, "Found", Location="/new", Content_Length=100), HOLD)
    site.serve(reply())
    assert get(authorize=allow()).text == "hello"

def test_redirects_share_one_time_limit(site, short):
    for i in range(MAX_REDIRECTS):
        site.serve(0.14, moved(f"/{i}"))
    site.serve(reply())
    fails("timeout", authorize=allow())

def test_time_spent_authorizing_counts(site, short):
    site.serve(moved("/new"))
    fails("timeout", authorize=lambda url: time.sleep(0.35) or (IP2,))
    assert site.addresses == [IP]

def test_cancel_while_authorizing_stops_the_next_connection(site):
    cancel = threading.Event()
    site.serve(moved("/new"))
    fails("cancelled", authorize=lambda url: cancel.set() or (IP2,), cancel=cancel)
    assert site.addresses == [IP]

def test_cancel_wins_over_a_refused_redirect(site):
    cancel = threading.Event()
    site.serve(moved("/new"))
    fails("cancelled", authorize=lambda url: cancel.set(), cancel=cancel)

def test_a_failed_connection_after_a_redirect_still_counts_as_connected_but_has_no_address(site):
    site.serve(moved("/new"))
    site.refuse(ConnectionRefusedError())
    error = fails("connect_failed", authorize=allow())
    assert (error.connected, error.address, error.redirects, error.status) == (True, None, 1, None)

def test_a_failure_at_the_redirect_target_carries_its_address(site):
    site.serve(moved("/new"))
    site.serve(head(404))
    error = fails("http_status", authorize=allow())
    assert (error.connected, error.address) == (True, IP2)

@pytest.mark.parametrize("granted, address", [((IP2,), None), (None, IP)])
def test_a_cancel_while_authorizing_keeps_the_address_only_if_the_host_stays(site, granted, address):
    cancel = threading.Event()
    site.serve(moved("/new"))
    error = fails("cancelled", authorize=lambda url: cancel.set() or granted, cancel=cancel)
    assert (error.connected, error.address) == (True, address)

def test_an_error_from_authorize_is_not_hidden(site):
    class Broken(Exception):
        pass
    def broken(url):
        raise Broken
    site.serve(moved("/new"))
    with pytest.raises(Broken):
        get(authorize=broken)
    assert site.closed[0].wait(2)

# ---------- lỗi không chép nội dung máy chủ ----------

LEAKS = {
    "http_status": head(404, MARKER, X=MARKER),
    "bad_content_type": reply(MARKER.encode(), f"image/{MARKER}"),
    "bad_encoding": reply(MARKER.encode(), f"text/plain; charset={MARKER}"),
    "bad_response": f"{MARKER}\r\n\r\n".encode(),
    "redirect_refused": moved(f"https://{MARKER}.example.net/"),
}

@pytest.mark.parametrize("code", LEAKS)
def test_errors_do_not_copy_what_the_server_sent(site, code):
    site.serve(LEAKS[code])
    error = fails(code, authorize=lambda url: None)
    shown = "".join(traceback.format_exception(error)) + repr(error) + repr(vars(error))
    assert code in shown
    assert MARKER not in shown

def test_undecodable_bytes_are_not_copied_into_the_error(site):
    site.serve(reply(MARKER.encode() + b"\xff"))
    error = fails("bad_encoding")
    assert MARKER not in "".join(traceback.format_exception(error)) + repr(error)
    assert error.__cause__ is None and error.__suppress_context__

# ---------- HTML thành chữ ----------

@pytest.mark.parametrize("source, text", [
    ("", ""),
    ("just text", "just text"),
    ("a <b>bold</b> <i>word</i>", "a bold word"),
    ("un<b>broken</b>", "unbroken"),
    ("<p>a\n   b\t c</p>", "a b c"),
    ("one<br>two<br/>three", "one\ntwo\nthree"),
    ("<table><tr><td>a</td><td>b</td></tr><tr><th>c</th><td>d</td></tr></table>", "a b\nc d"),
    ("<html><head><title>T</title></head><body><p>x</p></body></html>", "T\nx"),
    ("a &amp; b &#233; &lt;script&gt;x&lt;/script&gt;", "a & b é <script>x</script>"),
    ('<a href="https://hidden.example/" title="hidden">shown</a>', "shown"),
    ("<div>\n\n<p>a</p>\n\n\n<p>b</p>\n</div>", "a\nb"),
    ("<p>a<p>b", "a\nb"),
    ("a<b> </b>b", "a b"),
    ("a<template><p>hidden</p></template>b", "ab"),
    ("AT&T", "AT&T"),
    ("<pre>a\n</pre>b", "a\nb"),
    ("</pre>a  b<pre>c  d</pre>e  f", "a b\nc  d\ne f"),
])
def test_html_to_text(source, text):
    assert html_text(source) == text

@pytest.mark.parametrize("tag", ["p", "div", "li", "h1", "h2", "h6", "section", "article", "blockquote", "dt", "dd"])
def test_blocks_are_on_their_own_line(tag):
    assert html_text(f"before<{tag}>one</{tag}><{tag}>two</{tag}>after") == "before\none\ntwo\nafter"

def test_preformatted_text_keeps_spaces_and_newlines():
    source = "<p>x</p><pre><span>def</span> f():\n    a  =  1\n\n    return a</pre><p>y  z</p>"
    assert html_text(source) == "x\ndef f():\n    a  =  1\n\n    return a\ny z"

@pytest.mark.parametrize("source", [
    "<p>a</p><script>hidden</script><p>b</p>",
    "<p>a</p><SCRIPT type='x'>hidden</SCRIPT><p>b</p>",
    "<p>a</p><script>if (1 < 2) { '<p>hidden</p>' }</script><p>b</p>",
    "<p>a</p><style>hidden</style><p>b</p>",
    "<p>a</p><script/><template>hidden</script><p>b</p>",
    "<p>a</p><script/>hidden</b>hidden</script><p>b</p>",
    "<p>a</p><script/>hidden<p>hidden</p></script><p>b</p>",
    "<p>a</p><template><p>hidden</p></template><p>b</p>",
    "<p>a</p><template><template>hidden</template><p>hidden</p></template><p>b</p>",
    "<p>a</p><template><script>hidden</script>hidden</template><p>b</p>",
    "<p>a</p><template><pre>hidden</pre></template><p>b</p>",
    "<p>a</p><!-- hidden <p>hidden</p> --><p>b</p>",
    "<!DOCTYPE hidden><p>a</p><?hidden?><p>b</p>",
    "</template></script><p>a</p><template>hidden</template><p>b</p>",
])
def test_hidden_parts_are_dropped_and_the_rest_is_kept(source):
    assert html_text(source) == "a\nb"

@pytest.mark.parametrize("opening", ["<script>", "<style>", "<template>", "<!--"])
def test_an_unclosed_hidden_part_hides_the_rest(opening):
    assert html_text(f"<p>a</p>{opening}hidden") == "a"

@pytest.mark.parametrize("source, text", [
    ("&#1;", ""),
    ("<p>a</p><p>&#x1;</p><p>b</p>", "a\nb"),
    ("a<b>&#11;</b>c", "ac"),
    ("a <b>&#1;</b>c", "a c"),
])
def test_text_that_unescapes_to_nothing_is_skipped(source, text):
    assert html_text(source) == text

def test_deeply_nested_html_does_not_break_the_parser():
    assert html_text("<div>" * 50_000 + "deep" + "</div>" * 50_000) == "deep"
