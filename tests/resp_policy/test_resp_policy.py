#!/usr/bin/env python3
"""End-to-end verification for HAProxy online response-policy versions.

This script starts a tiny chunked/keep-alive origin and the freshly built
HAProxy binary, exercises publish/validation/rollback through the Unix stats
socket, and verifies the response-header pinning semantics for long streams.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

WORK = Path("/tmp/rp-work")
WORK.mkdir(parents=True, exist_ok=True)
HAPROXY = Path(os.environ.get("HAPROXY_BIN", "/workspace/haproxy"))
FE_HOST = "127.0.0.1"
FE_PORT = 18080
BE_PORT = 18081
CLI_SOCK = WORK / "admin.sock"
CONF = WORK / "haproxy-rp.cfg"
LOG = WORK / "haproxy-rp.log"
PIDFILE = WORK / "haproxy-rp.pid"

failures: list[str] = []
checks = 0


def check(message: str, cond: bool, detail: str = "") -> None:
    global checks
    checks += 1
    if cond:
        print(f"  PASS: {message}")
    else:
        failures.append(message)
        print(f"  FAIL: {message}" + (f"\n        detail: {detail}" if detail else ""))


def wait_for(predicate, timeout: float = 10.0, interval: float = 0.05) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if predicate():
                return True
        except OSError:
            pass
        time.sleep(interval)
    return False


def port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.2)
        return s.connect_ex((FE_HOST, port)) == 0


def sock_exists_and_connectable() -> bool:
    if not CLI_SOCK.exists():
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(0.2)
            s.connect(str(CLI_SOCK))
        return True
    except OSError:
        return False


class OriginHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        return

    def _common_download_headers(self, extra: dict[str, str] | None = None) -> None:
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header(
            "Content-Disposition",
            'attachment; filename="client-download.bin"',
        )
        self.send_header("Accept-Ranges", "bytes")
        self.send_header('ETag', '"origin-download-etag"')
        self.send_header("Last-Modified", "Tue, 08 Dec 2026 00:00:00 GMT")
        self.send_header("X-Backend-Secret", "must-be-removed-by-policy")
        self.send_header("X-Download-Id", "dl-42")
        if extra:
            for name, value in extra.items():
                self.send_header(name, value)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)

        if parsed.path == "/long":
            chunks = int(query.get("chunks", ["12"])[0])
            delay = float(query.get("delay", ["0.2"])[0])
            self.send_response(200)
            self._common_download_headers(
                {
                    "X-Long-Stream": "yes",
                    "Transfer-Encoding": "chunked",
                    "Trailer": "X-Body-Checksum",
                }
            )
            # BaseHTTPRequestHandler does not frame manually when we write the
            # chunk encoding ourselves.
            self.end_headers()
            expected = bytearray()
            for i in range(chunks):
                data = f"chunk-{i:04d}-".encode() + (b"Z" * 64)
                expected.extend(data)
                self.wfile.write(f"{len(data):X}\r\n".encode() + data + b"\r\n")
                self.wfile.flush()
                time.sleep(delay)
            self.wfile.write(b"0\r\nX-Body-Checksum: " + f"{len(expected):x}".encode() + b"\r\n\r\n")
            self.wfile.flush()
            return

        if parsed.path == "/download":
            body = b"DOWNLOAD-BODY-" * 100
            self.send_response(200)
            self._common_download_headers(
                {"Content-Length": str(len(body)), "X-Body-Length": str(len(body))}
            )
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
            return

        if parsed.path == "/status":
            code = int(query.get("code", ["404"])[0])
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "3")
            self.send_header("X-Status-Type", str(code))
            self.end_headers()
            self.wfile.write(b"err" if code != 200 else b"ok!")
            return

        body = b"origin-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Backend-Secret", "root-secret")
        self.end_headers()
        self.wfile.write(body)


def start_origin() -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", BE_PORT), OriginHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, name="origin", daemon=True)
    thread.start()
    assert wait_for(lambda: port_open(BE_PORT), 5), "origin did not start"
    return server


def write_config() -> None:
    if CLI_SOCK.exists():
        CLI_SOCK.unlink()
    CONF.write_text(
        f"""
global
    pidfile {PIDFILE}
    stats socket {CLI_SOCK} mode 666 level admin
    maxconn 4096
    tune.maxaccept 64
    nbthread {os.environ.get("RP_NBTHREAD", "1")}

defaults
    mode http
    option httplog
    option dontlognull
    timeout connect 2s
    timeout client 15s
    timeout server 15s
    timeout http-request 10s

frontend rp_fe
    bind {FE_HOST}:{FE_PORT}
    filter response-policy
    default_backend rp_be

backend rp_be
    server origin 127.0.0.1:{BE_PORT} check inter 1s rise 1 fall 1
""".lstrip()
    )


def start_haproxy() -> subprocess.Popen:
    logf = LOG.open("wb")
    proc = subprocess.Popen(
        [str(HAPROXY), "-f", str(CONF)],
        stdout=logf,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        cwd=str(WORK),
    )
    assert wait_for(sock_exists_and_connectable, 10), "CLI socket did not appear"
    assert wait_for(lambda: port_open(FE_PORT), 10), "frontend did not listen"
    time.sleep(0.2)
    return proc


def cli(cmd: str, timeout: float = 8.0) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(str(CLI_SOCK))
        s.sendall(cmd.encode() + b"\n")
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        chunks: list[bytes] = []
        while True:
            try:
                data = s.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", "replace")


def cli_json(cmd: str) -> dict:
    out = cli(cmd + " json")
    start = out.find("{")
    end = out.rfind("}")
    assert start >= 0 and end > start, f"no JSON in CLI output: {out!r}"
    return json.loads(out[start : end + 1])


def parse_header_block(block: bytes) -> tuple[int, list[tuple[str, str]]]:
    lines = block.replace(b"\r\n", b"\n").split(b"\n")
    status_line = lines[0].split(b" ", 2)
    status = int(status_line[1])
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        name, value = line.split(b":", 1)
        headers.append((name.decode().strip(), value.decode().strip()))
    return status, headers


def header_values(headers: list[tuple[str, str]], name: str) -> list[str]:
    low = name.lower()
    return [value for hname, value in headers if hname.lower() == low]


def header_one(headers: list[tuple[str, str]], name: str) -> str | None:
    values = header_values(headers, name)
    return values[0] if values else None


def send_http(path: str, *, connection: socket.socket | None = None,
              extra_headers: dict[str, str] | None = None) -> tuple[socket.socket, int, list[tuple[str, str]], bytes]:
    own = connection is None
    sock = connection or socket.create_connection((FE_HOST, FE_PORT), timeout=10)
    sock.settimeout(10)
    headers = {
        "Host": f"{FE_HOST}:{FE_PORT}",
        "Connection": "keep-alive",
        "User-Agent": "rp-test/1.0",
    }
    if extra_headers:
        headers.update(extra_headers)
    req = f"GET {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
    sock.sendall(req.encode())

    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("connection closed before response headers")
        buf += chunk
    head_block, leftover = buf.split(b"\r\n\r\n", 1)
    status, headers_parsed = parse_header_block(head_block)

    body = b""
    te = header_one(headers_parsed, "Transfer-Encoding") or ""
    if "chunked" in te.lower():
        body, leftover = read_chunked(sock, leftover)
    else:
        clen = header_one(headers_parsed, "Content-Length")
        if clen is not None:
            needed = int(clen)
            body = leftover
            while len(body) < needed:
                chunk = sock.recv(min(65536, needed - len(body)))
                if not chunk:
                    break
                body += chunk
            body = body[:needed]
            leftover = b""
    if own:
        # Caller that wants reuse passes its socket; standalone calls close.
        sock.close()
    return sock, status, headers_parsed, body


def read_chunked(sock: socket.socket, initial: bytes) -> tuple[bytes, bytes]:
    buf = initial
    body = bytearray()
    while True:
        while b"\r\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                raise ConnectionError("closed in chunk size")
            buf += chunk
        size_line, buf = buf.split(b"\r\n", 1)
        size = int(size_line.strip(), 16)
        if size == 0:
            # Read trailers until the terminating blank line.
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
            _, leftover = buf.split(b"\r\n\r\n", 1)
            return bytes(body), leftover
        needed = size + 2
        while len(buf) < needed:
            chunk = sock.recv(65536)
            if not chunk:
                raise ConnectionError("closed in chunk data")
            buf += chunk
        body.extend(buf[:size])
        buf = buf[size + 2 :]


class ChunkedResponseReader:
    """Read headers first, then consume chunked body after a policy swap."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.buf = b""
        self.headers: list[tuple[str, str]] = []
        self.status = 0
        self.parts: list[bytes] = []
        self._read_headers()

    def _read_headers(self) -> None:
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("closed before headers")
            self.buf += chunk
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        self.status, self.headers = parse_header_block(head)

    def read_first_chunk(self) -> bytes:
        data = self._read_one_chunk()
        if data:
            self.parts.append(data)
        return data

    def _read_line(self) -> bytes:
        while b"\r\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("closed reading chunk line")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("closed reading chunk data")
            self.buf += chunk
        result = self.buf[:n]
        self.buf = self.buf[n:]
        return result

    def _read_one_chunk(self) -> bytes:
        size_line = self._read_line()
        size = int(size_line.strip(), 16)
        if size == 0:
            while b"\r\n\r\n" not in self.buf:
                chunk = self.sock.recv(65536)
                if not chunk:
                    break
                self.buf += chunk
            _, self.buf = self.buf.split(b"\r\n\r\n", 1)
            return b""
        data = self._read_exact(size)
        self._read_exact(2)  # CRLF
        return data

    def read_all(self) -> bytes:
        while True:
            chunk = self._read_one_chunk()
            if not chunk:
                break
            self.parts.append(chunk)
        return b"".join(self.parts)


GOOD_POLICY = (
    "response-policy publish v-good marker X-Policy-Version v-good-approved "
    "rule download status 200,206 content-type application/octet-stream "
    "disposition attachment keep Content-Disposition,Accept-Ranges,Content-Length,"
    "Content-Type,ETag,Last-Modified "
    "rule 2xx status 200-299 keep Content-Type,Content-Length,Cache-Control,ETag,Last-Modified "
    "rule default keep Content-Type,Content-Length"
)
BAD_POLICY = (
    "response-policy publish v-bad marker X-Policy-Version v-bad-broken "
    "rule download status 200,206 keep Content-Type,Content-Length "
    "rule default keep Content-Type,Content-Length"
)
BROKEN_POLICY = (
    "response-policy publish v-broken marker X-Policy-Version v-broken "
    "rule download status 999 keep Content-Type"
)


def main() -> int:
    origin = start_origin()
    write_config()
    haproxy = start_haproxy()
    try:
        print("== CLI baseline ==")
        baseline = cli("show response-policy")
        check("no policy is active before publication", "<none" in baseline or "Registered response policy versions (0)" in baseline)

        print("== publish approved good version ==")
        out = cli(GOOD_POLICY)
        check("good publication succeeds", "Published and activated response policy version 'v-good'" in out, out)
        state = cli_json("show response-policy")
        check("JSON reports active v-good", state.get("active") == "v-good", json.dumps(state)[:500])

        _, status, headers, body = send_http("/download")
        check("good download status 200", status == 200, str(status))
        check("good response marker is v-good", header_one(headers, "X-Policy-Version") == "v-good-approved", str(headers))
        check("good policy retains Content-Disposition", header_one(headers, "Content-Disposition") is not None, str(headers))
        check("good policy retains Accept-Ranges", header_one(headers, "Accept-Ranges") == "bytes", str(headers))
        check("good policy retains ETag", header_one(headers, "ETag") is not None, str(headers))
        check("non-allowlisted backend secret removed", header_one(headers, "X-Backend-Secret") is None, str(headers))
        check("download body intact", body == b"DOWNLOAD-BODY-" * 100, f"len={len(body)}")

        print("== publish defective version reproducing omitted headers ==")
        out = cli(BAD_POLICY)
        check("bad publication succeeds", "Published and activated response policy version 'v-bad'" in out, out)
        _, status, headers, _ = send_http("/download")
        check("bad marker is externally visible", header_one(headers, "X-Policy-Version") == "v-bad-broken", str(headers))
        check("bad policy omits Content-Disposition", header_one(headers, "Content-Disposition") is None, str(headers))
        check("bad policy omits Accept-Ranges", header_one(headers, "Accept-Ranges") is None, str(headers))
        check("framing Content-Length remains", header_one(headers, "Content-Length") is not None, str(headers))
        check("marker occurs exactly once", len(header_values(headers, "X-Policy-Version")) == 1, str(headers))

        print("== failed publication is atomic ==")
        out = cli(BROKEN_POLICY)
        check("invalid status publication rejected", "invalid HTTP status selector" in out, out)
        state = cli_json("show response-policy")
        ids = [p["id"] for p in state.get("policies", [])]
        check("broken version was not registered", "v-broken" not in ids, str(ids))
        check("current policy remains v-bad after failure", state.get("active") == "v-bad", json.dumps(state)[:500])

        out = cli(BAD_POLICY)
        check("duplicate publication rejected", "already exists" in out, out)
        state = cli_json("show response-policy")
        check("duplicate attempt did not change active", state.get("active") == "v-bad", json.dumps(state)[:300])
        _, _, headers, _ = send_http("/download")
        check("traffic still uses current v-bad after failed publishes",
              header_one(headers, "X-Policy-Version") == "v-bad-broken", str(headers))

        print("== long chunked response pinned across rollback ==")
        long_sock = socket.create_connection((FE_HOST, FE_PORT), timeout=12)
        long_sock.settimeout(12)
        long_sock.sendall(
            b"GET /long?chunks=12&delay=0.20 HTTP/1.1\r\n"
            b"Host: rp\r\nConnection: keep-alive\r\n\r\n"
        )
        reader = ChunkedResponseReader(long_sock)
        check("long response status 200", reader.status == 200, str(reader.status))
        check("long response started under v-bad",
              header_one(reader.headers, "X-Policy-Version") == "v-bad-broken", str(reader.headers))
        check("long response has one pinned marker",
              len(header_values(reader.headers, "X-Policy-Version")) == 1, str(reader.headers))
        check("long bad policy already omitted download header at header commit",
              header_one(reader.headers, "Content-Disposition") is None, str(reader.headers))
        first = reader.read_first_chunk()
        check("first chunk arrives", len(first) > 0, repr(first[:20]))
        time.sleep(0.35)  # let several chunks be generated/in flight

        out = cli("response-policy rollback v-good")
        check("rollback command succeeds", "Rolled back to response policy version 'v-good'" in out, out)
        state = cli_json("show response-policy")
        check("active after rollback is v-good", state.get("active") == "v-good", json.dumps(state)[:400])
        bad_state = next(p for p in state["policies"] if p["id"] == "v-bad")
        check("old v-bad still has pinned in-flight response", bad_state.get("in_flight", 0) >= 1, json.dumps(bad_state))

        long_body = reader.read_all()
        expected_long = bytearray()
        for i in range(12):
            expected_long.extend(f"chunk-{i:04d}-".encode() + b"Z" * 64)
        check("long chunked body is complete and uncorrupted", bytes(long_body) == bytes(expected_long),
              f"got {len(long_body)} expected {len(expected_long)}")

        # The same reused TCP connection carries the next transaction.
        _, status, headers, body = send_http("/download", connection=long_sock)
        check("reused connection after rollback uses v-good",
              header_one(headers, "X-Policy-Version") == "v-good-approved", str(headers))
        check("new transaction on reused connection restores Content-Disposition",
              header_one(headers, "Content-Disposition") is not None, str(headers))
        check("new transaction body intact on reused connection", body == b"DOWNLOAD-BODY-" * 100)
        long_sock.close()

        print("== concurrent long streams all keep their pinned version ==")
        sockets: list[socket.socket] = []
        readers: list[ChunkedResponseReader] = []
        try:
            for i in range(4):
                s = socket.create_connection((FE_HOST, FE_PORT), timeout=12)
                s.settimeout(12)
                s.sendall(
                    f"GET /long?chunks=8&delay=0.18 HTTP/1.1\r\nHost: rp{i}\r\nConnection: keep-alive\r\n\r\n".encode()
                )
                sockets.append(s)
                readers.append(ChunkedResponseReader(s))
            for i, r in enumerate(readers):
                check(f"concurrent stream {i} pinned to v-good before switch",
                      header_one(r.headers, "X-Policy-Version") == "v-good-approved", str(r.headers))
                check(f"concurrent stream {i} retained CD under v-good",
                      header_one(r.headers, "Content-Disposition") is not None, str(r.headers))
            time.sleep(0.25)
            out = cli("response-policy rollback v-bad")
            check("rollback to v-bad during concurrent streams succeeds",
                  "Rolled back to response policy version 'v-bad'" in out, out)
            bodies = []
            for i, r in enumerate(readers):
                # Consume one chunk before waiting for completion.
                r.read_first_chunk()
                bodies.append(r.read_all())
            for i, body in enumerate(bodies):
                expected = bytearray()
                for j in range(8):
                    expected.extend(f"chunk-{j:04d}-".encode() + b"Z" * 64)
                check(f"concurrent long stream {i} completed intact", bytes(body) == bytes(expected),
                      f"len={len(body)}")
                check(f"concurrent long stream {i} still shows its original v-good marker",
                      header_one(r.headers, "X-Policy-Version") == "v-good-approved")
        finally:
            for s in sockets:
                s.close()

        print("== sequential reuse across policy switches ==")
        reuse = socket.create_connection((FE_HOST, FE_PORT), timeout=10)
        try:
            _, _, h1, b1 = send_http("/download", connection=reuse)
            check("reused conn request 1 uses current v-bad",
                  header_one(h1, "X-Policy-Version") == "v-bad-broken", str(h1))
            check("request 1 body complete", b1 == b"DOWNLOAD-BODY-" * 100)

            out = cli("response-policy activate v-good")
            check("activate alias succeeds", "Activated response policy version 'v-good'" in out, out)

            _, _, h2, b2 = send_http("/download", connection=reuse)
            check("same reused conn request 2 uses v-good",
                  header_one(h2, "X-Policy-Version") == "v-good-approved", str(h2))
            check("request 2 restores download headers", header_one(h2, "Content-Disposition") is not None)
            check("request 2 body complete", b2 == b"DOWNLOAD-BODY-" * 100)

            cli("response-policy rollback v-bad")
            _, _, h3, b3 = send_http("/download", connection=reuse)
            check("same reused conn request 3 uses v-bad after rollback",
                  header_one(h3, "X-Policy-Version") == "v-bad-broken", str(h3))
            check("request 3 omitted CD again", header_one(h3, "Content-Disposition") is None)
            check("request 3 body complete", b3 == b"DOWNLOAD-BODY-" * 100)
        finally:
            reuse.close()

        print("== non-download response type and ordinary requests ==")
        cli("response-policy rollback v-good")
        _, status, headers, body = send_http("/status?code=404")
        check("404 response passes through engine without failure", status == 404 and body == b"err", f"{status} {body!r}")
        check("2xx/error policy marker present", header_one(headers, "X-Policy-Version") == "v-good-approved", str(headers))
        _, status, headers, body = send_http("/")
        check("ordinary response succeeds", status == 200 and body == b"origin-ok", f"{status} {body!r}")

        state = cli_json("show response-policy")
        active = state["active"]
        check("final active version is v-good", active == "v-good", active)
        final_bad = next(p for p in state["policies"] if p["id"] == "v-bad")
        check("all long streams released their pin accounting", final_bad.get("in_flight", 0) == 0,
              json.dumps(final_bad))

    finally:
        haproxy.terminate()
        try:
            haproxy.wait(timeout=5)
        except subprocess.TimeoutExpired:
            haproxy.kill()
            haproxy.wait()
        origin.shutdown()
        if LOG.exists():
            print(f"\nHAProxy log: {LOG}")

    print(f"\n{checks - len(failures)}/{checks} checks passed")
    if failures:
        print("FAILURES:")
        for item in failures:
            print(f" - {item}")
        return 1
    print("ALL RESPONSE POLICY SCENARIOS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
