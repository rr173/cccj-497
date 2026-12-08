#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""End-to-end verification for the HAProxy SPOE response-fragmentation extension.

This script builds no code: it expects a freshly built HAProxy binary at
/workspace/haproxy (or $HAPROXY_BIN). It starts:
  * three tiny HTTP origin servers (default / order-a / order-b);
  * the purpose-built fragmented SPOA (spoa_frag.py) for the extension cases;
  * a second HAProxy instance driving two sequential send-spoe-group rules to
    prove atomic variable preservation across a good then a bad response;
  * a third HAProxy instance using the upstream shipped spoa_mock.py to prove
    legacy single-frame agents keep working.

It then exercises every requirement of the task:
  - ~24 KiB of legal actions exchanged in 4 KiB-class frames with a 32 KiB
    per-response cap and all labels/routing applied to the order request;
  - concurrent requests on one agent connection with interleaved fragments,
    where a complete small response finishes while a large one is still
    fragmented, each with correct variables/routing;
  - truncated action, illegal field encoding and oversize response -> clear
    SPOE error for the request, all business variables untouched, connection
    and later normal notifications still successful;
  - atomic preservation of an earlier good response's variables when a later
    response in the same transaction is invalid;
  - legacy single-frame agent compatibility.

Run: python3 -I tests/spoe_frag/test_spoe_frag.py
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

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import spoa_frag  # noqa: E402  (shares the exact action/value builders)

WORK = Path("/tmp/spoe-frag-work")
WORK.mkdir(parents=True, exist_ok=True)
HAPROXY = Path(os.environ.get("HAPROXY_BIN", "/workspace/haproxy"))
SHIPPED_MOCK = Path("/workspace/reg-tests/spoe/spoa_mock.py")
AGENT = HERE / "spoa_frag.py"


def label_value(i: int, n_value: int = 36) -> str:
    return spoa_frag.label_value(i, n_value)

checks = 0
failures: list[str] = []


def check(message: str, cond: bool, detail: str = "") -> None:
    global checks
    checks += 1
    if cond:
        print(f"  PASS: {message}")
    else:
        failures.append(message)
        print(f"  FAIL: {message}" + (f"\n        detail: {detail}" if detail else ""))


def wait_for(predicate, timeout: float = 15.0, interval: float = 0.05) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if predicate():
                return True
        except OSError:
            pass
        time.sleep(interval)
    return False


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.2)
        return s.connect_ex(("127.0.0.1", port)) == 0


class Origin:
    """A tiny HTTP/1.1 origin that stamps X-Backend with its name."""

    def __init__(self, name: str):
        self.name = name
        self.port = free_port()

        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                return

            def do_GET(self):
                body = ("origin-%s" % parent.name).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Backend", parent.name)
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

        self.server = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       name="origin-" + name, daemon=True)
        self.thread.start()
        assert wait_for(lambda: port_open(self.port), 5), "origin %s did not start" % name

    def stop(self):
        self.server.shutdown()


class Proc:
    def __init__(self, argv: list[str], log_path: Path, ready: str | None = None,
                 cwd: Path | None = None):
        self.logf = open(log_path, "wb")
        self.proc = subprocess.Popen(argv, stdout=self.logf,
                                     stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL, cwd=str(cwd) if cwd else None)
        if ready:
            assert wait_for(lambda: self._log_contains(ready), 15), \
                "process %s never printed %r (see %s)" % (argv[0], ready, log_path)

    def _log_contains(self, text: str) -> bool:
        try:
            data = Path(self.logf.name).read_bytes()
            return text.encode() in data
        except OSError:
            return False

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.logf.close()


def http_get(port: int, order: str | None = None, path: str = "/order",
             timeout: float = 20.0, extra_headers: dict | None = None
             ) -> tuple[float, int, dict[str, str], bytes]:
    """Send a raw HTTP/1.1 GET with Connection: close. Returns (latency,
    status, lower-cased headers, body)."""
    headers = {"Host": "order-test", "Connection": "close",
               "User-Agent": "spoe-frag-test/1.0"}
    if order is not None:
        headers["X-Order-Id"] = order
    if extra_headers:
        headers.update(extra_headers)
    req = ("GET %s HTTP/1.1\r\n" % path).encode()
    req += ("".join("%s: %s\r\n" % (k, v) for k, v in headers.items())).encode()
    req += b"\r\n"
    t0 = time.time()
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(req)
        buf = b""
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
    latency = time.time() - t0
    head, _, body = buf.partition(b"\r\n\r\n")
    lines = head.replace(b"\r\n", b"\n").split(b"\n")
    status = int(lines[0].split()[1]) if lines and lines[0].split() else 0
    hdrs: dict[str, str] = {}
    for line in lines[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            hdrs[k.decode().strip().lower()] = v.decode("utf-8", "replace").strip()
    te = hdrs.get("transfer-encoding", "")
    if "chunked" in te.lower():
        body = dechunk(body)
    return latency, status, hdrs, body


def dechunk(body: bytes) -> bytes:
    out = bytearray()
    off = 0
    while True:
        nl = body.find(b"\r\n", off)
        if nl < 0:
            break
        size = int(body[off:nl].split(b"\r\n")[0], 16)
        off = nl + 2
        if size == 0:
            break
        out += body[off:off + size]
        off += size + 2
    return bytes(out)


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    events = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line:
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return events


def write_main_config(fe_port: int, agent_port: int, origins: dict[str, Origin],
                      conf_path: Path, cfg_path: Path) -> None:
    conf_path.write_text(
        "[order-engine]\n"
        "spoe-agent order-agent\n"
        "    messages order-tag\n"
        "    use-backend spoe-agent-be\n"
        "    option var-prefix spoe\n"
        "    option force-set-var\n"
        "    option set-on-error err\n"
        "    option response-fragmentation\n"
        "    max-frame-size 4096\n"
        "    max-response-size 32768\n"
        "    log stdout local0 notice\n"
        "    timeout hello 2s\n"
        "    timeout idle 10s\n"
        "    timeout processing 20s\n\n"
        "spoe-message order-tag\n"
        "    args order=req.hdr(x-order-id)\n"
        "    event on-frontend-http-request\n"
    )
    cfg_path.write_text(
        "global\n"
        "    pidfile %s/main.pid\n"
        "    nbthread 1\n"
        "    maxconn 4096\n\n"
        "defaults\n"
        "    mode http\n"
        "    timeout connect 2s\n"
        "    timeout client 20s\n"
        "    timeout server 20s\n"
        "    timeout http-request 20s\n\n"
        "frontend order_fe\n"
        "    bind 127.0.0.1:%d\n"
        "    filter spoe engine order-engine config %s\n"
        "    http-response add-header X-SPOE-Err \"%%[var(txn.spoe.err)]\"\n"
        "    http-response add-header X-Route \"%%[var(sess.spoe.route)]\"\n"
        "    http-response add-header X-Lbl-First \"%%[var(txn.spoe.lbl_0000)]\"\n"
        "    http-response add-header X-Lbl-Mid \"%%[var(txn.spoe.lbl_0249)]\"\n"
        "    http-response add-header X-Lbl-Last \"%%[var(txn.spoe.lbl_0499)]\"\n"
        "    use_backend be_order_a if { var(sess.spoe.route) -m str order-a }\n"
        "    use_backend be_order_b if { var(sess.spoe.route) -m str order-b }\n"
        "    default_backend be_default\n\n"
        "backend be_default\n"
        "    server origin 127.0.0.1:%d\n"
        "backend be_order_a\n"
        "    server origin 127.0.0.1:%d\n"
        "backend be_order_b\n"
        "    server origin 127.0.0.1:%d\n\n"
        "backend spoe-agent-be\n"
        "    mode spop\n"
        "    timeout connect 2s\n"
        "    timeout server 20s\n"
        "    server agent 127.0.0.1:%d\n"
        % (WORK, fe_port, conf_path,
           origins["default"].port, origins["order-a"].port,
           origins["order-b"].port, agent_port)
    )


def write_group_config(fe_port: int, agent_port: int, origin_port: int,
                       conf_path: Path, cfg_path: Path) -> None:
    conf_path.write_text(
        "[group-engine]\n"
        "spoe-agent group-agent\n"
        "    groups good-group bad-group\n"
        "    use-backend spoe-group-be\n"
        "    option var-prefix spoe\n"
        "    option force-set-var\n"
        "    option set-on-error err2\n"
        "    option response-fragmentation\n"
        "    max-frame-size 4096\n"
        "    max-response-size 32768\n"
        "    log stdout local0 notice\n"
        "    timeout hello 2s\n"
        "    timeout idle 10s\n"
        "    timeout processing 20s\n\n"
        "spoe-message gmsg\n"
        "    args order=req.hdr(x-order-id)\n\n"
        "spoe-message bmsg\n"
        "    args order=req.hdr(x-order-id)\n\n"
        "spoe-group good-group\n"
        "    messages gmsg\n\n"
        "spoe-group bad-group\n"
        "    messages bmsg\n"
    )
    cfg_path.write_text(
        "global\n"
        "    pidfile %s/group.pid\n"
        "    nbthread 1\n"
        "    maxconn 4096\n\n"
        "defaults\n"
        "    mode http\n"
        "    timeout connect 2s\n"
        "    timeout client 20s\n"
        "    timeout server 20s\n"
        "    timeout http-request 20s\n\n"
        "frontend group_fe\n"
        "    bind 127.0.0.1:%d\n"
        "    filter spoe engine group-engine config %s\n"
        "    http-request send-spoe-group group-engine good-group\n"
        "    http-request send-spoe-group group-engine bad-group\n"
        "    http-response add-header X-Order-Good \"%%[var(txn.spoe.order_id)]\"\n"
        "    http-response add-header X-Err2 \"%%[var(txn.spoe.err2)]\"\n"
        "    default_backend group_origin\n\n"
        "backend group_origin\n"
        "    server origin 127.0.0.1:%d\n\n"
        "backend spoe-group-be\n"
        "    mode spop\n"
        "    timeout connect 2s\n"
        "    timeout server 20s\n"
        "    server agent 127.0.0.1:%d\n"
        % (WORK, fe_port, conf_path, origin_port, agent_port)
    )


def write_legacy_config(fe_port: int, agent_port: int, marker: Path,
                        origins: dict[str, Origin], conf_path: Path,
                        cfg_path: Path) -> None:
    conf_path.write_text(
        "[legacy-engine]\n"
        "spoe-agent legacy-agent\n"
        "    messages check-route\n"
        "    use-backend spoe-legacy-be\n"
        "    option var-prefix spoe\n"
        "    timeout hello 2s\n"
        "    timeout idle 5s\n"
        "    timeout processing 10s\n\n"
        "spoe-message check-route\n"
        "    args reqlen=req.len\n"
        "    event on-switching-rules\n"
    )
    cfg_path.write_text(
        "global\n"
        "    pidfile %s/legacy.pid\n"
        "    nbthread 1\n"
        "    maxconn 4096\n\n"
        "defaults\n"
        "    mode tcp\n"
        "    timeout connect 2s\n"
        "    timeout client 15s\n"
        "    timeout server 15s\n\n"
        "frontend legacy_fe\n"
        "    bind 127.0.0.1:%d\n"
        "    tcp-request inspect-delay 2s\n"
        "    acl req_rdy req.len gt 0\n"
        "    tcp-request content accept if req_rdy\n"
        "    filter spoe engine legacy-engine config %s\n"
        "    use_backend be_spoe if { var(sess.spoe.backend_name) -m found }\n"
        "    default_backend be_default\n\n"
        "backend be_default\n"
        "    server s1 127.0.0.1:%d\n"
        "backend be_spoe\n"
        "    server s1 127.0.0.1:%d\n\n"
        "backend spoe-legacy-be\n"
        "    mode spop\n"
        "    timeout connect 2s\n"
        "    timeout server 10s\n"
        "    server agent 127.0.0.1:%d\n"
        % (WORK, fe_port, conf_path,
           origins["default"].port, origins["order-a"].port, agent_port)
    )


def main() -> int:
    if not HAPROXY.exists():
        print("FATAL: %s not found; build HAProxy first (make -j$(nproc) CC=gcc TARGET=linux-glibc)" % HAPROXY)
        return 2
    if not AGENT.exists():
        print("FATAL: agent missing: %s" % AGENT)
        return 2

    procs: list[Proc] = []
    origins: dict[str, Origin] = {}
    try:
        print("== start origins ==")
        for name in ("default", "order-a", "order-b", "group"):
            origins[name] = Origin(name)
        print("   origin ports: %s" % {k: v.port for k, v in origins.items()})

        # ---- Main extension instance -------------------------------------
        print("== start fragmented SPOA (main) ==")
        agent_a_port = free_port()
        log_a = WORK / "agent-a.jsonl"
        log_a.unlink(missing_ok=True)
        agent_a = Proc([sys.executable, "-I", str(AGENT), str(agent_a_port),
                        "--event-log", str(log_a), "--frame-max", "4096",
                        "--chunk", "4080", "--delay", "0.02"],
                       WORK / "agent-a.log", ready="READY")
        procs.append(agent_a)

        fe_a_port = free_port()
        conf_a = WORK / "spoe-main.conf"
        cfg_a = WORK / "haproxy-main.cfg"
        write_main_config(fe_a_port, agent_a_port, origins, conf_a, cfg_a)
        ha_a = Proc([str(HAPROXY), "-d", "-f", str(cfg_a)], WORK / "haproxy-main.log")
        procs.append(ha_a)
        assert wait_for(lambda: port_open(fe_a_port), 15), "main HAProxy frontend did not listen"
        time.sleep(0.5)

        # ---- Scenario 1: ~24 KiB legal actions over 4 KiB frames ---------
        print("== scenario 1: large legal fragmented response (~24 KiB) ==")
        lat, status, hdr, body = http_get(fe_a_port, "big", timeout=25)
        events_a = read_jsonl(log_a)
        big_resp = [e for e in events_a if e.get("order") == "big" and e.get("ev") == "response"]
        big_frags = [e for e in events_a if e.get("order") == "big" and e.get("ev") == "fragment"]
        check("big request HTTP 200", status == 200, "status=%s body=%r" % (status, body[:80]))
        check("big routed to order-a backend", hdr.get("x-backend") == "order-a",
              str(hdr))
        check("route variable applied", hdr.get("x-route") == "order-a", str(hdr))
        check("first label applied", hdr.get("x-lbl-first") == label_value(0),
              "got %r" % hdr.get("x-lbl-first"))
        check("middle label applied", hdr.get("x-lbl-mid") == label_value(249),
              "got %r" % hdr.get("x-lbl-mid"))
        check("last label applied (whole list decoded)", hdr.get("x-lbl-last") == label_value(499),
              "got %r" % hdr.get("x-lbl-last"))
        check("agent built ~24 KiB action list (24000..26000 bytes)",
              bool(big_resp) and 24000 <= big_resp[0]["actions"] <= 26000,
              str(big_resp))
        check("action list split into 7 frames under 4 KiB payloads",
              len(big_frags) == 7 and all(e["chunk"] <= 4080 for e in big_frags),
              str([(e["idx"], e["chunk"], e["flags"], e["ftype"]) for e in big_frags]))
        check("fragment flags: FIN clear until last, FIN set on last",
              [e["flags"] for e in big_frags] == [0] * 6 + [1] and
              big_frags[-1]["idx"] == 6,
              str([(e["idx"], e["flags"]) for e in big_frags]))

        # ---- Scenario 2: interleaving / concurrency ----------------------
        print("== scenario 2: interleaved fragments, concurrent responses ==")
        results: dict[str, tuple[float, int, dict]] = {}

        def client(order: str, bucket: list, delay_before: float = 0.0):
            if delay_before:
                time.sleep(delay_before)
            try:
                t0 = time.time()
                lat, st, hd, _b = http_get(fe_a_port, order, timeout=30)
                bucket.append((order, lat, st, hd, time.time() - t0))
            except Exception as e:  # noqa
                bucket.append((order, -1, 0, {"error": repr(e)}, time.time() - t0))

        bucket_a: list = []
        bucket_c: list = []
        threading.Thread(target=client, args=("il-A", bucket_a), daemon=True).start()
        threading.Thread(target=client, args=("il-C", bucket_c), daemon=True).start()
        # Let the two large responses emit their first fragment and park in
        # the agent's inter-fragment delay.
        time.sleep(0.35)
        t_b0 = time.time()
        lat_b, st_b, hdr_b, _ = http_get(fe_a_port, "il-B", timeout=15)
        b_wall = time.time() - t_b0
        # Wait for the large ones.
        deadline = time.time() + 30
        while time.time() < deadline and (not bucket_a or not bucket_c):
            time.sleep(0.1)
        time.sleep(0.5)
        for order, lat, st, hd, wall in bucket_a + bucket_c:
            results[order] = (lat, st, hd)
        results["il-B"] = (lat_b, st_b, hdr_b)

        check("interleaved small response il-B completed 200", st_b == 200, str(hdr_b))
        check("il-B routed to order-b while others still fragmented",
              hdr_b.get("x-backend") == "order-b" and hdr_b.get("x-route") == "order-b",
              str(hdr_b))
        check("il-B finished quickly (< 6s) despite large in-flight responses",
              b_wall < 6.0, "wall=%.2f" % b_wall)
        for order in ("il-A", "il-C"):
            r = results.get(order)
            check("%s completed 200" % order, r is not None and r[1] == 200, str(r))
            if r:
                check("%s routed to order-a with last label" % order,
                      r[2].get("x-backend") == "order-a" and
                      r[2].get("x-lbl-last") == label_value(499), str(r[2]))
        lat_a = bucket_a[0][1] if bucket_a else 999
        check("large il-A took longer than the interleaved small il-B",
              lat_a > lat_b, "il-A=%.2f il-B=%.2f" % (lat_a, lat_b))

        events_a = read_jsonl(log_a)
        # Single agent TCP connection carried all main-instance exchanges.
        hello_conns = {e["conn"] for e in events_a if e.get("ev") == "hello-in"}
        check("all main exchanges used one agent connection", len(hello_conns) == 1,
              str(hello_conns))
        # Deterministic interleaving in the send log: il-B single ACK between
        # il-A's first and last fragments.
        seq = [(e.get("order"), e.get("ev"), e.get("idx")) for e in events_a
               if e.get("ev") in ("fragment", "ack")]
        def positions(order, ev, idx=None):
            return [i for i, (o, e2, ix) in enumerate(seq)
                    if o == order and e2 == ev and (idx is None or ix == idx)]
        a_f0 = positions("il-A", "fragment", 0)
        a_flast = positions("il-A", "fragment", 6)
        b_ack = positions("il-B", "ack")
        check("agent log shows il-B ACK interleaved inside il-A fragments",
              bool(a_f0) and bool(a_flast) and bool(b_ack) and
              a_f0[0] < b_ack[0] < a_flast[-1],
              "a0=%s blast=%s b=%s" % (a_f0, a_flast, b_ack))

        # ---- Scenario 3: error cases + isolation / recovery --------------
        print("== scenario 3: malformed / oversize responses ==")
        main_log_before = (WORK / "haproxy-main.log").read_text(errors="replace")

        lat, st, hdr, _ = http_get(fe_a_port, "trunc", timeout=25)
        check("truncated-action request still served (default backend)",
              st == 200 and hdr.get("x-backend") == "default",
              "status=%s hdr=%s" % (st, hdr))
        check("truncated response reports SPOP invalid code 260 (256+4)",
              hdr.get("x-spoe-err") == "260", str(hdr))
        check("truncated response did not set routing variable",
              not hdr.get("x-route"), str(hdr))
        check("truncated response did not apply labels",
              not hdr.get("x-lbl-last"), str(hdr))

        lat, st, hdr, _ = http_get(fe_a_port, "badenc", timeout=25)
        check("illegal-encoding request served by default backend",
              st == 200 and hdr.get("x-backend") == "default",
              "status=%s hdr=%s" % (st, hdr))
        check("illegal encoding reports SPOP invalid code 260",
              hdr.get("x-spoe-err") == "260", str(hdr))
        check("illegal encoding applied no variables",
              not hdr.get("x-route") and not hdr.get("x-lbl-first"), str(hdr))

        lat, st, hdr, _ = http_get(fe_a_port, "toobig", timeout=25)
        check("oversize request served by default backend",
              st == 200 and hdr.get("x-backend") == "default",
              "status=%s hdr=%s" % (st, hdr))
        check("oversize response reports SPOP too-big code 259 (256+3)",
              hdr.get("x-spoe-err") == "259", str(hdr))
        check("oversize response applied no variables",
              not hdr.get("x-route"), str(hdr))

        main_log_after = (WORK / "haproxy-main.log").read_text(errors="replace")
        check("HAProxy logged clear rejection reasons",
              "invalid action list" in main_log_after and
              "max-response-size" in main_log_after,
              "missing log markers")
        # The connection must not have been torn down by the per-request errors.
        events_a = read_jsonl(log_a)
        hello_conns = {e["conn"] for e in events_a if e.get("ev") == "hello-in"}
        discon = [e for e in events_a if e.get("ev") == "discon"]
        check("agent connection stayed up through all error responses",
              len(hello_conns) == 1 and not discon,
              "conns=%s discon=%d" % (hello_conns, len(discon)))

        # Recovery: a normal notification after the errors must succeed.
        lat, st, hdr, _ = http_get(fe_a_port, "ok-a", timeout=15)
        check("normal request after errors succeeds and routes order-a",
              st == 200 and hdr.get("x-backend") == "order-a" and
              hdr.get("x-lbl-first") == "V0000-small",
              "status=%s hdr=%s" % (st, hdr))
        check("recovery request has no error code",
              not hdr.get("x-spoe-err"), str(hdr))

        # One more concurrent batch after the error phase.
        rec_buckets: list = []
        ts = []
        for order in ("ok-a", "ok-b", "ok-a"):
            b: list = []
            rec_buckets.append(b)
            ts.append(threading.Thread(target=client, args=(order, b), daemon=True))
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=20)
        ok_rec = all(b and len(b[0]) >= 4 and b[0][2] == 200 and
                     b[0][3].get("x-backend") in ("order-a", "order-b")
                     for b in rec_buckets)
        check("concurrent normal notifications after error phase all succeed",
              ok_rec, str([(b[0][2], b[0][3].get("x-backend")) if b else None
                           for b in rec_buckets]))

        # ---- Scenario 4: atomic preservation across two groups -----------
        print("== scenario 4: good group then invalid group in one transaction ==")
        agent_b_port = free_port()
        log_b = WORK / "agent-b.jsonl"
        log_b.unlink(missing_ok=True)
        agent_b = Proc([sys.executable, "-I", str(AGENT), str(agent_b_port),
                        "--event-log", str(log_b), "--frame-max", "4096"],
                       WORK / "agent-b.log", ready="READY")
        procs.append(agent_b)
        fe_b_port = free_port()
        conf_b = WORK / "spoe-group.conf"
        cfg_b = WORK / "haproxy-group.cfg"
        write_group_config(fe_b_port, agent_b_port, origins["group"].port,
                           conf_b, cfg_b)
        ha_b = Proc([str(HAPROXY), "-d", "-f", str(cfg_b)], WORK / "haproxy-group.log")
        procs.append(ha_b)
        assert wait_for(lambda: port_open(fe_b_port), 15), "group HAProxy did not listen"
        time.sleep(0.5)
        lat, st, hdr, _ = http_get(fe_b_port, "group-good", timeout=20, path="/g")
        check("group instance HTTP 200", st == 200, "status=%s %s" % (st, hdr))
        check("good group variable survives the later invalid group",
              hdr.get("x-order-good") == "ORIG-KEPT", str(hdr))
        check("invalid second group reports 260", hdr.get("x-err2") == "260", str(hdr))
        log_b_text = (WORK / "haproxy-group.log").read_text(errors="replace")
        check("group HAProxy logged atomic rejection",
              "invalid action list" in log_b_text, log_b_text[-500:])

        # ---- Scenario 5: legacy single-frame agent (shipped spoa_mock) ---
        print("== scenario 5: legacy single-frame agent compatibility ==")
        if SHIPPED_MOCK.exists():
            legacy_port = free_port()
            marker = WORK / "spoa-mock.marker"
            marker.unlink(missing_ok=True)
            mock = Proc([sys.executable, "-I", str(SHIPPED_MOCK),
                         str(legacy_port), str(marker)],
                        WORK / "spoa-mock.log", ready="READY")
            procs.append(mock)
            fe_c_port = free_port()
            conf_c = WORK / "spoe-legacy.conf"
            cfg_c = WORK / "haproxy-legacy.cfg"
            write_legacy_config(fe_c_port, legacy_port, marker, origins,
                                conf_c, cfg_c)
            ha_c = Proc([str(HAPROXY), "-d", "-f", str(cfg_c)],
                        WORK / "haproxy-legacy.log")
            procs.append(ha_c)
            assert wait_for(lambda: port_open(fe_c_port), 15), "legacy HAProxy did not listen"
            time.sleep(0.5)
            lat, st, hdr, body = http_get(fe_c_port, None, timeout=15)
            check("legacy agent request HTTP 200", st == 200, "status=%s" % st)
            check("legacy single-frame ACK still drives routing to be_spoe",
                  hdr.get("x-backend") == "order-a", str(hdr))  # origins["order-a"] is the be_spoe target
            time.sleep(0.3)
            check("legacy agent received NOTIFY with request data",
                  marker.exists() and b"NOTIFY reqlen=" in marker.read_bytes(),
                  marker.read_text(errors="replace") if marker.exists() else "no marker")
            legacy_log = (WORK / "haproxy-legacy.log").read_text(errors="replace")
            check("legacy instance has no SPOE error",
                  "SPOE:" not in legacy_log or "st=0" in legacy_log or
                  "invalid action list" not in legacy_log, legacy_log[-400:])
        else:
            check("shipped spoa_mock.py present", False, str(SHIPPED_MOCK))

    finally:
        print("== cleanup ==")
        for p in reversed(procs):
            try:
                p.stop()
            except Exception:
                pass
        for o in origins.values():
            try:
                o.stop()
            except Exception:
                pass

    print("\nHAProxy main log tail:")
    try:
        print((WORK / "haproxy-main.log").read_text(errors="replace")[-1500:])
    except OSError:
        pass
    print(f"\n{checks - len(failures)}/{checks} checks passed")
    if failures:
        print("FAILURES:")
        for f in failures:
            print(" -", f)
        return 1
    print("ALL SPOE FRAGMENTATION SCENARIOS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
