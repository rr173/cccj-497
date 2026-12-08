#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# SPOA (Stream Processing Offload Agent) implementing the HAProxy
# "response-fragmentation" SPOP extension used by the end-to-end verification
# in test_spoe_frag.py.
#
# It performs the SPOP HELLO/AGENT-HELLO handshake, then on every NOTIFY
# decodes the message arguments (in particular "order", taken from the
# X-Order-Id request header) and replies with one or more AGENT-ACK frames
# carrying LIST-OF-ACTIONS. The reply shape is selected by the order id /
# message name so a single agent exercises:
#   * a ~24 KiB legal action list split over 4 KiB-class frames (historical
#     fragment style: first frame type ACK with FIN clear, continuations type
#     UNSET, FIN only on the last frame; and an "all ACK type" variant);
#   * interleaved fragments of several concurrent responses;
#   * a truncated action after complete legal actions;
#   * an illegal field encoding (bad scope byte);
#   * a response whose total action bytes exceed max-response-size;
#   * ordinary single-frame ACKs (FIN set, no fragmentation).
#
# All frame writes on a connection are serialized; responder threads send
# frames one at a time (with optional delays outside the lock) so fragments
# of different responses can interleave on the same TCP connection.
#
# Usage: spoa_frag.py <port> [--event-log PATH] [--frame-max N]
#                        [--chunk N] [--delay S]
import json
import socket
import struct
import sys
import threading
import time

# ---------------------------------------------------------------------------
# SPOP encoding helpers (see doc/SPOE.txt)
# ---------------------------------------------------------------------------

def enc_varint(v):
    if v < 240:
        return bytes([v])
    out = bytearray([0xF0 | (v & 0x0F)])
    v = (v - 240) >> 4
    while v >= 128:
        out.append(0x80 | (v & 0x7F))
        v = (v - 128) >> 7
    out.append(v)
    return bytes(out)


def dec_varint(buf, off):
    v = buf[off]
    off += 1
    if v < 240:
        return v, off
    val = v
    shift = 4
    while True:
        b = buf[off]
        off += 1
        val += b << shift
        shift += 7
        if b < 128:
            break
    return val, off


def enc_str(s):
    if isinstance(s, str):
        s = s.encode()
    return enc_varint(len(s)) + s


# Frame / data constants
HAPROXY_HELLO = 1
HAPROXY_DISCON = 2
HAPROXY_NOTIFY = 3
AGENT_HELLO = 101
AGENT_DISCON = 102
AGENT_ACK = 103
FRAME_UNSET = 0

FIN = 0x00000001
ABRT = 0x00000002

T_NULL = 0
T_BOOL = 1
T_UINT32 = 3
T_STR = 8
T_BIN = 9

SET_VAR = 1
UNSET_VAR = 2
SCOPE_PROC = 0
SCOPE_SESS = 1
SCOPE_TXN = 2
SCOPE_REQ = 3
SCOPE_RES = 4

CAP_TOKENS = "pipelining,fragmentation,response-fragmentation"


# ---------------------------------------------------------------------------
# Action list builders (each returns the raw LIST-OF-ACTIONS bytes)
# ---------------------------------------------------------------------------

def action_set_var(scope, name, value, vtype=T_STR):
    """Encode one SET-VAR action. value is bytes/str for strings, int for ints."""
    out = bytearray([SET_VAR, 3, scope])
    out += enc_str(name)
    if vtype == T_STR:
        vb = value.encode() if isinstance(value, str) else value
        out += bytes([T_STR]) + enc_str(vb)
    elif vtype == T_UINT32:
        out += bytes([T_UINT32]) + enc_varint(int(value))
    elif vtype == T_BOOL:
        out += bytes([T_BOOL | (0x10 if value else 0)])
    else:
        raise ValueError("unsupported value type")
    return bytes(out)


def label_value(i, value_len=36):
    """Deterministic label value used by the big action set."""
    pad = "x" * max(0, value_len - 5)
    return ("V%04d-%s" % (i, pad))[:value_len]


def build_label_set(n=500, value_len=36, route="order-a"):
    """~24 KiB of legal set-var actions: n labels plus a routing variable."""
    out = bytearray()
    for i in range(n):
        out += action_set_var(SCOPE_TXN, "lbl_%04d" % i,
                              label_value(i, value_len))
    out += action_set_var(SCOPE_SESS, "route", route)
    return bytes(out)


def build_small(route):
    return (action_set_var(SCOPE_SESS, "route", route)
            + action_set_var(SCOPE_TXN, "lbl_0000", "V0000-small")
            + action_set_var(SCOPE_TXN, "lbl_0499", "V0499-small"))


def build_good_then_truncated(overwrite="BAD-OVERWRITE"):
    """Complete legal actions followed by a deliberately truncated SET-VAR
    (a string length declares 20 bytes but only 5 are present). The legal
    prefix is large enough to span several fragments with a small chunk."""
    out = bytearray()
    for i in range(60):
        out += action_set_var(SCOPE_TXN, "keep_%04d" % i, "good-value-%04d" % i)
    # Truncated SET-VAR on sess.spoe.route.
    out += bytes([SET_VAR, 3, SCOPE_SESS])
    out += enc_str("route")
    out += bytes([T_STR])
    out += enc_varint(20)          # claimed length
    out += b"short"                # only 5 bytes actually present
    return bytes(out)


def build_good_then_bad_scope():
    """Complete legal actions followed by a SET-VAR with an illegal scope."""
    out = bytearray()
    for i in range(10):
        out += action_set_var(SCOPE_TXN, "keep_%02d" % i, "good-%02d" % i)
    out += bytes([SET_VAR, 3, 9])  # scope 9 is not defined
    out += enc_str("route")
    out += bytes([T_STR]) + enc_str("bad-route")
    return bytes(out)


def build_group_good():
    return action_set_var(SCOPE_TXN, "order_id", "ORIG-KEPT") + \
        action_set_var(SCOPE_TXN, "group_marker", "good-group")


def build_group_bad():
    """Good action that must NOT survive, then a truncated overwrite attempt."""
    out = bytearray(action_set_var(SCOPE_TXN, "order_id", "SHOULD-NOT-APPLY"))
    out += bytes([SET_VAR, 3, SCOPE_TXN])
    out += enc_str("order_id")
    out += bytes([T_STR]) + enc_varint(32) + b"cut"
    return bytes(out)


def build_oversize():
    """More than max-response-size (32 KiB) of legal-looking actions."""
    return build_label_set(n=520, value_len=70, route="order-a")


# ---------------------------------------------------------------------------
# Agent
# ---------------------------------------------------------------------------

class SpoaAgent:
    def __init__(self, port, event_log=None, frame_max=4096, chunk=4080,
                 delay=0.03, legacy=False):
        self.port = port
        self.event_log = event_log
        self.frame_max = frame_max
        self.chunk = chunk
        self.delay = delay
        self.legacy = legacy
        self.log_lock = threading.Lock()
        self.conn_seq = 0
        self.ready_printed = False

    def log_event(self, **kv):
        if not self.event_log:
            return
        kv["t"] = round(time.time(), 4)
        with self.log_lock:
            with open(self.event_log, "a") as f:
                f.write(json.dumps(kv) + "\n")

    def read_exact(self, sock, n):
        buf = b""
        while len(buf) < n:
            c = sock.recv(n - len(buf))
            if not c:
                return None
            buf += c
        return buf

    def read_frame(self, sock):
        hdr = self.read_exact(sock, 4)
        if hdr is None:
            return None
        (length,) = struct.unpack(">I", hdr)
        body = self.read_exact(sock, length)
        if body is None:
            return None
        return body

    def send_frame(self, sock, lock, ftype, flags, sid, fid, payload):
        body = (bytes([ftype]) + struct.pack(">I", flags)
                + enc_varint(sid) + enc_varint(fid) + payload)
        frame = struct.pack(">I", len(body)) + body
        with lock:
            sock.sendall(frame)
        return len(frame)

    def parse_kv(self, body, off, end):
        """Parse a KV-LIST starting at off; return (dict, new_off)."""
        kv = {}
        while off < end:
            klen, off = dec_varint(body, off)
            key = body[off:off + klen].decode("utf-8", "replace")
            off += klen
            t = body[off]
            off += 1
            dt = t & 0x0F
            if dt in (T_STR, T_BIN):
                vlen, off = dec_varint(body, off)
                val = body[off:off + vlen]
                off += vlen
                kv[key] = val.decode("utf-8", "replace") if dt == T_STR else val
            elif dt in (2, 3, 4, 5):
                v, off = dec_varint(body, off)
                kv[key] = v
            elif dt == T_BOOL:
                kv[key] = bool(t & 0x10)
            elif dt == T_NULL:
                kv[key] = None
            else:
                raise ValueError("unsupported data type %d" % dt)
        return kv, off

    def parse_notify(self, body):
        """Return (messages, meta) where messages is a list of (name, args)."""
        off = 0
        ftype = body[off]
        off += 1
        flags = struct.unpack(">I", body[off:off + 4])[0]
        off += 4
        sid, off = dec_varint(body, off)
        fid, off = dec_varint(body, off)
        end = len(body)
        messages = []
        while off < end:
            nlen, off = dec_varint(body, off)
            name = body[off:off + nlen].decode("utf-8", "replace")
            off += nlen
            nbargs = body[off]
            off += 1
            args = {}
            for _ in range(nbargs):
                klen, off = dec_varint(body, off)
                k = body[off:off + klen].decode("utf-8", "replace")
                off += klen
                t = body[off]
                off += 1
                dt = t & 0x0F
                if dt in (T_STR, T_BIN):
                    vlen, off = dec_varint(body, off)
                    v = body[off:off + vlen]
                    off += vlen
                    args[k] = v.decode("utf-8", "replace") if dt == T_STR else v
                elif dt in (2, 3, 4, 5):
                    v, off = dec_varint(body, off)
                    args[k] = v
                elif dt == T_BOOL:
                    args[k] = bool(t & 0x10)
                else:
                    raise ValueError("bad arg type %d" % dt)
            messages.append((name, args))
        return sid, fid, flags, messages

    def build_response(self, msg_name, order):
        """Return (action_bytes, style, first_delay, delay) for a NOTIFY.
        Message-name driven scenarios take precedence over the order header,
        because group messages share the same X-Order-Id value."""
        order = order or ""
        if msg_name == "gmsg":
            return build_group_good(), "single", 0.0, 0.0
        if msg_name == "bmsg":
            return build_group_bad(), "single", 0.0, 0.0
        if order == "group-good":
            return build_group_good(), "single", 0.0, 0.0
        if order == "group-bad":
            return build_group_bad(), "single", 0.0, 0.0
        if order == "trunc":
            return build_good_then_truncated(), "hist-frag2", 0.0, 0.02
        if order == "badenc":
            return build_good_then_bad_scope(), "single", 0.0, 0.0
        if order == "toobig":
            return build_oversize(), "hist", 0.0, 0.0
        if order == "bigalt":
            return build_label_set(route="order-a"), "allack", 0.02, self.delay
        if order == "il-A":
            return build_label_set(route="order-a"), "hist", 0.6, 0.08
        if order == "il-C":
            return build_label_set(route="order-a"), "allack", 0.35, 0.08
        if order in ("ok-b", "il-B", "order-b"):
            return build_small("order-b"), "single", 0.0, 0.0
        if order in ("ok-a", "order-a", "big"):
            if order == "big":
                return build_label_set(route="order-a"), "hist", 0.02, self.delay
            return build_small("order-a"), "single", 0.0, 0.0
        # Default: a small routing action using the order id.
        return build_small(order if order else "default"), "single", 0.0, 0.0

    def send_response(self, sock, lock, conn_id, sid, fid, msg_name, args):
        order = args.get("order")
        if isinstance(order, bytes):
            order = order.decode("utf-8", "replace")
        actions, style, first_delay, delay = self.build_response(msg_name, order)
        self.log_event(ev="response", conn=conn_id, sid=sid, fid=fid,
                       msg=msg_name, order=order, style=style,
                       actions=len(actions))

        if style == "single":
            self.send_frame(sock, lock, AGENT_ACK, FIN, sid, fid, actions)
            self.log_event(ev="ack", conn=conn_id, sid=sid, order=order,
                           kind="single", bytes=len(actions))
            return

        # Split the action list into chunk-sized fragments. The truncation
        # scenario uses small chunks so the bad tail lands in a later fragment.
        chunk = 256 if style == "hist-frag2" else self.chunk
        chunks = [actions[i:i + chunk]
                  for i in range(0, len(actions), chunk)]
        n = len(chunks)
        for idx, chunk in enumerate(chunks):
            last = (idx == n - 1)
            if style == "hist":
                ftype = AGENT_ACK if idx == 0 else FRAME_UNSET
            elif style == "allack":
                ftype = AGENT_ACK
            elif style == "hist-frag2":
                ftype = AGENT_ACK if idx == 0 else FRAME_UNSET
            else:
                ftype = AGENT_ACK if idx == 0 else FRAME_UNSET
            flags = FIN if last else 0
            self.send_frame(sock, lock, ftype, flags, sid, fid, chunk)
            self.log_event(ev="fragment", conn=conn_id, sid=sid, order=order,
                           idx=idx, n=n, ftype=ftype, flags=flags,
                           chunk=len(chunk), total=len(actions))
            if last:
                break
            if idx == 0 and first_delay:
                time.sleep(first_delay)
            elif delay:
                time.sleep(delay)

    def handle_conn(self, sock, addr):
        conn_id = None
        lock = threading.Lock()
        try:
            while True:
                body = self.read_frame(sock)
                if body is None:
                    return
                ftype = body[0]
                if ftype == HAPROXY_HELLO:
                    off = 1
                    hflags = struct.unpack(">I", body[off:off + 4])[0]
                    off += 4
                    hs_sid, off = dec_varint(body, off)
                    hs_fid, off = dec_varint(body, off)
                    kv, _ = self.parse_kv(body, off, len(body))
                    peer_mfs = int(kv.get("max-frame-size", self.frame_max))
                    peer_caps = kv.get("capabilities", "") or ""
                    conn_id = id(sock) & 0xffff
                    self.conn_seq += 1
                    conn_id = self.conn_seq
                    self.log_event(ev="hello-in", conn=conn_id,
                                   peer_mfs=peer_mfs, caps=peer_caps)
                    mfs = min(peer_mfs, self.frame_max)
                    caps = "" if self.legacy else CAP_TOKENS
                    kv = (enc_str("version") + bytes([T_STR]) + enc_str("2.0")
                          + enc_str("max-frame-size") + bytes([T_UINT32])
                          + enc_varint(mfs)
                          + enc_str("capabilities") + bytes([T_STR])
                          + enc_str(caps))
                    self.send_frame(sock, lock, AGENT_HELLO, FIN, 0, 0, kv)
                    self.log_event(ev="hello-out", conn=conn_id, mfs=mfs,
                                   caps=caps)
                elif ftype == HAPROXY_NOTIFY:
                    try:
                        sid, fid, _flags, messages = self.parse_notify(body)
                    except Exception as e:
                        self.log_event(ev="parse-error", conn=conn_id, err=str(e))
                        continue
                    for msg_name, args in messages:
                        # Respond in a worker thread so fragments of several
                        # notifications can interleave and delay independently.
                        t = threading.Thread(
                            target=self._safe_respond,
                            args=(sock, lock, conn_id, sid, fid,
                                  msg_name, args),
                            daemon=True)
                        t.start()
                elif ftype == HAPROXY_DISCON:
                    self.log_event(ev="discon", conn=conn_id)
                    return
                else:
                    self.log_event(ev="unknown-frame", conn=conn_id, ftype=ftype)
        except (ConnectionResetError, BrokenPipeError, OSError):
            return
        except Exception as e:
            self.log_event(ev="agent-error", conn=conn_id, err=repr(e))
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _safe_respond(self, sock, lock, conn_id, sid, fid, msg_name, args):
        try:
            self.send_response(sock, lock, conn_id, sid, fid, msg_name, args)
        except Exception as e:
            self.log_event(ev="respond-error", conn=conn_id, sid=sid,
                           err=repr(e))

    def serve(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", self.port))
        srv.listen(64)
        print("READY %d" % self.port, flush=True)
        while True:
            c, a = srv.accept()
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=self.handle_conn, args=(c, a),
                             daemon=True).start()


def main():
    port = int(sys.argv[1])
    event_log = None
    frame_max = 4096
    chunk = 4080
    delay = 0.03
    legacy = False
    i = 2
    while i < len(sys.argv):
        a = sys.argv[i]
        if a == "--event-log" and i + 1 < len(sys.argv):
            event_log = sys.argv[i + 1]; i += 2
        elif a == "--frame-max" and i + 1 < len(sys.argv):
            frame_max = int(sys.argv[i + 1]); i += 2
        elif a == "--chunk" and i + 1 < len(sys.argv):
            chunk = int(sys.argv[i + 1]); i += 2
        elif a == "--delay" and i + 1 < len(sys.argv):
            delay = float(sys.argv[i + 1]); i += 2
        elif a == "--legacy":
            legacy = True; i += 1
        else:
            i += 1
    SpoaAgent(port, event_log, frame_max, chunk, delay, legacy).serve()


if __name__ == "__main__":
    main()
