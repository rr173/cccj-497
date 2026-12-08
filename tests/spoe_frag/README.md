# SPOE response-fragmentation verification

This directory contains a self-contained end-to-end verification for the
HAProxy SPOE **response-fragmentation** extension (see `doc/SPOE.txt`,
section 3.2 / 3.2.1). It needs only Python 3 (standard library) and a built
`/workspace/haproxy` binary (`HAPROXY_BIN` overrides the path).

## Run

```sh
make -j"$(nproc)" CC=gcc TARGET=linux-glibc   # from the repository root
python3 -I tests/spoe_frag/test_spoe_frag.py
```

The script starts tiny HTTP origins, the fragment-capable SPOA
(`spoa_frag.py`), three HAProxy instances and the upstream
`reg-tests/spoe/spoa_mock.py` legacy agent, then checks 42 behavior claims.
All runtime artifacts (configs, logs, JSONL agent traces) go to
`/tmp/spoe-frag-work`.

## Wire convention exercised

* The HAPROXY-HELLO `capabilities` string advertises
  `pipelining,fragmentation,response-fragmentation[,response-frag,ack-fragmentation]`
  when the `spoe-agent` option `response-fragmentation` is enabled (default).
* The agent answers AGENT-HELLO with one of the fragment tokens; the
  extension is then enabled on that connection. Agents that do not advertise
  it keep using the historical single-FIN-frame ACK path.
* A large `LIST-OF-ACTIONS` is split into frames sharing the NOTIFY's
  `STREAM-ID`/`FRAME-ID`: the first fragment is `AGENT-ACK` (type 103) with
  FIN clear, continuations use type `UNSET` (0) or `AGENT-ACK`, and the last
  fragment has FIN set. Fragments of different responses interleave freely.
* `max-frame-size` (negotiated per frame, 4096 in the test) bounds each
  frame; `max-response-size` (operator keyword, 32768 in the test) bounds
  the total reassembled action bytes.

## Scenarios

1. ~24 KiB of legal actions (500 label set-var actions + routing variable)
   carried in 7 frames under the 4 KiB per-frame limit; every sampled label
   and the routing decision are applied to the order request.
2. Concurrent requests on one agent connection with scripted fragment
   interleaving: a small complete response finishes while two large
   fragmented responses are still in flight; each client receives its own
   variables and routing result.
3. Negative cases, each isolated to its request: a truncated action after
   legal actions, an illegal field encoding (bad scope), and an over-size
   response (> `max-response-size`). The request gets SPOP error code
   256+4 (`txn.spoe.err=260`) or 256+3 (`=259`), no business variable is
   updated (the action list is fully validated before application), the
   agent connection stays up, and later normal notifications succeed.
4. Two sequential `send-spoe-group` rules in one transaction: a good
   response sets a variable, then an invalid response is rejected
   atomically, so the earlier value survives and the error variable is set.
5. The unmodified upstream `reg-tests/spoe/spoa_mock.py` agent
   (empty capabilities, single-frame FIN ACK) still drives backend
   selection, proving backward compatibility.

`spoa_frag.py` can also be used standalone as a reference SPOA:

```sh
python3 -I tests/spoe_frag/spoa_frag.py <port> \
    --event-log /tmp/agent.jsonl --frame-max 4096 --chunk 4080
```

Behavior is selected per NOTIFY from the decoded `order` argument (the
`X-Order-Id` request header) or the SPOE message name (`gmsg`/`bmsg`).
