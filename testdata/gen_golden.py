#!/usr/bin/env python3
"""Regenerate testdata/golden.json.gz by running the original Python modules.

Usage: python3 testdata/gen_golden.py DIR_WITH_ORIGINAL_PY
No third-party packages or databases are needed.
"""
import base64, gzip, io, json, os, random, socket, struct, sys, types
from pathlib import Path

os.environ['DOMAIN'] = 'example.org'
stub = types.ModuleType('stub')
stub.open_database = lambda *a: None
stub.start_http_server = lambda *a, **k: None
stub.Counter = stub.Gauge = lambda *a, **k: types.SimpleNamespace(
    labels=lambda *a: None, inc=lambda: None, set=lambda v: None)
sys.modules['maxminddb'] = sys.modules['prometheus_client'] = stub
sys.path.insert(0, sys.argv[1])
import observer  # noqa: E402

C, S = socket.inet_aton('192.0.2.10'), socket.inet_aton('198.51.100.1')


def ext(kind, body):
    return struct.pack('!HH', kind, len(body)) + body


def hello(total, name, last):
    sni = ext(0, struct.pack('!HBH', len(name) + 3, 0, len(name)) + name)
    head = b'\x03\x03' + bytes(32) + b'\x00\x00\x02\x13\x01\x01\x00'
    pad = ext(21, bytes(total - 5 - 4 - len(head) - 2 - len(sni) - 4))
    body = pad + sni if last else sni + pad
    body = head + struct.pack('!H', len(body)) + body
    hs = b'\x01' + len(body).to_bytes(3, 'big') + body
    return b'\x16\x03\x01' + struct.pack('!H', len(hs)) + hs


def frame(inbound, seq, ack, flags, payload=b'', caplen=None):
    src, dst = (C, S) if inbound else (S, C)
    ports = (40000, 443) if inbound else (443, 40000)
    tcp = struct.pack('!HHIIBBHHH', *ports, seq & 0xffffffff, ack & 0xffffffff, 0x50, flags, 65535, 0, 0)
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0, src, dst)
    raw = bytes(12) + b'\x08\x00' + ip + tcp + payload
    return raw if caplen is None else raw[:caplen]


def trace(seed):
    r = random.Random(seed)
    h = bytearray(hello(r.choice([120, 300, 1575, 1575, 9000]), r.choice([b'example.org', b'EXAMPLE.org', b'x.test']), r.random() < .5))
    if r.random() < .3:
        body, cut = bytes(h[5:]), r.randrange(1, 12)
        rec = lambda b: b'\x16\x03\x01' + len(b).to_bytes(2, 'big') + b
        h = bytearray(rec(body[:cut]) + rec(body[cut:]))
    if r.random() < .3:
        h[r.randrange(min(len(h), 80))] ^= r.randrange(1, 256)
    isn = r.choice([1000, 0xfffffff0])
    frames = [frame(True, isn, 0, 2), frame(False, 5000, isn + 1, 18), frame(True, isn + 1, 5001, 16)]
    step = max(r.choice([1, 7, 100, 1448]), len(h) // 90 + 1)
    cuts = list(range(0, len(h), step)) + [0, 0]
    for _ in range(r.randrange(1, 14)):
        k = r.random()
        if k < .6:
            a = r.choice(cuts)
            n = r.choice([step, 1448, len(h), r.randrange(1, 200)])
            if r.random() < .1:
                a = r.randrange(-20, len(h))
            p = bytes(h[a:a + n]) if a >= 0 else bytes(-a) + bytes(h[:n])
            p = p[:1448]
            cap = 54 + r.randrange(0, len(p) + 1) if r.random() < .15 else None
            f = frame(True, isn + 1 + a, 5001, 16, p, cap)
        elif k < .8:
            f = frame(False, 5001, isn + 1 + r.randrange(0, len(h) + 3), 16)
        elif k < .87:
            f = frame(r.random() < .5, isn + 1, 5001, r.choice([1, 4, 17, 20]))
        elif k < .93:
            f = frame(True, r.choice([isn, isn + 50]), 0, 2)
        else:
            f = bytes(r.randrange(256) for _ in range(r.randrange(20, 80)))
        frames.append(f)
    expire, loss = seed % 3 == 0, len(frames) // 2 if seed % 11 == 0 else -1
    events = []
    step_no = 0
    o = observer.Observer(lambda key, p, rec, sni: events.append([step_no, p, rec, sni]))
    for step_no, f in enumerate(frames):
        if step_no == loss:
            for fl in o.flows.values():
                fl.loss = True
        o.packet(f, step_no * .5)
        if expire:
            o.expire(step_no * .5)
    step_no = len(frames)
    o.expire(1e9)
    return {'seed': seed, 'expire': expire, 'loss': loss, 'events': events,
            'frames': [base64.b64encode(f).decode() for f in frames]}


out = Path(__file__).with_name('golden.json.gz')
with open(out, 'wb') as raw, gzip.GzipFile(fileobj=raw, mode='wb', mtime=0) as gz:
    gz.write(json.dumps([trace(s) for s in range(4000)], separators=(',', ':')).encode())
print(out, out.stat().st_size)
