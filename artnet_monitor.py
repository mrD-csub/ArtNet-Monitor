#!/usr/bin/env python3
"""
Art-Net Monitor: watch Art-Net traffic between QLab and Capture (or anything else).

It captures passively with tcpdump, so it never binds UDP 6454 and never takes
packets away from Capture. Open the dashboard in a browser to see:
  * Devices: who is talking, controllers vs. nodes, ArtPollReply names and universes
  * Links: the steps for each sender -> receiver (Poll -> Reply -> DMX flowing)
  * Streams: per-universe packet rate, sequence gaps, frame size, idle state
  * DMX: live 512-channel view of the selected stream
  * Event log and raw packet tail

Usage:
  python3 artnet_monitor.py                 # capture on all interfaces (asks for sudo)
  python3 artnet_monitor.py --iface en0     # one interface (lo0 if QLab and Capture share a Mac)
  python3 artnet_monitor.py --demo          # simulated traffic, no sudo needed
  python3 artnet_monitor.py --replay x.pcap # replay a saved capture

Standard library only. Python 3.8+.
"""
import argparse
import collections
import json
import os
import random
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ARTNET_PORT = 6454
ARTNET_ID = b"Art-Net\x00"

OPCODES = {
    0x2000: "ArtPoll", 0x2100: "ArtPollReply", 0x2300: "ArtDiagData",
    0x2400: "ArtCommand", 0x2700: "ArtDataRequest", 0x2800: "ArtDataReply",
    0x5000: "ArtDmx", 0x5100: "ArtNzs", 0x5200: "ArtSync",
    0x6000: "ArtAddress", 0x7000: "ArtInput", 0x8000: "ArtTodRequest",
    0x8100: "ArtTodData", 0x8200: "ArtTodControl", 0x8300: "ArtRdm",
    0x8400: "ArtRdmSub", 0x9700: "ArtTimeCode", 0x9800: "ArtTimeSync",
    0x9900: "ArtTrigger", 0x9A00: "ArtDirectory", 0x9B00: "ArtDirectoryReply",
    0xF800: "ArtIpProg", 0xF900: "ArtIpProgReply",
}


def fmt_pa(pa):
    """Port-address -> 'net:sub:uni'."""
    return f"{(pa >> 8) & 0x7F}:{(pa >> 4) & 0xF}:{pa & 0xF}"


def is_broadcast(ip):
    return ip.endswith(".255")


def cstr(b):
    return b.split(b"\x00", 1)[0].decode("latin-1", "replace").strip()


# --------------------------------------------------------------------------- state

class State:
    def __init__(self, idle_after, mode, source_desc):
        self.lock = threading.Lock()
        self.idle_after = idle_after
        self.mode = mode
        self.source_desc = source_desc
        self.status = "starting"
        self.error = None
        self.started = time.time()
        self.devices = {}   # key -> device; key is "ip|app" when the sending app is known, else "ip"
        self.streams = {}
        self.events = collections.deque(maxlen=400)
        self.packets = collections.deque(maxlen=60)
        self.total = 0
        self.ops = collections.Counter()
        self.recent = collections.deque()  # timestamps in the last second, all packets
        self.history = collections.deque([0] * 120, maxlen=120)  # pps per second
        self.polls = {}  # src key -> last poll time

    # -- helpers
    def event(self, level, msg, t=None):
        self.events.append({"t": t or time.time(), "level": level, "msg": msg})

    def device(self, ip, proc, t):
        key = f"{ip}|{proc}" if proc else ip
        d = self.devices.get(key)
        if d is None:
            d = self.devices[key] = {
                "key": key, "ip": ip, "proc": proc or "", "first": t, "last": t, "roles": set(),
                "short": "", "long": "", "universes_out": [], "universes_in": [],
                "ops": collections.Counter(), "silent": False, "report": "",
            }
            self.event("info", f"New device seen: {self.label(key)}", t)
        d["last"] = t
        if d["silent"]:
            d["silent"] = False
            self.event("good", f"{self.label(key)} is sending again", t)
        return d

    def name(self, d):
        """Best human name for a device: the sending app, else the node's ArtPollReply name."""
        return d["proc"] or d["short"]

    def label(self, key):
        d = self.devices.get(key)
        if d is None:
            return key
        n = self.name(d)
        return f"{n} @ {d['ip']}" if n else d["ip"]

    def nodes_at(self, ip):
        return [d for d in self.devices.values() if d["ip"] == ip and "node" in d["roles"]]

    def dst_label(self, ip):
        """A destination is just an IP; name it after the node(s) that answered ArtPoll from there."""
        names = sorted({self.name(d) for d in self.nodes_at(ip) if self.name(d)})
        return f"{' / '.join(names)} @ {ip}" if names else ip

    # -- packet entry point
    def handle(self, src, dst, sport, dport, payload, t=None, proc=None):
        t = t or time.time()
        if len(payload) < 10 or not payload.startswith(ARTNET_ID):
            return
        op = struct.unpack_from("<H", payload, 8)[0]
        name = OPCODES.get(op, f"Op 0x{op:04X}")
        with self.lock:
            dev = self.device(src, proc, t)
            summary = ""
            if op == 0x5000:
                summary = self._dmx(dst, payload, t, dev)
                if summary is None:  # duplicate copy of the same packet
                    return
            elif op == 0x2000:
                summary = self._poll(dst, payload, t, dev)
            elif op == 0x2100:
                summary = self._reply(payload, t, dev)
            elif op == 0x5200:
                dev["roles"].add("controller")
                summary = "sync"
            self.total += 1
            self.ops[name] += 1
            self.recent.append(t)
            dev["ops"][name] += 1
            self.packets.append({"t": t, "app": proc or "", "src": f"{src}:{sport}", "dst": f"{dst}:{dport}",
                                 "op": name, "len": len(payload), "info": summary})

    def _dmx(self, dst, p, t, dev):
        if len(p) < 18:
            return "short packet"
        seq, phys, subuni, net, length = struct.unpack_from(">BBBBH", p, 12)
        pa = ((net & 0x7F) << 8) | subuni
        data = p[18:18 + length]
        dev["roles"].add("controller")
        src = dev["key"]
        key = (src, dst, pa)
        s = self.streams.get(key)
        if s is None:
            s = self.streams[key] = {
                "src": src, "dst": dst, "pa": pa, "first": t, "last": t, "count": 0,
                "seq": None, "gaps": 0, "reorders": 0, "len": length, "dmx": bytes(512),
                "times": collections.deque(), "active": True, "frames_changed": 0, "raw": b"",
            }
            how = "broadcast" if is_broadcast(dst) else "unicast"
            self.event("good", f"DMX stream started: {self.label(src)} -> {self.dst_label(dst)} "
                               f"universe {fmt_pa(pa)} (port-address {pa}, {how}, {length} ch)", t)
        elif not s["active"]:
            s["active"] = True
            self.event("good", f"DMX stream resumed after {t - s['last']:.1f}s: {self.label(src)} -> "
                               f"{self.dst_label(dst)} universe {fmt_pa(pa)}", t)
        # The same packet captured twice (e.g. on two interfaces) is not a new frame
        if seq != 0 and seq == s["seq"] and p == s["raw"] and t - s["last"] < 0.01:
            return None
        s["raw"] = p
        # Sequence check (0 means sequencing disabled)
        if seq != 0 and s["seq"] not in (None, 0):
            expected = s["seq"] % 255 + 1
            if seq != expected:
                diff = (seq - expected) % 255
                if diff < 128:
                    s["gaps"] += diff
                    self.event("warn", f"Sequence gap on {fmt_pa(pa)} from {self.label(src)}: expected "
                                       f"{expected}, got {seq} ({diff} lost)", t)
                else:
                    s["reorders"] += 1
        s["seq"] = seq
        if length != s["len"]:
            self.event("info", f"Universe {fmt_pa(pa)} from {self.label(src)} frame size changed "
                               f"{s['len']} -> {length}", t)
            s["len"] = length
        new = bytes(data) + bytes(512 - len(data))
        if new[:512] != s["dmx"]:
            s["frames_changed"] += 1
        s["dmx"] = new[:512]
        s["count"] += 1
        s["last"] = t
        s["times"].append(t)
        return f"uni {fmt_pa(pa)} seq {seq} len {length}"

    def _poll(self, dst, p, t, dev):
        dev["roles"].add("poller")
        src = dev["key"]
        last = self.polls.get(src)
        if last is None:
            self.event("info", f"Discovery: {self.label(src)} sent ArtPoll to {dst} "
                               f"(asking nodes to identify themselves)", t)
        elif t - last > 15:
            self.event("info", f"Discovery resumed: ArtPoll from {self.label(src)} after {t - last:.0f}s", t)
        self.polls[src] = t
        flags = p[12] if len(p) > 12 else 0
        return f"flags 0x{flags:02X}"

    def _reply(self, p, t, dev):
        dev["roles"].add("node")
        if len(p) < 108:
            return "short reply"
        net, sub = p[18], p[19]
        short, long_ = cstr(p[26:44]), cstr(p[44:108])
        report = cstr(p[108:172]) if len(p) >= 172 else ""
        outs, ins = [], []
        if len(p) >= 194:
            nports = min(4, struct.unpack_from(">H", p, 172)[0] or 0)
            ptypes = p[174:178]
            swin, swout = p[186:190], p[190:194]
            for i in range(nports):
                if ptypes[i] & 0x80:
                    outs.append(((net & 0x7F) << 8) | ((sub & 0xF) << 4) | (swout[i] & 0xF))
                if ptypes[i] & 0x40:
                    ins.append(((net & 0x7F) << 8) | ((sub & 0xF) << 4) | (swin[i] & 0xF))
        first = not dev["short"] and not dev["long"]
        changed = (short, long_, outs) != (dev["short"], dev["long"], dev["universes_out"])
        dev.update(short=short, long=long_, universes_out=outs, universes_in=ins, report=report)
        if first:
            u = ", ".join(fmt_pa(x) for x in outs) or "none listed"
            self.event("good", f"Node answered ArtPoll: {self.label(dev['key'])} '{short}' ({long_}), "
                               f"output universes: {u}", t)
        elif changed:
            self.event("info", f"Node {self.label(dev['key'])} updated its ArtPollReply: '{short}', outputs "
                               f"{', '.join(fmt_pa(x) for x in outs) or 'none'}", t)
        return f"'{short}' outs {','.join(fmt_pa(x) for x in outs)}"

    # -- periodic work
    def tick(self):
        now = time.time()
        with self.lock:
            while self.recent and now - self.recent[0] > 1:
                self.recent.popleft()
            for s in self.streams.values():
                while s["times"] and now - s["times"][0] > 1:
                    s["times"].popleft()
                if s["active"] and now - s["last"] > self.idle_after:
                    s["active"] = False
                    self.event("warn", f"DMX stream went quiet: {self.label(s['src'])} -> "
                                       f"{self.dst_label(s['dst'])} universe {fmt_pa(s['pa'])} "
                                       f"(nothing for {self.idle_after:.0f}s)", now)
            for d in self.devices.values():
                if not d["silent"] and now - d["last"] > max(10, self.idle_after * 2):
                    d["silent"] = True
                    self.event("warn", f"{self.label(d['key'])} has gone silent", now)

    def second(self):
        with self.lock:
            self.history.append(len(self.recent))

    def snapshot(self):
        now = time.time()
        with self.lock:
            node_devs = [d for d in self.devices.values() if "node" in d["roles"]]
            node_ips = {d["ip"] for d in node_devs}
            links = {}
            for s in self.streams.values():
                k = (s["src"], s["dst"])
                l = links.setdefault(k, {"src": s["src"], "dst": s["dst"], "src_label": self.label(s["src"]),
                                         "dst_label": self.dst_label(s["dst"]), "active": False, "pps": 0,
                                         "universes": [], "broadcast": is_broadcast(s["dst"])})
                l["active"] = l["active"] or s["active"]
                l["pps"] += len(s["times"])
                l["universes"].append(fmt_pa(s["pa"]))
                l["reply"] = bool(node_devs) if l["broadcast"] else s["dst"] in node_ips
            # A poller that has found nodes but sends no DMX yet: one row per discovered node (grouped by name)
            senders = {s["src"] for s in self.streams.values()}
            for src in self.polls:
                if src in senders:
                    continue
                me = self.devices[src]
                found = collections.defaultdict(list)
                for d in node_devs:
                    if d["key"] == src or (me["proc"] and d["proc"] == me["proc"]):
                        continue
                    found[self.name(d) or d["ip"]].append(d["ip"])
                for nm, ips in found.items():
                    links[(src, nm)] = {"src": src, "dst": nm, "src_label": self.label(src),
                                        "dst_label": f"{nm} @ {', '.join(sorted(set(ips)))}", "active": False,
                                        "pps": 0, "universes": [], "broadcast": False, "reply": True}
            link_list = []
            for (src, _), l in links.items():
                l["poll"] = src in self.polls
                l["poll_age"] = now - self.polls[src] if src in self.polls else None
                link_list.append(l)
            link_list.sort(key=lambda l: (not l["universes"], not l["active"], l["src_label"]))
            return {
                "now": now, "mode": self.mode, "source": self.source_desc, "status": self.status,
                "error": self.error, "uptime": now - self.started, "total": self.total,
                "pps": len(self.recent), "ops": dict(self.ops), "history": list(self.history),
                "idle_after": self.idle_after,
                "devices": [{
                    "ip": d["ip"], "proc": d["proc"], "roles": sorted(d["roles"]), "short": d["short"],
                    "long": d["long"], "report": d["report"], "age": now - d["last"], "first": d["first"],
                    "silent": d["silent"], "ops": dict(d["ops"]),
                    "outs": [fmt_pa(x) for x in d["universes_out"]],
                } for d in sorted(self.devices.values(), key=lambda d: (d["proc"] or d["short"], d["first"]))],
                "links": link_list,
                "streams": [{
                    "id": f"{s['src']}|{s['dst']}|{s['pa']}", "src": s["src"], "dst": s["dst"],
                    "src_label": self.label(s["src"]), "dst_label": self.dst_label(s["dst"]),
                    "pa": s["pa"], "uni": fmt_pa(s["pa"]), "pps": len(s["times"]), "count": s["count"],
                    "gaps": s["gaps"], "reorders": s["reorders"], "seq": s["seq"], "len": s["len"],
                    "age": now - s["last"], "active": s["active"], "broadcast": is_broadcast(s["dst"]),
                    "changed": s["frames_changed"], "dmx": s["dmx"].hex(),
                } for s in sorted(self.streams.values(), key=lambda s: (s["pa"], s["src"], s["dst"]))],
                "events": list(self.events)[-200:],
                "packets": list(self.packets)[-40:],
            }


# --------------------------------------------------------------------------- capture

def extract_artnet(frame):
    """Find an Art-Net payload inside a raw captured frame of any link type.
    Returns (src, dst, sport, dport, payload) or None."""
    a = frame.find(ARTNET_ID)
    while a != -1:
        udp = a - 8
        if udp >= 20:
            for ihl in range(5, 16):
                ip = udp - ihl * 4
                if ip < 0:
                    break
                b = frame[ip]
                if b >> 4 == 4 and (b & 0xF) == ihl and frame[ip + 9] == 17:
                    sport, dport = struct.unpack_from(">HH", frame, udp)
                    if ARTNET_PORT in (sport, dport):
                        src = ".".join(str(x) for x in frame[ip + 12:ip + 16])
                        dst = ".".join(str(x) for x in frame[ip + 16:ip + 20])
                        ulen = struct.unpack_from(">H", frame, udp + 4)[0]
                        end = udp + ulen if ulen >= 8 else len(frame)
                        return src, dst, sport, dport, bytes(frame[a:end])
        a = frame.find(ARTNET_ID, a + 1)
    return None


def read_exact(f, n):
    buf = b""
    while len(buf) < n:
        chunk = f.read(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


LINKTYPE_PKTAP = (149, 258)


def pktap_process(frame):
    """Apple PKTAP header (xnu struct pktap_header): pid @52, comm[17] @56; effective comm @84.
    Returns the sending process name or None."""
    if len(frame) < 104:
        return None
    hlen = struct.unpack_from("<I", frame, 0)[0]
    if not 100 <= hlen <= len(frame):
        return None
    comm = cstr(frame[56:73]) or cstr(frame[84:101])
    return comm or None


def pcap_records(f):
    """Yield (timestamp, frame, process_name_or_None) from a pcap or pcapng byte stream."""
    gh = read_exact(f, 24)
    if gh is None:
        return
    magic = gh[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    elif magic == b"\x0a\x0d\x0d\x0a":
        yield from pcapng_records(f, gh)
        return
    else:
        raise ValueError(f"unrecognised capture format (magic {magic.hex()})")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    pktap = (struct.unpack_from(e + "I", gh, 20)[0] & 0xFFFF) in LINKTYPE_PKTAP
    while True:
        rh = read_exact(f, 16)
        if rh is None:
            return
        sec, frac, incl, _ = struct.unpack(e + "IIII", rh)
        data = read_exact(f, incl)
        if data is None:
            return
        yield sec + frac / (1e9 if nano else 1e6), data, (pktap_process(data) if pktap else None)


def pcapng_options(block, start, end, e):
    """Yield (code, value) for the options in block[start:end]."""
    i = start
    while i + 4 <= end:
        code, ln = struct.unpack_from(e + "HH", block, i)
        if code == 0:
            return
        yield code, block[i + 4:i + 4 + ln]
        i += 4 + ln + ((4 - ln % 4) % 4)


def pcapng_records(f, first):
    """Yield (timestamp, frame, process) from a pcapng stream. `first` holds the first 24 bytes
    already read. macOS tcpdump writes pcapng on pktap, and records the sending app in Apple's
    Process Information Blocks (type 0x80000001) referenced from each packet's options (0x8001)."""
    e = "<"
    buf = first
    linktypes = []   # per interface in this section
    procs = []       # process names from Process Information Blocks, in order
    while True:
        if len(buf) < 12:
            more = read_exact(f, 12 - len(buf))
            if more is None:
                return
            buf += more
        if buf[:4] == b"\x0a\x0d\x0d\x0a":  # Section Header: byte order at offset 8
            e = "<" if buf[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
            linktypes, procs = [], []
        btype, blen = struct.unpack(e + "II", buf[:8])
        if blen < 12 or blen > 64 * 1024 * 1024:
            raise ValueError(f"corrupt pcapng block (length {blen})")
        if len(buf) < blen:
            more = read_exact(f, blen - len(buf))
            if more is None:
                return
            buf += more
        block, buf = buf[:blen], buf[blen:]
        if btype == 1 and blen >= 20:  # Interface Description
            linktypes.append(struct.unpack_from(e + "H", block, 8)[0])
        elif btype == 0x80000001 and blen >= 16:  # Apple Process Information Block
            name = ""
            for code, val in pcapng_options(block, 12, blen - 4, e):
                if code == 2:
                    name = cstr(val)
            procs.append(name or None)
        elif btype == 6 and blen >= 32:  # Enhanced Packet Block
            ifid, hi, lo, cap = struct.unpack_from(e + "IIII", block, 8)
            frame = block[28:28 + cap]
            proc = None
            opt_start = 28 + cap + ((4 - cap % 4) % 4)
            eproc = None
            for code, val in pcapng_options(block, opt_start, blen - 4, e):
                if code in (0x8001, 0x8003) and len(val) >= 4:
                    idx = struct.unpack_from(e + "I", val)[0]
                    if idx < len(procs):
                        if code == 0x8001:
                            proc = procs[idx]
                        else:
                            eproc = procs[idx]
            proc = proc or eproc
            if proc is None and ifid < len(linktypes) and linktypes[ifid] in LINKTYPE_PKTAP:
                proc = pktap_process(frame)
            yield ((hi << 32) | lo) / 1e6, frame, proc
        elif btype == 3 and blen >= 16:  # Simple Packet Block
            yield time.time(), block[12:blen - 4], None


def run_tcpdump(state, iface):
    cmd = ["tcpdump", "-i", iface, "-U", "-n", "-s", "0", "-w", "-", f"udp port {ARTNET_PORT}"]
    if os.geteuid() != 0:
        cmd = ["sudo"] + cmd
        print("tcpdump needs admin rights to capture. Enter your Mac password if sudo asks.\n", flush=True)
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as e:
        with state.lock:
            state.status, state.error = "error", f"Could not start tcpdump: {e}"
        return

    def stderr_reader():
        for line in proc.stderr:
            msg = line.decode(errors="replace").strip()
            if not msg:
                continue
            print("tcpdump:", msg, flush=True)
            with state.lock:
                if "listening on" in msg:
                    state.status = "capturing"
                    state.event("info", f"Capture started: {msg}")
                else:
                    state.event("warn", f"tcpdump: {msg}")
    threading.Thread(target=stderr_reader, daemon=True).start()

    try:
        for _ts, frame, app in pcap_records(proc.stdout):
            hit = extract_artnet(frame)
            if hit:
                state.handle(*hit, proc=app)
    except ValueError as e:
        with state.lock:
            state.error = str(e)
    code = proc.wait()
    with state.lock:
        state.status = "stopped"
        if code:
            state.error = state.error or (f"tcpdump exited with code {code}. Check the terminal: "
                                          "sudo may have been refused, or the interface name is wrong.")
        state.event("bad", "Capture stopped")


def run_replay(state, path, speed):
    with state.lock:
        state.status = "replaying"
    with open(path, "rb") as f:
        prev = None
        for ts, frame, app in pcap_records(f):
            if prev is not None and speed > 0:
                time.sleep(min(max(ts - prev, 0) / speed, 2))
            prev = ts
            hit = extract_artnet(frame)
            if hit:
                state.handle(*hit, proc=app)
    with state.lock:
        state.status = "replay finished"
        state.event("info", "Replay finished")


# --------------------------------------------------------------------------- demo traffic

def build_dmx(seq, pa, data):
    return (ARTNET_ID + struct.pack("<H", 0x5000) + struct.pack(">H", 14)
            + struct.pack(">BBBBH", seq, 0, pa & 0xFF, (pa >> 8) & 0x7F, len(data)) + bytes(data))


def build_poll():
    return ARTNET_ID + struct.pack("<H", 0x2000) + struct.pack(">H", 14) + bytes([0x06, 0x00])


def build_reply(ip, short, long_, net, sub, outs):
    p = bytearray(239)
    p[0:8] = ARTNET_ID
    struct.pack_into("<H", p, 8, 0x2100)
    p[10:14] = bytes(int(x) for x in ip.split("."))
    struct.pack_into("<H", p, 14, ARTNET_PORT)
    p[18], p[19] = net, sub
    p[26:26 + len(short)] = short.encode()
    p[44:44 + len(long_)] = long_.encode()
    rep = b"#0001 [0042] Power On Tests successful"
    p[108:108 + len(rep)] = rep
    struct.pack_into(">H", p, 172, len(outs))
    for i, u in enumerate(outs):
        p[174 + i] = 0x80  # output port, DMX512
        p[190 + i] = u
    return bytes(p)


def run_demo(state):
    """Simulated QLab -> Capture session: discovery, then two universes, a hiccup and a pause."""
    with state.lock:
        state.status = "demo"
        state.event("info", "Demo mode: simulated traffic, not a real capture")
    qlab, capture = "10.0.1.10", "10.0.1.20"
    t0 = time.time()
    seqs = {0: 0, 1: 0}
    last_poll = -10
    replied = False
    while True:
        el = time.time() - t0
        if el - last_poll >= 2.5:
            state.handle(qlab, "10.255.255.255", ARTNET_PORT, ARTNET_PORT, build_poll(), proc="QLab")
            last_poll = el
            replied = False
        if not replied and el - last_poll > 0.05 and el > 1.2:
            state.handle(capture, qlab, ARTNET_PORT, ARTNET_PORT,
                         build_reply(capture, "Capture", "Capture 2026 Visualiser", 0, 0, [0, 1]), proc="Capture")
            replied = True
        cycle = el % 45
        if el > 3 and not (28 < cycle < 34):  # a pause to show the stream going idle and resuming
            for pa in (0, 1):
                seqs[pa] = seqs[pa] % 255 + 1
                if random.random() < 0.0008:
                    seqs[pa] = seqs[pa] % 255 + 1  # simulated lost packet
                lvl = int((1 + __import__("math").sin(el * (0.6 + pa))) * 127.5)
                data = bytearray(512)
                for ch in range(0, 48 if pa == 0 else 24):
                    data[ch] = max(0, min(255, lvl - ch * 4)) if ch % 2 == 0 else (lvl * 7 + ch * 9) % 256
                data[100 + pa] = 255
                state.handle(qlab, capture, ARTNET_PORT, ARTNET_PORT, build_dmx(seqs[pa], pa, data), proc="QLab")
        time.sleep(1 / 40)


# --------------------------------------------------------------------------- web

class Handler(BaseHTTPRequestHandler):
    state = None

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/?"):
            body = PAGE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            try:
                while True:
                    data = json.dumps(self.state.snapshot(), separators=(",", ":"))
                    self.wfile.write(f"data: {data}\n\n".encode())
                    self.wfile.flush()
                    time.sleep(0.25)
            except (BrokenPipeError, ConnectionResetError):
                pass
        else:
            self.send_error(404)


def main():
    ap = argparse.ArgumentParser(description="Passive Art-Net monitor with a live web dashboard.")
    ap.add_argument("--iface", default="pktap,all",
                    help="capture interface: pktap,all (default, every interface incl. loopback), en0, lo0 ...")
    ap.add_argument("--port", type=int, default=8642, help="dashboard port (default 8642)")
    ap.add_argument("--idle", type=float, default=4.0,
                    help="seconds without packets before a stream is marked quiet (default 4)")
    ap.add_argument("--demo", action="store_true", help="simulated traffic, no capture")
    ap.add_argument("--replay", metavar="PCAP", help="replay a pcap file instead of capturing")
    ap.add_argument("--speed", type=float, default=1.0, help="replay speed multiplier (0 = as fast as possible)")
    args = ap.parse_args()

    if args.demo:
        state = State(args.idle, "demo", "simulated QLab -> Capture")
        target = (run_demo, (state,))
    elif args.replay:
        state = State(args.idle, "replay", args.replay)
        target = (run_replay, (state, args.replay, args.speed))
    else:
        state = State(args.idle, "capture", f"tcpdump -i {args.iface}")
        target = (run_tcpdump, (state, args.iface))

    Handler.state = state
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.daemon_threads = True
    url = f"http://127.0.0.1:{args.port}/"
    print(f"Art-Net Monitor dashboard: {url}", flush=True)

    def ticker():
        n = 0
        while True:
            time.sleep(0.25)
            state.tick()
            n += 1
            if n % 4 == 0:
                state.second()
    threading.Thread(target=ticker, daemon=True).start()
    threading.Thread(target=target[0], args=target[1], daemon=True).start()
    if not args.demo and not args.replay:
        time.sleep(0.2)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


# --------------------------------------------------------------------------- page

PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Art-Net Monitor</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#0e1116;--panel:#161b22;--line:#262d36;--text:#d6dde6;--dim:#7d8896;--good:#3fb950;
--warn:#d29922;--bad:#f85149;--info:#58a6ff;--accent:#58a6ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:13px/1.4 -apple-system,BlinkMacSystemFont,"SF Pro Text",Segoe UI,sans-serif}
header{display:flex;align-items:center;gap:18px;padding:10px 16px;border-bottom:1px solid var(--line);
background:var(--panel);position:sticky;top:0;z-index:2}
h1{font-size:15px;margin:0;font-weight:600}h2{font-size:12px;margin:0 0 8px;color:var(--dim);
text-transform:uppercase;letter-spacing:.06em;font-weight:600}
.pill{padding:2px 8px;border-radius:10px;font-size:12px;border:1px solid var(--line)}
.stat{display:flex;flex-direction:column}.stat b{font-size:16px;font-variant-numeric:tabular-nums}
.stat span{font-size:11px;color:var(--dim)}
main{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(0,1fr);gap:12px;padding:12px}
section{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px;min-width:0}
.full{grid-column:1/-1}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;vertical-align:middle}
.g{background:var(--good);box-shadow:0 0 6px var(--good)}.w{background:var(--warn)}.r{background:var(--bad)}.d{background:#444c56}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:5px 6px;border-bottom:1px solid var(--line);
white-space:nowrap}th{color:var(--dim);font-weight:500;font-size:11px}td.n{text-align:right;font-variant-numeric:tabular-nums}
tbody tr{cursor:pointer}tbody tr.sel{background:#1f2a37}tbody tr:hover{background:#1b222c}
.devs{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:8px}
.dev{border:1px solid var(--line);border-radius:6px;padding:8px}
.dev .ip{font-weight:600}.tag{font-size:10px;padding:1px 6px;border-radius:8px;margin-left:4px;
background:#21262d;color:var(--dim)}.tag.ctl{color:#d2a8ff}.tag.node{color:#7ee787}
.link{display:flex;align-items:center;gap:10px;padding:8px;border:1px solid var(--line);border-radius:6px;margin-bottom:8px}
.ends{min-width:0;flex:1}.ends div{overflow:hidden;text-overflow:ellipsis}
.steps{display:flex;gap:4px}.step{padding:4px 8px;border-radius:4px;font-size:11px;background:#21262d;color:var(--dim)}
.step.ok{background:rgba(63,185,80,.15);color:var(--good)}.step.live{background:var(--good);color:#04260f;font-weight:600}
.step.idle{background:rgba(210,153,34,.15);color:var(--warn)}
#log{max-height:260px;overflow:auto}.ev{display:flex;gap:10px;padding:3px 0;border-bottom:1px solid #1d232b}
.ev time{color:var(--dim);flex:none}.ev.good .m{color:var(--good)}.ev.warn .m{color:var(--warn)}
.ev.bad .m{color:var(--bad)}
#grid{display:grid;grid-template-columns:repeat(32,1fr);gap:2px;max-width:1000px}
.c{aspect-ratio:1;border-radius:2px;font-size:9px;display:flex;align-items:center;justify-content:center;
color:#0008;position:relative}.c:hover::after{content:attr(data-t);position:absolute;bottom:110%;left:50%;
transform:translateX(-50%);background:#000;color:#fff;padding:2px 6px;border-radius:4px;white-space:nowrap;z-index:3;font-size:11px}
canvas{width:100%;height:70px;display:block}
.empty{color:var(--dim);padding:10px 0}
.err{background:rgba(248,81,73,.12);border:1px solid var(--bad);color:#ffb3ad;padding:8px 12px;margin:12px 12px 0;border-radius:6px;display:none}
#pk{max-height:260px;overflow:auto}
@media(max-width:900px){main{grid-template-columns:1fr}}
</style></head><body>
<header>
 <h1>Art-Net Monitor</h1><span id="status" class="pill">connecting…</span>
 <span id="src" class="mono" style="color:var(--dim)"></span><div style="flex:1"></div>
 <div class="stat"><b id="pps">0</b><span>packets/s</span></div>
 <div class="stat"><b id="tot">0</b><span>total</span></div>
 <div class="stat"><b id="dmxs">0</b><span>live universes</span></div>
 <div class="stat"><b id="up">0s</b><span>uptime</span></div>
</header>
<div id="err" class="err"></div>
<main>
 <section><h2>Connections (sender → receiver)</h2><div id="links"></div></section>
 <section><h2>Packets per second, last 2 minutes</h2><canvas id="chart"></canvas>
  <div id="ops" class="mono" style="color:var(--dim);margin-top:8px"></div></section>
 <section class="full"><h2>Devices</h2><div id="devs" class="devs"></div></section>
 <section class="full"><h2>DMX streams</h2><table><thead><tr><th></th><th>Universe</th><th>Port-addr</th>
  <th>From</th><th>To</th><th class="n">Pkts/s</th><th class="n">Total</th><th class="n">Seq</th>
  <th class="n">Lost</th><th class="n">Ch</th><th class="n">Last</th></tr></thead><tbody id="streams"></tbody></table></section>
 <section class="full"><h2 id="dmxh">DMX levels</h2><div id="grid"></div></section>
 <section><h2>Event log</h2><div id="log" class="mono"></div></section>
 <section><h2>Recent packets</h2><div id="pk"><table class="mono"><thead><tr><th>Time</th><th>App</th><th>Op</th><th>From</th>
  <th>To</th><th>Info</th></tr></thead><tbody id="pkb"></tbody></table></div></section>
</main>
<script>
const $=id=>document.getElementById(id);let sel=null,last=null;
const esc=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const tm=t=>new Date(t*1000).toLocaleTimeString([], {hour12:false})+"."+String(Math.floor(t*1000)%1000).padStart(3,"0");
const ago=a=>a<1?"now":a<60?a.toFixed(1)+"s":a<3600?Math.floor(a/60)+"m":Math.floor(a/3600)+"h";
const dur=s=>s<60?Math.floor(s)+"s":s<3600?Math.floor(s/60)+"m "+Math.floor(s%60)+"s":Math.floor(s/3600)+"h "+Math.floor(s%3600/60)+"m";
for(let i=0;i<512;i++){const c=document.createElement("div");c.className="c";$("grid").appendChild(c)}
const cells=[...$("grid").children];
function render(s){
 last=s;
 const st=$("status");st.textContent=s.status;
 st.style.color=s.error?"var(--bad)":/captur|demo|replay/.test(s.status)?"var(--good)":"var(--warn)";
 $("src").textContent=s.source;$("pps").textContent=s.pps;$("tot").textContent=s.total.toLocaleString();
 $("up").textContent=dur(s.uptime);$("dmxs").textContent=s.streams.filter(x=>x.active).length;
 $("err").style.display=s.error?"block":"none";$("err").textContent=s.error||"";
 // links
 $("links").innerHTML=s.links.length?s.links.map(l=>{
  const dmx=l.universes.length?(l.active?`<span class="step live">DMX ${l.pps}/s</span>`:`<span class="step idle">DMX idle</span>`):`<span class="step">DMX</span>`;
  return `<div class="link"><span class="dot ${l.active?"g":l.universes.length?"w":"d"}"></span><div class="ends">
   <div><b>${esc(l.src_label)}</b> → <b>${esc(l.dst_label)}</b>${l.broadcast?' <span class="tag">broadcast</span>':""}</div>
   <div style="color:var(--dim);font-size:11px">${l.universes.length?"universes "+esc(l.universes.join(", ")):"discovered, no DMX yet"}</div></div>
   <div class="steps"><span class="step ${l.poll?"ok":""}" title="Sender is polling for nodes${l.poll_age!=null?" (last "+ago(l.poll_age)+" ago)":""}">Poll</span>
   <span class="step ${l.reply?"ok":""}" title="Receiver answered with ArtPollReply">Reply</span>${dmx}</div></div>`}).join("")
  :'<div class="empty">Waiting for Art-Net traffic on UDP 6454… Start QLab output (or fire a light cue).</div>';
 // devices
 $("devs").innerHTML=s.devices.length?s.devices.map(d=>`<div class="dev"><div><span class="dot ${d.silent?"r":d.age<2?"g":"w"}"></span>
  ${d.proc?`<b>${esc(d.proc)}</b> <span class="mono" style="color:var(--dim)">@ ${esc(d.ip)}</span>`:`<span class="ip mono">${esc(d.ip)}</span>`}
  ${d.roles.map(r=>`<span class="tag ${r=="node"?"node":"ctl"}">${{controller:"sends DMX",poller:"polls",node:"node"}[r]||r}</span>`).join("")}</div>
  ${d.short?`<div>replies as <b>${esc(d.short)}</b> <span style="color:var(--dim)">${esc(d.long)}</span></div>`:""}
  ${d.outs.length?`<div style="color:var(--dim)">outputs: ${esc(d.outs.join(", "))}</div>`:""}
  <div style="color:var(--dim);font-size:11px">${Object.entries(d.ops).map(([k,v])=>esc(k)+" "+v.toLocaleString()).join(" · ")}</div>
  <div style="color:var(--dim);font-size:11px">last packet ${d.age<1?"just now":ago(d.age)+" ago"}</div></div>`).join("")
  :'<div class="empty">No devices yet.</div>';
 // streams
 if(!sel&&s.streams.length)sel=s.streams[0].id;
 $("streams").innerHTML=s.streams.length?s.streams.map(x=>`<tr data-id="${esc(x.id)}" class="${x.id==sel?"sel":""}">
  <td><span class="dot ${x.active?"g":"w"}"></span></td><td class="mono">${x.uni}</td><td class="mono">${x.pa}</td>
  <td class="mono">${esc(x.src_label)}</td><td class="mono">${esc(x.dst_label)}${x.broadcast?' <span class="tag">bcast</span>':""}</td>
  <td class="n">${x.pps}</td><td class="n">${x.count.toLocaleString()}</td><td class="n">${x.seq??"–"}</td>
  <td class="n" style="color:${x.gaps?"var(--warn)":"inherit"}">${x.gaps}</td><td class="n">${x.len}</td><td class="n">${ago(x.age)}</td></tr>`).join("")
  :'<tr><td colspan="11" class="empty">No ArtDmx yet.</td></tr>';
 // dmx grid
 const cur=s.streams.find(x=>x.id==sel);
 $("dmxh").textContent=cur?`DMX levels: universe ${cur.uni} (port-address ${cur.pa}) from ${cur.src_label}`:"DMX levels";
 for(let i=0;i<512;i++){const v=cur?parseInt(cur.dmx.substr(i*2,2),16):0,c=cells[i];
  c.style.background=v?`hsl(205,80%,${12+v/255*58}%)`:"#1b2129";c.textContent=v?v:"";c.style.color=v>140?"#000a":"#fffa";
  c.dataset.t=`ch ${i+1}: ${v} (${Math.round(v/2.55)}%)`;c.style.opacity=cur&&i>=cur.len?.35:1}
 // log
 const lg=$("log"),stick=lg.scrollTop+lg.clientHeight>=lg.scrollHeight-4;
 lg.innerHTML=s.events.map(e=>`<div class="ev ${e.level}"><time>${tm(e.t)}</time><span class="m">${esc(e.msg)}</span></div>`).join("");
 if(stick)lg.scrollTop=lg.scrollHeight;
 $("pkb").innerHTML=s.packets.slice().reverse().map(p=>`<tr><td>${tm(p.t)}</td><td>${esc(p.app||"–")}</td><td>${esc(p.op)}</td><td>${esc(p.src)}</td><td>${esc(p.dst)}</td><td>${esc(p.info)}</td></tr>`).join("");
 $("ops").textContent=Object.entries(s.ops).map(([k,v])=>`${k}: ${v.toLocaleString()}`).join("   ");
 chart(s.history);
}
function chart(h){const c=$("chart"),r=devicePixelRatio||1,w=c.clientWidth,ht=c.clientHeight;
 c.width=w*r;c.height=ht*r;const g=c.getContext("2d");g.scale(r,r);const mx=Math.max(10,...h);
 g.strokeStyle="#262d36";g.beginPath();g.moveTo(0,ht-.5);g.lineTo(w,ht-.5);g.stroke();
 g.fillStyle="#7d8896";g.font="10px -apple-system";g.fillText(mx+"/s",4,10);
 g.beginPath();h.forEach((v,i)=>{const x=i/(h.length-1)*w,y=ht-2-v/mx*(ht-14);i?g.lineTo(x,y):g.moveTo(x,y)});
 g.strokeStyle="#58a6ff";g.lineWidth=1.5;g.stroke();g.lineTo(w,ht);g.lineTo(0,ht);g.closePath();
 g.fillStyle="rgba(88,166,255,.12)";g.fill()}
$("streams").addEventListener("click",e=>{const tr=e.target.closest("tr[data-id]");if(tr){sel=tr.dataset.id;last&&render(last)}});
function connect(){const es=new EventSource("/events");es.onmessage=e=>render(JSON.parse(e.data));
 es.onerror=()=>{$("status").textContent="monitor not running";$("status").style.color="var(--bad)";es.close();setTimeout(connect,2000)}}
connect();
</script></body></html>"""

if __name__ == "__main__":
    main()
