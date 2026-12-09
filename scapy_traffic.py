#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TP2 -- Chapter 4 traffic generator (scapy)
===========================================

Reproduces the arrival process of the Chapter 4 (page 23) example:

    calm --> BURST --> calm --> BURST --> calm ...
             (burst 1)          (burst 2)

    every "example second" = 5 cycles of (200 packets / 20 ms  +  180 packets / 180 ms)
                            = 1,000 burst packets + 900 calm packets
                            = 1,900 packets, average 1,900 pkt/s

Each packet carries the 17-byte header understood by nids_mmpp.py:
    magic 'MM' | seq (u32) | burst_id (u16) | phase (u8) | timestamp (u64)

Time scaling
------------
scapy's capture path cannot follow 10,000 pkt/s in real time on Windows
(~0.2 ms/packet).  --time-scale S multiplies every interval by S; all rates are
divided by S and the buffer-loss result is unchanged (see nids_mmpp.py).

Transports
----------
  socket : scapy builds the packet, the payload is sent through a kernel UDP
           socket.  Fast (~70 kpps) and reliable on loopback.  DEFAULT.
  scapy  : genuine scapy send() over a raw L3 socket (needs Administrator).
           Limited to ~2,000 pkt/s, so use --time-scale 10 or more.
  l2     : scapy Ethernet frame injection (needs --iface); for a real NIC and a
           second machine, not for loopback.

Usage
-----
    python scapy_traffic.py --dry-run                    # check the schedule
    python scapy_traffic.py --seconds 3 --time-scale 5   # 15 s of real time
    python scapy_traffic.py --seconds 3 --transport scapy --time-scale 10
"""

import argparse
import csv
import struct
import sys
import time

HEADER = struct.Struct("<2sIHBQ")     # magic, seq, burst_id, phase, ts_ns
MARKER = struct.Struct("<2sI")        # magic 'MS'/'ME', total
HEADER_LEN = HEADER.size
PAYLOAD_LEN = 64
PAD = b"\x00" * (PAYLOAD_LEN - HEADER_LEN)

PHASE_CALM = 0
PHASE_BURST = 1

# Example defaults (Chapter 4, page 23)
DEF_BURSTS_PER_SEC = 5
DEF_BURST_PKTS = 200
DEF_BURST_MS = 20.0
DEF_CALM_RATE = 1000.0


def wait_until(deadline):
    """Block until an absolute time.perf_counter() deadline (never early)."""
    d = deadline - time.perf_counter()
    if d > 0.0015:
        time.sleep(d - 0.001)
    while time.perf_counter() < deadline:
        pass


def payload_for(seq, bid, phase):
    return HEADER.pack(b"MM", seq & 0xFFFFFFFF, bid & 0xFFFF, phase, 0) + PAD


def marker(magic, total):
    return MARKER.pack(magic, total) + b"\x00" * (PAYLOAD_LEN - MARKER.size)


class SocketTransport:
    """scapy builds the bytes, the kernel UDP socket carries them (default)."""

    name = "socket"

    def __init__(self, dst, port):
        import socket
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
        self.addr = (dst, port)
        self.dst = dst

    def send(self, payload, seq, bid, phase):
        self.sock.sendto(payload, self.addr)

    def close(self):
        self.sock.close()


class ScapyTransport:
    """Genuine scapy send() through a raw L3 socket."""

    name = "scapy"

    def __init__(self, dst, port, iface=None):
        from scapy.all import conf, send
        self._send = send
        self.sock = conf.L3socket(iface=iface) if iface else conf.L3socket()
        self.dst = dst
        self.port = port
        self.sp = 40000

    def send(self, payload, seq, bid, phase):
        from scapy.all import IP, UDP, Raw
        pkt = IP(dst=self.dst) / UDP(sport=self.sp, dport=self.port) / Raw(payload)
        self._send(pkt, socket=self.sock, verbose=0)

    def close(self):
        self.sock.close()


class L2Transport:
    """scapy Ethernet injection: for a real NIC / second machine."""

    name = "l2"

    def __init__(self, dst, port, iface, dst_mac="ff:ff:ff:ff:ff:ff"):
        from scapy.all import conf
        self.sock = conf.L2socket(iface=iface)
        self.dst = dst
        self.port = port
        self.dst_mac = dst_mac
        self.sp = 40000

    def send(self, payload, seq, bid, phase):
        from scapy.all import Ether, IP, UDP, Raw
        frame = (Ether(dst=self.dst_mac)
                 / IP(dst=self.dst) / UDP(sport=self.sp, dport=self.port)
                 / Raw(payload))
        self.sock.send(bytes(frame))

    def close(self):
        self.sock.close()


def build_schedule(args):
    """Return (cycles, cycle_s, burst_s, calm_pkts, burst_spacing_s, calm_spacing_s)
    in *example* time (before the time scale)."""
    cycle_s = 1.0 / args.bursts_per_sec
    burst_s = args.burst_ms / 1000.0
    if burst_s >= cycle_s:
        raise SystemExit("--burst-ms must be smaller than one cycle (%.1f ms)" % (1000 * cycle_s))
    calm_s = cycle_s - burst_s
    calm_pkts = int(round(args.calm_rate * calm_s))
    burst_spacing = burst_s / args.burst_packets
    calm_spacing = calm_s / calm_pkts if calm_pkts else 0.0
    return cycle_s, burst_s, calm_pkts, burst_spacing, calm_spacing


def print_plan(args, sched):
    cycle_s, burst_s, calm_pkts, bsp, csp = sched
    per_cycle = args.burst_packets + calm_pkts
    per_second = per_cycle * args.bursts_per_sec
    S = args.time_scale
    print("Arrival plan (Chapter 4, page 23)")
    print("  cycle              : %.0f ms burst + %.0f ms calm = %.0f ms"
          % (burst_s * 1e3, (cycle_s - burst_s) * 1e3, cycle_s * 1e3))
    print("  burst              : %d packets over %.1f ms -> %.0f pkt/s"
          % (args.burst_packets, args.burst_ms, args.burst_packets / burst_s))
    print("  calm               : %d packets over %.1f ms -> %.0f pkt/s"
          % (calm_pkts, (cycle_s - burst_s) * 1e3,
             calm_pkts / (cycle_s - burst_s) if cycle_s > burst_s else 0))
    print("  per example second : %d bursts x %d + %d calm = %d packets (%.0f pkt/s)"
          % (args.bursts_per_sec, args.burst_packets, args.calm_rate * (cycle_s - burst_s) * args.bursts_per_sec,
             per_second, per_second))
    print("  expected by model  : 50 drops/burst, 250/1900 = 13.16 % overall loss")
    print()
    print("Time scale x%g -> real time:" % S)
    print("  burst spacing      : %.3f ms (%.0f pkt/s)" % (bsp * S * 1e3, 1 / (bsp * S)))
    print("  calm spacing       : %.3f ms (%.0f pkt/s)" % (csp * S * 1e3, 1 / (csp * S)))
    print("  run duration       : %.1f s for %d example-seconds"
          % (args.seconds * S, args.seconds))
    print("  transport          : %s%s"
          % (args.transport, " (needs Administrator)" if args.transport in ("scapy", "l2") else ""))
    print()


def make_transport(args):
    if args.transport == "socket":
        return SocketTransport(args.dst, args.port)
    if args.transport == "scapy":
        return ScapyTransport(args.dst, args.port, None if args.iface in (None, "auto") else args.iface)
    if args.transport == "l2":
        if not args.iface or args.iface == "auto":
            raise SystemExit("--transport l2 requires --iface <interface>")
        return L2Transport(args.dst, args.port, args.iface, args.dst_mac)
    raise SystemExit("unknown transport %r" % args.transport)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Chapter 4 bursty traffic generator (scapy).")
    ap.add_argument("--dst", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9999)
    ap.add_argument("--seconds", type=int, default=3,
                    help="number of example-seconds to generate (default 3)")
    ap.add_argument("--time-scale", type=float, default=5.0,
                    help="slow-motion factor, must match nids_mmpp.py (default 5)")
    ap.add_argument("--transport", choices=("socket", "scapy", "l2"), default="socket")
    ap.add_argument("--iface", default=None, help="interface for scapy/l2 transports")
    ap.add_argument("--dst-mac", default="ff:ff:ff:ff:ff:ff", help="destination MAC for l2")
    ap.add_argument("--bursts-per-sec", type=int, default=DEF_BURSTS_PER_SEC)
    ap.add_argument("--burst-packets", type=int, default=DEF_BURST_PKTS)
    ap.add_argument("--burst-ms", type=float, default=DEF_BURST_MS)
    ap.add_argument("--calm-rate", type=float, default=DEF_CALM_RATE)
    ap.add_argument("--csv", default=None, help="write every send timestamp to CSV")
    ap.add_argument("--dry-run", action="store_true", help="print the schedule, send nothing")
    args = ap.parse_args(argv)

    sched = build_schedule(args)
    print_plan(args, sched)

    cycle_s, burst_s, calm_pkts, bsp, csp = sched
    S = max(args.time_scale, 0.001)
    per_second = (args.burst_packets + calm_pkts) * args.bursts_per_sec
    total_expected = per_second * args.seconds

    if args.dry_run:
        print("dry-run: %d packets would be sent (%.1f s of real time)."
              % (total_expected, args.seconds * S))
        return 0

    tx = make_transport(args)
    rows = []
    seq = 0
    start = time.perf_counter() + 0.25          # small lead-in
    print("sending... (Ctrl+C to stop early)")
    try:
        tx.send(marker(b"MS", total_expected), 0, 0, 0)   # 'start' marker

        for c in range(args.seconds):
            cycle_t0 = start + c * S
            seg_start = 0.0
            for b in range(args.bursts_per_sec):
                bid = (c * args.bursts_per_sec + b) % 65536
                burst_t0 = cycle_t0 + (b * cycle_s) * S

                # ---- burst: 200 packets spread over 20 ms --------------------
                for k in range(args.burst_packets):
                    t = burst_t0 + k * bsp * S
                    wait_until(t)
                    pl = payload_for(seq, bid, PHASE_BURST)
                    tx.send(pl, seq, bid, PHASE_BURST)
                    if args.csv:
                        rows.append((time.perf_counter() - start, seq, bid, "burst"))
                    seq += 1

                # ---- calm: 180 packets spread over 180 ms --------------------
                calm_t0 = burst_t0 + burst_s * S
                for k in range(calm_pkts):
                    t = calm_t0 + k * csp * S
                    wait_until(t)
                    pl = payload_for(seq, bid, PHASE_CALM)
                    tx.send(pl, seq, bid, PHASE_CALM)
                    if args.csv:
                        rows.append((time.perf_counter() - start, seq, bid, "calm"))
                    seq += 1

            print("  example-second %d/%d done: %d packets (wall %.1f s)"
                  % (c + 1, args.seconds, seq, time.perf_counter() - start))

        tx.send(marker(b"ME", seq), seq, 0, 0)              # 'end' marker
        wall = time.perf_counter() - start
    except KeyboardInterrupt:
        wall = time.perf_counter() - start
        print("\ninterrupted")
        tx.send(marker(b"ME", seq), seq, 0, 0)
    finally:
        tx.close()

    print()
    print("sent %d packets in %.2f s (%.0f pkt/s)"
          % (seq, wall, seq / wall if wall else 0))
    print("  burst packets : %d   (expected %d)"
          % (args.burst_packets * args.bursts_per_sec * args.seconds,
             args.burst_packets * args.bursts_per_sec * args.seconds))
    print("  calm packets  : %d" % (calm_pkts * args.bursts_per_sec * args.seconds))
    print("  example rate  : %.0f pkt/s (scaled 1/%.0f)" % (per_second, S))
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["t_rel_s", "seq", "burst_id", "phase"])
            w.writerows(rows)
        print("  timestamps    : %s (%d rows)" % (args.csv, len(rows)))
    print()
    print("Now read the summary printed by nids_mmpp.py: it should report")
    print("  ~50 drops per burst and ~13.16 % total loss.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
