#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TP2 -- Multi-Layered NIDS + Chapter 4 performance model (MMPP arrivals, finite buffer)
=======================================================================================

This script implements the IDS-side of the Chapter 4 (page 23) worked example:

    calm --> BURST --> calm --> BURST --> calm ...
             (burst 1)          (burst 2)

    5 bursts of 200 packets over 20 ms  (equivalent to 10,000 packets/s)
    + calm traffic at 1,000 packets/s
    = 1,900 packets per one-second period
    buffer K = 100 packets, service rate mu = 2,500 packets/s

    expected: buffer fills after 100 / 7.5 ~= 13.3 ms
              50 served + 100 buffered = 150 accepted, 50 dropped per burst
              250 drops / 1,900 packets = 13.16 % overall loss

Architecture
------------
    scapy sniff (ingress)
          |
          v
    PortScan-free, O(1) tagged-header decode
          |
          v
    BoundedQueue(capacity = K)  --(full)-->  drop counter
          |
          v
    ServiceEngine thread  -- one packet every 1/mu s (absolute-deadline token bucket)
          |
          v
    Inspector (lightweight: port counters, flow set, payload signature scan)

Two arrival sources
-------------------
  --source udp        real packets captured with scapy.sniff() on a local interface
                      (use scapy_traffic.py as the sender)
  --source synthetic  the same queue/service path fed by an internal generator, no
                      network at all.  Deterministic reference: must give 13.16 %.

Time scaling
------------
scapy's capture path on Windows costs roughly 0.2 ms per packet, i.e. it saturates
around 4-5 kpps, far below the 10 kpps burst rate of the example.  Therefore all
rates can be divided by --time-scale S:

    burst : 200 packets over 20*S ms      (10,000/S pkt/s)
    calm  : 1,000/S pkt/s
    mu    : 2,500/S pkt/s

Every interval of the model is multiplied by S, so every dimensionless ratio
(fill time / burst duration, rho, K) is unchanged and the loss fraction is
*identical*.  The summary prints both the real and the "example" values.

Usage
-----
    # 1) pure model, no network -- reference result (13.16 %)
    python nids_mmpp.py --source synthetic --duration 5

    # 2) real scapy traffic (second terminal, same --time-scale)
    python nids_mmpp.py --source udp --time-scale 5 --duration 15
    python scapy_traffic.py --time-scale 5 --seconds 3

    # 3) reproduce the page-24 table (offline discrete-event simulation)
    python nids_mmpp.py --self-test

Requires: scapy + Npcap (Administrator) for --source udp only.
"""

import argparse
import csv
import logging
import random
import socket
import struct
import sys
import threading
import time
from collections import OrderedDict, deque

try:
    from scapy.all import UDP, Raw, conf, sniff
except ImportError:  # synthetic / self-test still work without scapy
    conf = sniff = None

# ---------------------------------------------------------------------------
# 0. PROTOCOL BETWEEN THE SENDER AND THIS IDS
# ---------------------------------------------------------------------------
# Data packet payload (64 bytes total, header + zero padding):
#   magic 'MM' (2) | seq (u32) | burst_id (u16) | phase (u8) | send_ts_ns (u64)
HEADER = struct.Struct("<2sIHBQ")
HEADER_LEN = HEADER.size          # 17
PAYLOAD_LEN = 64

# Control markers sent before/after a traffic run:
#   'MS' + total_expected (u32)      start
#   'ME' + total_sent     (u32)      end  -> lets the IDS compute sniffer-level loss
MARKER = struct.Struct("<2sI")

PHASE_CALM = 0
PHASE_BURST = 1

# Model constants from the chapter (page 23)
MODEL_K = 100
MODEL_MU = 2500.0
MODEL_LAMBDA_CALM = 1000.0
MODEL_LAMBDA_BURST = 10000.0
MODEL_BURST_MS = 20.0
MODEL_BURST_PKTS = 200
MODEL_BURSTS_PER_S = 5

# This one is needed below: the reference result of the example
REFERENCE_LOSS = 100.0 * 250.0 / 1900.0          # 13.157894... %


# ---------------------------------------------------------------------------
# 1. QUEUE (the K-packet buffer)
# ---------------------------------------------------------------------------
class BoundedQueue:
    """Finite buffer of K *waiting* packets (the packet in service is not counted,
    which is the reading that gives '50 served + 100 buffered = 150 accepted')."""

    def __init__(self, capacity):
        self.capacity = capacity
        self._q = deque()
        self._lock = threading.Lock()
        self.dropped = 0
        self.enqueued = 0
        self.peak = 0

    def put(self, item):
        """Returns (accepted, length_after, became_full)."""
        with self._lock:
            if len(self._q) >= self.capacity:
                self.dropped += 1
                return False, len(self._q), False
            self._q.append(item)
            self.enqueued += 1
            n = len(self._q)
            if n > self.peak:
                self.peak = n
            return True, n, n == self.capacity

    def get_nowait(self):
        with self._lock:
            return self._q.popleft() if self._q else None

    def empty(self):
        with self._lock:
            return not self._q

    def __len__(self):
        with self._lock:
            return len(self._q)


# ---------------------------------------------------------------------------
# 2. LIGHTWEIGHT INSPECTOR (what the service time is "spent" on)
# ---------------------------------------------------------------------------
class Inspector:
    """Deliberately O(1) per packet: a few counters, a capped flow set and a cheap
    payload signature test.  Keeps CPU out of the measurement so that the service
    rate is imposed by the token bucket, not by Python."""

    MAX_FLOWS = 4096

    def __init__(self):
        self.port_counts = {}
        self.flows = set()
        self.bytes = 0
        self.payloads = 0
        self.signature_hits = 0

    def inspect(self, item):
        # item = (burst_id, phase, seq, recv_ns, wire_len, dst_port, payload)
        dst_port = item[5]
        payload = item[6]
        self.bytes += item[4]
        self.payloads += 1
        self.port_counts[dst_port] = self.port_counts.get(dst_port, 0) + 1
        if len(self.port_counts) > 4096:
            self.port_counts.clear()
        if len(self.flows) < self.MAX_FLOWS:
            self.flows.add((dst_port, item[2] & 0x3FF))
        # very cheap signature probe (payload is 64 bytes, so this is ~1 us)
        if b"SELECT" in payload or b"<script" in payload:
            self.signature_hits += 1


# ---------------------------------------------------------------------------
# 3. PER-BURST / PER-PHASE STATISTICS
# ---------------------------------------------------------------------------
class BurstStat:
    __slots__ = ("bid", "brecv", "bacc", "bdrop", "crecv", "cacc", "cdrop",
                 "t0", "t_full", "qmax", "dmax_ns")

    def __init__(self, bid, t0):
        self.bid = bid
        self.brecv = self.bacc = self.bdrop = 0
        self.crecv = self.cacc = self.cdrop = 0
        self.t0 = t0
        self.t_full = None
        self.qmax = 0
        self.dmax_ns = 0

    @property
    def recv(self):
        return self.brecv + self.crecv

    @property
    def acc(self):
        return self.bacc + self.cacc

    @property
    def drop(self):
        return self.bdrop + self.cdrop

    def fill_ms(self):
        if self.t_full is None:
            return None
        return (self.t_full - self.t0) / 1e6


class Stats:
    def __init__(self, quiet=False):
        self.quiet = quiet
        self.lock = threading.RLock()
        self.received = 0
        self.accepted = 0
        self.dropped = 0
        self.current = None
        self.by_bid = OrderedDict()
        self.bursts = []
        self.first_ns = None
        self.last_ns = None
        self.delay_sum_ns = 0
        self.served = 0
        self.delay_max_ns = 0

    # -- called from the sniff thread / generator ---------------------------
    def arrival(self, bid, phase, accepted, recv_ns, qlen, became_full):
        with self.lock:
            b = self.by_bid.get(bid)
            if b is None:
                if self.current is not None:
                    self._flush_locked(self.current)
                b = BurstStat(bid, recv_ns)
                self.by_bid[bid] = b
                self.bursts.append(b)
                self.current = b
                while len(self.by_bid) > 4096:      # bound memory on long runs
                    self.by_bid.popitem(last=False)
            if self.first_ns is None:
                self.first_ns = recv_ns
            self.last_ns = recv_ns
            self.received += 1
            if accepted:
                self.accepted += 1
            else:
                self.dropped += 1
            if qlen > b.qmax:
                b.qmax = qlen
            if became_full and b.t_full is None:
                b.t_full = recv_ns
            if phase == PHASE_BURST:
                b.brecv += 1
                b.bacc += 1 if accepted else 0
                b.bdrop += 0 if accepted else 1
            else:
                b.crecv += 1
                b.cacc += 1 if accepted else 0
                b.cdrop += 0 if accepted else 1

    # -- called from the service thread -------------------------------------
    def service(self, bid, delay_ns):
        with self.lock:
            self.served += 1
            self.delay_sum_ns += delay_ns
            if delay_ns > self.delay_max_ns:
                self.delay_max_ns = delay_ns
            b = self.by_bid.get(bid)
            if b is not None and delay_ns > b.dmax_ns:
                b.dmax_ns = delay_ns

    # -- reporting -----------------------------------------------------------
    def _flush_locked(self, b):
        if b.recv == 0 or self.quiet:
            return
        fill = b.fill_ms()
        fill_txt = "n/a" if fill is None else "%.1f ms" % fill
        log = logging.warning if b.drop else logging.info
        log("[burst %3d] burst recv=%d acc=%d drop=%d (%.1f%%) | calm recv=%d acc=%d "
            "drop=%d | buf_peak=%d fill=%s qmax=%.1f ms",
            b.bid, b.brecv, b.bacc, b.bdrop,
            (100.0 * b.bdrop / b.brecv) if b.brecv else 0.0,
            b.crecv, b.cacc, b.cdrop, b.qmax, fill_txt, b.dmax_ns / 1e6)

    def flush(self):
        with self.lock:
            if self.current is not None:
                self._flush_locked(self.current)
                self.current = None

    def write_csv(self, path):
        with self.lock, open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["burst_id", "burst_recv", "burst_accepted", "burst_dropped",
                        "burst_loss_pct", "calm_recv", "calm_accepted", "calm_dropped",
                        "buffer_peak", "fill_ms", "max_queue_delay_ms"])
            for b in self.bursts:
                w.writerow([b.bid, b.brecv, b.bacc, b.bdrop,
                            round(100.0 * b.bdrop / b.brecv, 3) if b.brecv else 0.0,
                            b.crecv, b.cacc, b.cdrop, b.qmax,
                            round(b.fill_ms(), 3) if b.fill_ms() is not None else "",
                            round(b.dmax_ns / 1e6, 3)])


# ---------------------------------------------------------------------------
# 4. SERVICE ENGINE (rate mu, absolute deadlines, never drifts)
# ---------------------------------------------------------------------------
class ServiceEngine(threading.Thread):
    def __init__(self, nids, mu):
        super().__init__(daemon=True, name="service")
        self.nids = nids
        self.interval = 1.0 / mu
        self.mu = mu
        self.stop_event = threading.Event()
        self.inspect_ns = 0
        self.served = 0

    def run(self):
        next_slot = time.perf_counter()
        q = self.nids.queue
        while not self.stop_event.is_set():
            # NOTE: threading.Condition.wait() rounds every timeout up to the
            # 15.6 ms Windows timer tick, which would destroy a 0.4-2 ms service
            # interval.  time.sleep() uses high-resolution timers since 3.11.
            now = time.perf_counter()
            if next_slot > now:
                if q.empty():
                    time.sleep(0.00025)        # react quickly to a new arrival
                else:
                    wait_until(next_slot)      # exact service slot
                continue

            item = q.get_nowait()
            if item is None:                   # idle: serve as soon as one arrives
                time.sleep(0.00025)
                next_slot = time.perf_counter()
                continue

            t0 = time.perf_counter_ns()
            self.nids.inspector.inspect(item)
            self.inspect_ns += time.perf_counter_ns() - t0

            recv_ns = item[3]
            self.nids.stats.service(item[0], t0 - recv_ns)
            self.served += 1

            next_slot += self.interval
            if next_slot < now - 0.010:        # fell behind badly -> resync
                next_slot = time.perf_counter()


# ---------------------------------------------------------------------------
# 5. THE NIDS
# ---------------------------------------------------------------------------
class Nids:
    def __init__(self, capacity, mu, time_scale, source_label, quiet=False):
        self.time_scale = time_scale
        self.source_label = source_label
        self.queue = BoundedQueue(capacity)
        self.stats = Stats(quiet=quiet)
        self.inspector = Inspector()
        self.service = ServiceEngine(self, mu)
        self.declared_total = None
        self.expected_total = None
        self.started_ns = None
        self.finished_ns = None

    # -- ingress -------------------------------------------------------------
    def start(self):
        self.started_ns = time.perf_counter_ns()
        self.service.start()

    def stop(self):
        self.finished_ns = time.perf_counter_ns()
        self.service.stop_event.set()
        self.service.join(timeout=2.0)
        self.stats.flush()

    def on_packet(self, seq, bid, phase, recv_ns, wire_len, dst_port=0, payload=b""):
        item = (bid, phase, seq, recv_ns, wire_len, dst_port, payload)
        accepted, qlen, became_full = self.queue.put(item)
        self.stats.arrival(bid, phase, accepted, recv_ns, qlen, became_full)

    def handle_scapy(self, pkt):
        raw = pkt.getlayer(Raw)
        if raw is None:
            return
        data = bytes(raw.load)
        magic = data[:2]
        if magic == b"MM":
            if len(data) < HEADER_LEN or not pkt.haslayer(UDP):
                return
            _, seq, bid, phase, _ts = HEADER.unpack_from(data)
            self.on_packet(seq, bid, phase, time.perf_counter_ns(), len(pkt),
                           pkt[UDP].dport, data[HEADER_LEN:])
        elif magic in (b"MS", b"ME") and len(data) >= MARKER.size:
            _, total = MARKER.unpack_from(data)
            if magic == b"MS":
                self.expected_total = total
                logging.info("traffic start marker: %d packets expected", total)
            else:
                self.declared_total = total
                logging.info("traffic end marker: %d packets sent by the generator", total)

    # -- synthetic arrival source (same queue path, no network) --------------
    def run_synthetic(self, seconds, scale=1.0):
        """Feed the queue at the exact model timestamps (real time when scale=1)."""
        burst_spacing = (MODEL_BURST_MS / 1000.0) / MODEL_BURST_PKTS   # 0.1 ms
        calm_spacing = 0.180 / 180.0                                  # 1 ms
        seq = 0
        t = time.perf_counter() + 0.05
        for cyc in range(seconds):
            for b in range(MODEL_BURSTS_PER_S):
                bid = cyc * MODEL_BURSTS_PER_S + b
                for _ in range(MODEL_BURST_PKTS):
                    t += burst_spacing * scale
                    wait_until(t)
                    self.on_packet(seq, bid, PHASE_BURST,
                                   time.perf_counter_ns(), 106, 443, b"\x00" * 47)
                    seq += 1
                for _ in range(180):
                    t += calm_spacing * scale
                    wait_until(t)
                    self.on_packet(seq, bid, PHASE_CALM,
                                   time.perf_counter_ns(), 106, 443, b"\x00" * 47)
                    seq += 1

    # -- final report --------------------------------------------------------
    def report(self, mu_target):
        s = self.stats
        elapsed = ((self.finished_ns or time.perf_counter_ns()) - self.started_ns) / 1e9
        if elapsed <= 0:
            elapsed = 1e-9

        burst_recv = sum(b.brecv for b in s.bursts)
        burst_drop = sum(b.bdrop for b in s.bursts)
        calm_recv = sum(b.crecv for b in s.bursts)
        calm_drop = sum(b.cdrop for b in s.bursts)

        wire_lost = None
        if self.declared_total is not None:
            wire_lost = max(0, self.declared_total - s.received)

        total_lost = s.dropped + (wire_lost or 0)
        denom = s.received + (wire_lost or 0)

        print()
        print("=" * 78)
        print(" NIDS / MMPP buffer-loss report")
        print("=" * 78)
        print(" source            : %s" % self.source_label)
        print(" time scale        : x%g  (all rates divided by %g)" % (self.time_scale, self.time_scale))
        print(" wall duration     : %.2f s  (%.2f example-seconds)"
              % (elapsed, elapsed / self.time_scale))
        print(" buffer K          : %d packets  |  service mu = %.1f pkt/s"
              % (self.queue.capacity, mu_target))
        print(" reference rates   : calm %.0f pkt/s, burst %.0f pkt/s, mu %.0f pkt/s"
              % (MODEL_LAMBDA_CALM, MODEL_LAMBDA_BURST, MODEL_MU))
        print()
        print(" packets received  : %d" % s.received)
        print(" packets accepted  : %d" % s.accepted)
        print(" buffer drops      : %d  (queue full)" % s.dropped)
        if wire_lost is not None:
            print(" capture-level loss: %d  (sent %d, sniffed %d)"
                  % (wire_lost, self.declared_total, s.received))
        else:
            print(" capture-level loss: unknown (no end marker seen)")
        print()
        if denom:
            print(" TOTAL LOSS        : %d / %d = %.2f %%"
                  % (total_lost, denom, 100.0 * total_lost / denom))
            if burst_recv:
                print(" burst-phase loss  : %d / %d = %.2f %%"
                      % (burst_drop, burst_recv, 100.0 * burst_drop / burst_recv))
            if calm_recv:
                print(" calm-phase loss   : %d / %d = %.2f %%"
                      % (calm_drop, calm_recv, 100.0 * calm_drop / calm_recv))
        print()
        print(" queue peak        : %d packets" % self.queue.peak)
        if s.served:
            print(" mean queue delay  : %.2f ms" % (s.delay_sum_ns / s.served / 1e6))
            print(" max queue delay   : %.2f ms" % (s.delay_max_ns / 1e6))
            print(" packets served/s  : %.1f (mu = %.1f when busy; idle when queue empty)"
                  % (s.served / elapsed, mu_target))
            print(" mean inspect slot : %.2f us/packet (includes sched. latency)"
                  % (self.service.inspect_ns / s.served / 1e3))
        insp = self.inspector
        print(" inspected         : %d packets, %d bytes, %d dst port(s), %d signature hit(s)"
              % (insp.payloads, insp.bytes, len(insp.port_counts), insp.signature_hits))
        print()
        print(" model reference   : 250 / 1900 = %.2f %%  (chapter 4, page 23)"
              % REFERENCE_LOSS)
        if denom:
            got = 100.0 * total_lost / denom
            tol = 1.5 if self.source_label.startswith("scapy") else 0.5
            verdict = "PASS" if abs(got - REFERENCE_LOSS) <= tol else "CHECK"
            print(" verdict           : %s  (measured %.2f %%, tolerance +/-%.1f points)"
                  % (verdict, got, tol))
        print("=" * 78)


# ---------------------------------------------------------------------------
# 6. HELPERS
# ---------------------------------------------------------------------------
def wait_until(deadline):
    """Sleep until an absolute perf_counter() deadline (never sends early).

    time.sleep() is used for the bulk of the wait (high-resolution timer), then
    the last fraction of a millisecond is spun on, because Windows rounds sleeps
    up by ~0.5 ms."""
    d = deadline - time.perf_counter()
    if d > 0.001:
        time.sleep(d - 0.0006)
    while time.perf_counter() < deadline:
        pass


def setup_logging(path, verbose=False):
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[logging.FileHandler(path, encoding="utf-8"),
                  logging.StreamHandler(sys.stdout)],
    )


def iface_device(iface):
    """Return the capture device string of a scapy NetworkInterface."""
    for attr in ("device", "network_name", "guid"):
        val = getattr(iface, attr, None)
        if val:
            return val
    return iface.name


def resolve_iface(value):
    if conf is None:
        return value
    if not value or value.lower() == "auto":
        for iface in conf.ifaces.values():
            text = ("%s %s" % (iface.name or "", iface.description or "")).lower()
            if "loopback" in text:
                return iface_device(iface)
        return None
    low = value.lower()
    for iface in conf.ifaces.values():
        haystack = ("%s %s %s" % (iface.name or "", iface.description or "",
                                  iface_device(iface))).lower()
        if low in haystack:
            return iface_device(iface)
    return value


def bind_sink(port):
    """Bind the UDP port so Windows does not answer every packet with an ICMP
    port-unreachable (which would slow the sender down).  The sniffer is
    unaffected: Npcap copies packets at the NDIS level, above the socket."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        s.bind(("", port))
        s.settimeout(0.05)
    except OSError as exc:
        logging.warning("sink socket on port %d not available (%s)", port, exc)
        return None

    def drain():
        while True:
            try:
                s.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                return

    threading.Thread(target=drain, daemon=True).start()
    return s


# ---------------------------------------------------------------------------
# 7. OFFLINE MMPP SIMULATION (page 24 table)
# ---------------------------------------------------------------------------
def mmpp_simulation(mean_burst_ms, K=MODEL_K, mu=MODEL_MU,
                    l1=MODEL_LAMBDA_CALM, l2=MODEL_LAMBDA_BURST,
                    duty=0.1, duration_s=120.0, seed=1, fixed=False):
    """Discrete-event MMPP with a finite buffer and one server.

    Exponential mode: state durations ~ Exp(mean), arrivals Poisson at l1/l2.
    fixed=True: durations are exactly mean_burst_ms and 9x that (90/10 duty)."""
    rnd = random.Random(seed)
    m2 = mean_burst_ms / 1000.0
    m1 = m2 * (1.0 - duty) / duty

    t = 0.0
    state = 1                     # 1 = calm, 2 = burst
    n = 0                         # packets in the system (buffer + in service)
    arrivals = drops = 0

    def next_state_time(now, st):
        if fixed:
            return now + (m1 if st == 1 else m2)
        return now + rnd.expovariate(1.0 / (m1 if st == 1 else m2))

    next_arr = t + rnd.expovariate(l1)
    next_state = t + rnd.expovariate(1.0 / m1)
    next_dep = float("inf")

    while t < duration_s:
        if next_arr <= next_state and next_arr <= next_dep:
            t = next_arr
            arrivals += 1
            if n < K:
                n += 1
                if n == 1:
                    next_dep = t + rnd.expovariate(mu)
            else:
                drops += 1
            next_arr = t + rnd.expovariate(l1 if state == 1 else l2)
        elif next_dep <= next_state:
            t = next_dep
            n -= 1
            if n > 0:
                next_dep = t + rnd.expovariate(mu)
            else:
                next_dep = float("inf")
        else:
            t = next_state
            state = 3 - state
            next_state = next_state_time(t, state)
            next_arr = t + rnd.expovariate(l1 if state == 1 else l2)

    return 100.0 * drops / arrivals if arrivals else 0.0


def fixed_analytic(mean_burst_ms, K=MODEL_K, mu=MODEL_MU,
                   l1=MODEL_LAMBDA_CALM, l2=MODEL_LAMBDA_BURST, duty=0.1):
    """Fluid result for bursts of *fixed* duration: accepted = served + buffered."""
    D = mean_burst_ms / 1000.0
    nb = l2 * D
    calm = l1 * D * (1.0 - duty) / duty
    total = nb + calm
    accepted = min(nb, mu * D + K)
    return 100.0 * max(0.0, nb - accepted) / total


def mm1k_loss(rho, K):
    if abs(rho - 1.0) < 1e-9:
        return 1.0 / (K + 1)
    return (1.0 - rho) * rho ** K / (1.0 - rho ** (K + 1))


def self_test():
    rho = (0.9 * MODEL_LAMBDA_CALM + 0.1 * MODEL_LAMBDA_BURST) / MODEL_MU
    print()
    print("Offline MMPP simulation -- 90/10 process, average %.0f pkt/s, mu=%.0f, K=%d"
          % (0.9 * MODEL_LAMBDA_CALM + 0.1 * MODEL_LAMBDA_BURST, MODEL_MU, MODEL_K))
    print("(page 24 table: 1 ms 0.2%, 5 ms 7.6%, 20 ms 23%, 100 ms 34%, 500 ms 41%)")
    print()
    print(" mean burst | fixed bursts | fixed bursts | exponential  | chapter")
    print(" length     |  analytic    |  simulation  |  simulation  | p.24")
    print("-" * 70)
    chapter = {1: 0.2, 5: 7.6, 20: 23.0, 100: 34.0, 500: 41.0}
    for ms in (1, 5, 20, 100, 500):
        analytic = fixed_analytic(ms)
        span = 600.0 if ms >= 100 else 90.0
        sim_fixed = sum(mmpp_simulation(ms, duration_s=span, seed=s, fixed=True)
                        for s in (1, 2, 3)) / 3.0
        sim_exp = sum(mmpp_simulation(ms, duration_s=span, seed=s, fixed=False)
                      for s in (1, 2, 3)) / 3.0
        print(" %6.0f ms  |   %6.2f %%  |    %6.2f %%  |    %6.2f %%  | %5.1f %%"
              % (ms, analytic, sim_fixed, sim_exp, chapter[ms]))
    print("-" * 70)
    print(" M/M/1/K (Poisson, rho=%.2f, K=%d): %.2e  <- the Poisson model misses the"
          % (rho, MODEL_K, mm1k_loss(rho, MODEL_K)))
    print("                                         burst loss completely")
    print(" Note: fixed 20 ms bursts = the page-23 example (13.16 %%); the table uses")
    print("       randomly long bursts, hence the higher loss at the same mean.")
    print()


# ---------------------------------------------------------------------------
# 8. MAIN
# ---------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(
        description="TP2 NIDS with an MMPP arrival model and a finite buffer "
                    "(Chapter 4, page 23 example).")
    ap.add_argument("--source", choices=("udp", "synthetic"), default="udp",
                    help="real scapy capture or internal generator")
    ap.add_argument("--iface", default="auto",
                    help="capture interface (default: auto -> loopback)")
    ap.add_argument("--port", type=int, default=9999, help="UDP port to listen on")
    ap.add_argument("--K", type=int, default=MODEL_K, help="buffer size in packets")
    ap.add_argument("--mu", type=float, default=MODEL_MU,
                    help="service rate in packets/s (before --time-scale)")
    ap.add_argument("--time-scale", type=float, default=5.0,
                    help="slow-motion factor: all rates divided by S (default 5)")
    ap.add_argument("--duration", type=float, default=0.0,
                    help="seconds to capture (0 = until Ctrl+C)")
    ap.add_argument("--log", default="nids_mmpp.log")
    ap.add_argument("--csv", default=None, help="write per-burst stats to CSV")
    ap.add_argument("--no-sink", action="store_true",
                    help="do not bind the UDP port (binding only suppresses the "
                         "ICMP port-unreachable replies)")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--quiet-bursts", action="store_true",
                    help="do not log one line per burst (summary only)")
    ap.add_argument("--self-test", action="store_true",
                    help="run the offline page-24 simulation and exit")
    args = ap.parse_args(argv)

    setup_logging(args.log, args.verbose)

    if args.self_test:
        self_test()
        return 0

    if args.source == "synthetic":
        logging.info("synthetic generator: %d example-seconds at x%g",
                     int(args.duration) or 1, args.time_scale)
    scale = max(args.time_scale, 0.001)
    mu = args.mu / scale
    label = "synthetic generator" if args.source == "synthetic" else "scapy sniff"

    if args.source == "udp" and sniff is None:
        logging.critical("scapy is not installed: pip install scapy  (or use --source synthetic)")
        return 2

    nids = Nids(args.K, mu, scale, label, quiet=args.quiet_bursts)
    nids.start()

    sink = None
    iface = None
    try:
        if args.source == "synthetic":
            logging.info("Starting NIDS (synthetic) -- K=%d, mu=%.1f pkt/s, %.0f s"
                         % (args.K, mu, args.duration or 1))
            nids.run_synthetic(int(args.duration) or 1, scale=scale)
        else:
            iface = resolve_iface(args.iface)
            if not args.no_sink:
                sink = bind_sink(args.port)
            logging.info("Starting NIDS capture on %s (udp dst port %d, K=%d, mu=%.1f pkt/s)"
                         % (iface or "default", args.port, args.K, mu))
            logging.info("Logging configured -> stdout and '%s'", args.log)
            try:
                sniff(iface=iface,
                      filter="udp and dst port %d" % args.port,
                      prn=nids.handle_scapy, store=False,
                      timeout=args.duration if args.duration > 0 else None)
            except KeyboardInterrupt:
                raise
            except Exception as exc:      # PermissionError, Scapy_Exception, ...
                logging.critical("Cannot capture on %r: %s", iface, exc)
                logging.critical("Windows needs Npcap + Administrator for sniffing; "
                                 "use --source synthetic to run without wincap.")
                return 3
    except KeyboardInterrupt:
        logging.info("Shutting down NIDS.")
    finally:
        if sink is not None:
            try:
                sink.close()
            except OSError:
                pass
        nids.stop()

    nids.report(mu)
    if args.csv:
        nids.stats.write_csv(args.csv)
        logging.info("per-burst statistics written to %s", args.csv)
    return 0


if __name__ == "__main__":
    sys.setswitchinterval(0.0005)      # let sniffer / service threads interleave
    sys.exit(main())
