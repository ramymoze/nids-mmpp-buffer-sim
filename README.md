# nids-mmpp-buffer-sim

> Packet-level reproduction of the **Chapter 4 IDS buffer-loss example**: MMPP-style bursty traffic, a finite `K = 100` packet buffer and a `μ = 2500 pkt/s` inspection server.

![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![scapy](https://img.shields.io/badge/scapy-2.6-informational)
![platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)
![status](https://img.shields.io/badge/status-coursework-orange)

A two-script lab that answers one question with real packets:

**how many packets does an IDS drop when traffic arrives in bursts?**

The answer it reproduces, from the course (Chapter 4, page 23):

```
5 bursts of 200 packets over 20 ms  (10,000 pkt/s)
+ calm traffic at 1,000 pkt/s
= 1,900 packets per second
K = 100,  mu = 2,500 pkt/s
-> 50 served + 100 buffered = 150 accepted, 50 dropped per burst
-> 250 / 1,900 = 13.16 % overall loss
```

Measured with the scripts in this repository (scapy capture on loopback):

```
capture-level loss: 0      (3,800 sent, 3,800 sniffed)
burst-phase loss  : 25.00 %
calm-phase loss   : 0.50 %
TOTAL LOSS        : 13.39 %
max queue delay   : 200 ms (= 40 ms x 5 time-scale)
```

---

## Repository layout

```
nids-mmpp-buffer-sim/
├── nids_mmpp.py          # the IDS: capture -> K-packet buffer -> service thread -> stats
├── scapy_traffic.py      # the generator: scapy packets on the chapter's 90/10 schedule
├── requirements.txt      # the only dependency: scapy
├── README.md
└── .gitignore
```

Two files, no framework, no dependencies besides scapy.

---

## What it reproduces

| Chapter symbol | Value | Implementation |
|---|---|---|
| calm rate `λ₁` | 1,000 pkt/s | 180 packets spread over the 180 ms of calm |
| burst rate `λ₂` | 10,000 pkt/s | 200 packets spread over 20 ms |
| period | 1 s = 5 bursts | 1,000 burst + 900 calm = **1,900 packets** |
| buffer `K` | 100 packets | `BoundedQueue(capacity=100)` |
| service `μ` | 2,500 pkt/s | one drain slot every `1/μ` seconds |
| expected loss | 250 / 1,900 | **13.16 %** |

The 13.16 % figure assumes *continuous* service. A real server handles whole
packets, so the packet-level simulation lands at **13.3-13.5 %**: a 0.4 ms service
slot inside a 20 ms burst can lose one completion (≈ 1 packet per burst). The
burst-phase loss itself is exactly **25.00 %**, i.e. the textbook result.

---

## How it works

```
            +-------------------+
 scapy      |  tagged payload   |      burst_id | phase | seq
 traffic -> |  'MM' header      |            17-byte header + padding
            +---------+---------+
                      |
                      v
            +---------+---------+        full?  --> drop counter
            |  BoundedQueue(K)  |-----------------------------+
            +---------+---------+                             |
                      |                                       |
                      v                                       |
            +---------+---------+                             |
            |  ServiceEngine    |  one slot every 1/mu s      |
            |  Inspector        |  ports, flows, payload scan |
            +-------------------+                             |
                                                              v
                                            per-burst / per-phase statistics
```

* **Ingress** — `scapy.sniff()` on a chosen interface (loopback by default); a
  17-byte header in each UDP payload carries `magic, seq, burst_id, phase`.
* **Buffer** — a bounded deque holding `K` *waiting* packets. The packet being
  inspected is not counted, which is the reading that produces
  `50 served + 100 buffered = 150 accepted`.
* **Service** — one thread drains at exactly `μ`, using absolute deadlines so it
  never drifts; the injected cost is a deliberately O(1) inspector.
* **Measurement** — application-level drops (buffer full), capture-level loss
  (`total sent - sniffed`, from the start/end markers) and queueing delay are
  kept separate, because they are three different things.

### Time scaling (`--time-scale S`)

scapy's capture path costs ≈ 0.2 ms per packet on Windows (≈ 5 kpps) and
`send()` peaks near 2 kpps, so a genuine 10 kpps burst cannot be captured in
real time. Multiplying **every** interval by `S` keeps `ρ`, `K`, the fill time
relative to the burst duration, and therefore the loss fraction unchanged.
`S = 5` is the default; the report prints real and equivalent values side by side.

### Windows notes

* `threading.Condition.wait(t)` rounds every timeout up to the **15.6 ms** timer
  tick, which would destroy a 0.4 ms service slot → the service engine uses
  `time.sleep()` (high resolution since Python 3.11) plus a short spin.
* A sink socket is bound to the UDP port only to suppress ICMP
  port-unreachable replies; the measurement comes from `sniff()`.
* Loopback capture requires Npcap with loopback support and an **Administrator**
  terminal.

---

## Requirements

* Python 3.11 or newer
* `scapy` (`pip install -r requirements.txt`)
* Npcap (Windows) or libpcap (Linux/macOS) — **only** for the live mode; the
  synthetic mode and the self-test need nothing but Python.

---

## Quick start

```bash
git clone https://github.com/ramymoze/nids-mmpp-buffer-sim.git
cd nids-mmpp-buffer-sim
python -m pip install -r requirements.txt
```

### 1. Offline reference — the page-24 table

```bash
python nids_mmpp.py --self-test
```

No network, no Administrator.

### 2. Pure model through the real buffer and service code

```bash
python nids_mmpp.py --source synthetic --time-scale 1 --duration 10
```

Expected: 13.3-13.5 % loss, ~50 drops in every burst, calm phase at 0 %.
(`--time-scale 1` keeps the run real-time; with the default `5` the same
10 example-seconds take 50 s.)

### 3. Real packets — two terminals, Administrator

Terminal 1, the IDS:

```bash
python nids_mmpp.py --source udp --time-scale 5 --duration 22
```

Terminal 2, the traffic (start it once the IDS says it is capturing):

```bash
python scapy_traffic.py --seconds 2 --time-scale 5
```

Per-burst line printed by the IDS:

```
[burst 3] burst recv=200 acc=150 drop=50 (25.0%) | calm recv=180 acc=179 drop=1
          | buf_peak=100 fill=65.6 ms qmax=200.2 ms
```

`fill = 65.6 ms` is `13.3 ms × 5` — the buffer really fills after
`100 / 7.5` packets, exactly as in the chapter.

---

## Options

### `nids_mmpp.py`

| Option | Default | Meaning |
|---|---|---|
| `--source udp\|synthetic` | `udp` | scapy capture or internal generator |
| `--iface auto` | loopback | capture interface (substring match) |
| `--port 9999` | `9999` | UDP port carrying the tagged packets |
| `--K 100` | `100` | buffer size (waiting packets) |
| `--mu 2500` | `2500` | service rate before scaling |
| `--time-scale 5` | `5` | slow-motion factor, applies to both modes |
| `--duration` | `0` (∞) | capture time in seconds |
| `--csv file.csv` | – | per-burst statistics |
| `--quiet-bursts` | off | summary only |
| `--self-test` | – | offline page-24 simulation |

### `scapy_traffic.py`

| Option | Default | Meaning |
|---|---|---|
| `--seconds 3` | `3` | number of "example seconds" to generate |
| `--time-scale 5` | `5` | must match the IDS |
| `--transport socket\|scapy\|l2` | `socket` | fast loopback / genuine `send()` / real NIC |
| `--burst-packets 200` | `200` | packets per burst |
| `--burst-ms 20` | `20` | burst duration |
| `--calm-rate 1000` | `1000` | packets/s during calm |
| `--bursts-per-sec 5` | `5` | bursts per example second |
| `--dry-run` | – | print the schedule without sending |
| `--csv sent.csv` | – | timestamp of every packet sent |

---

## Self-test output (`--self-test`)

| mean burst | fixed (fluid) | fixed (sim.) | exponential MMPP | chapter p.24 |
|---|---|---|---|---|
| 1 ms | 0.00 % | 0.00 % | 0.12 % | 0.2 % |
| 5 ms | 0.00 % | 0.00 % | 7.06 % | 7.6 % |
| 20 ms | 13.16 % | 13.49 % | 22.39 % | 23 % |
| 100 ms | 34.21 % | 33.81 % | 35.24 % | 34 % |
| 500 ms | 38.42 % | 36.51 % | 30.75 % | 41 % |

The 13.2 % of page 23 corresponds to **fixed** 20 ms bursts; the table uses
randomly long bursts, which is why the same mean duration gives 23 %. The 41 %
row is not reproducible with exponential burst durations here (≈ 35 %); it
matches a fixed-duration 500 ms burst much better (38-40 %).

For comparison, the `M/M/1/K` formula from page 21 returns `2.9e-13` for
`ρ = 0.76, K = 100`: the Poisson model predicts **no loss at all**, which is the
whole point of the chapter.

---

## Reading the results

| Line | Meaning |
|---|---|
| `capture-level loss` | `sent − sniffed`. Must be 0, otherwise Npcap dropped before the model |
| `burst-phase loss` | the figure to compare with the chapter (25.00 %) |
| `calm-phase loss` | ≈ 0.5 % here: capture batching lets the first calm packet find the buffer still draining |
| `fill` | time until the buffer is full (13.3 ms, scaled) |
| `qmax` | max queueing delay (`K / μ` = 40 ms, scaled) |

Log files: `nids_mmpp.log` (same format as the TP2 logger) and the optional CSVs.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Cannot capture on ...` | run the terminal as Administrator; install Npcap with loopback support |
| `sink socket ... not available` | another process holds the port; the capture still works |
| measured loss far from 13 % | check `--time-scale` matches on both sides |
| `capture-level loss > 0` | the machine cannot follow the arrival rate: raise `--time-scale` |
| no packets at all | IDS not yet sniffing when the sender starts, or wrong interface |

---

## Roadmap

- [ ] `M/M/c/K` (c worker threads) and `G/G/1` service-time distributions
- [ ] priority queues for suspicious flows
- [ ] plot the per-burst CSV (`matplotlib`) for the report
- [ ] TCP signatures through stream reassembly (link with TP2's detection layers)
- [ ] Linux `AF_PACKET` capture path for real 10 kpps experiments

---

## Acknowledgements

Exercise and figures from the *Parallel and Distributed Programming* course,
Chapter 4 — *Introduction to Performance Modeling and Evaluation*.
Built as TP2 (multi-layered NIDS), M2 SI, 2026/2027.
