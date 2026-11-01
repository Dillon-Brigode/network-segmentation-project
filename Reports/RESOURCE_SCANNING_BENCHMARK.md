# Resource-aware scanner comparison — October 27, 2026

V2 retains the existing pool of 1–16 VLAN workers, ordered evidence writes,
inventory-before-segmentation control, and owned Mininet lifecycle. Its TCP
operations now use nonblocking asyncio sockets. A coordinator budget admits
at most 500 attempts globally by default, with a separate 100 connections/s
paced limit. Every retry uses both limits. Each worker requests one permit at
a time; it keeps reading completion messages while waiting, including when the
shared budget is full. There are no processes or OS threads per probe.

The unchanged v1 probe path and existing VLAN scheduler were measured before
the scheduling changes. Raw results, including the original measurements, are
saved in [RESOURCE_SCANNING_BENCHMARK.json](RESOURCE_SCANNING_BENCHMARK.json).
`benchmark_scanner.py --engine legacy` retains that original execution path
for repeatable comparisons. Runs below use four workers and no external traffic.

| Workload | Engine / global rate cap | Probes | Time (s) | Probes/s | Sampled peak RSS (MiB) | Sampled peak FDs |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 20 ms synthetic wait, interval 0; original measurement | Original | 400 | 2.041 | 196.01 | 64.66 | 25 |
| Same wait and interval | Async / 100 per second | 400 | 4.303 | 92.96 | 91.36 | 46 |
| Same wait and interval | Async / 10,000 per second | 400 | 0.278 | 1,437.28 | 89.10 | 46 |
| Immediate loopback refusal; original measurement | Original | 1,000 | 0.028 | 35,247.58 | 61.46 | 28 |
| Immediate loopback refusal | Async / 100 per second | 1,000 | 10.676 | 93.67 | 93.12 | 46 |
| Immediate loopback refusal | Async / 10,000 per second | 1,000 | 0.654 | 1,529.52 | 94.07 | 46 |
| 200 ms synthetic wait, existing 50 ms VLAN interval | Original | 160 | 9.990 | 16.02 | 60.65 | 31 |
| Same wait and interval | Async / 100 per second | 160 | 2.235 | 71.60 | 91.02 | 45 |

The last pair completes the same work about **4.5× faster** while retaining the
existing VLAN interval and using the default shared rate cap. At a high cap,
the 20 ms workload completes about **7.3× faster** than its original measurement.
The default 100/s cap intentionally lowers throughput for immediately completing
connections. Even at 10,000/s, immediate loopback refusals are slower than the
original unrestricted path: paced per-attempt coordination and async machinery
add overhead. This is a measured tradeoff for globally bounded resources and
connection bursts, not a claim of universal performance improvement. Async
workers add roughly 25–33 MiB total RSS in this four-worker comparison.

The synthetic delay is an `asyncio.sleep` in v2 and `time.sleep` in v1 before a
real loopback connect. It demonstrates overlapping waits, not kernel TCP timeout
behavior or gateway capacity. The port is reserved without listening so real
connects are refused. The synthetic wait does not hold a TCP socket. RSS/FD
counts sample the coordinator and its probe processes every 10 ms, exclude
Mininet/services, and can miss short-lived peaks. Figures are single local runs,
not statistical estimates. The 100/s limit is a ceiling on paced admissions;
scheduling overhead explains achieved rates below 100/s. No test changes kernel
limits or sends traffic to physical equipment.

Reproduce from the repository root:

```bash
python3 -B "batch config/benchmark_scanner.py" --engine legacy
python3 -B "batch config/benchmark_scanner.py" --engine async
python3 -B "batch config/benchmark_scanner.py" --engine async \
  --max-new-connections-per-second 10000
python3 -B "batch config/benchmark_scanner.py" --engine legacy --delay 0 --probes 250
python3 -B "batch config/benchmark_scanner.py" --engine async --delay 0 --probes 250
python3 -B "batch config/benchmark_scanner.py" --engine async --delay 0 --probes 250 \
  --max-new-connections-per-second 10000
python3 -B "batch config/benchmark_scanner.py" --engine legacy --delay .2 --probes 40 --interval .05
python3 -B "batch config/benchmark_scanner.py" --engine async --delay .2 --probes 40 --interval .05
```

`-o FILE` saves each measurement. These benchmarks require permission to create
local sockets, but do not require root or Mininet. Unit/integration tests also
exercise real connected/refused loopback probes, socket closure on timeout and
cancellation, shared limits across four namespaces' worker processes, retries,
fair admission, descriptor cleanup, and resource-aware verification. Namespace
identity/placement continues to use the existing Mininet `host.popen` path;
local worker tests do not enter real VLAN namespaces.

Before selecting production limits, run the existing small-network smoke test
on the intended 12–16 GB Linux VM, then repeat an identical clean configuration
at increasing global caps (for example 50, 100, 250, 500), keeping rate, timeout,
and retries fixed. Independently sweep connection rate. The proposed initial
settings are 500 concurrent attempts, 100 connections/s, a 2-second timeout,
and zero retries; choose `--interval 0` when measuring just the global limiter.
Record completion time, scanner metrics, and gateway memory/CPU/drop counters.
Use the same scope and policy for comparisons, and preserve each output folder.
Pass a lower-load scan's `metrics.json` via `scanner_v2.py lab --reference-metrics`
to flag large increases in timeout/error rates. Run mutation comparisons only
after establishing a clean, stable baseline. Full Mininet forwarding, physical
gateway pressure, and safe capacity on the target equipment remain unmeasured
in this development environment.
