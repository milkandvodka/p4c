<!--
SPDX-FileCopyrightText: 2026 Subham Shah

SPDX-License-Identifier: Apache-2.0
-->

# Katran benchmark

Time per packet of Katran's XDP program, written in C, and of the P4 port in `../katran.p4`, measured
with `BPF_PROG_TEST_RUN`. This produced the numbers in p4c#6276.

**The workload is custom, not Katran's `katran_tester` fixtures.** It uses the VIPs and servers of the
P4 port's PTF test: two TCP VIPs on port 443, one IPv4 and one IPv6, with two servers each. Each
case uses 1,000 flows from one client address that differ in the source port, and each packet is
sent in its own `BPF_PROG_TEST_RUN` call.

```
./run.sh --build-only <katran checkout> [cpumap|head]                              # no root needed
sudo env PATH="$PATH" [PIPELINE_ID=92] ./run.sh <katran checkout> [cpumap|head]    # also loads and times
```

## What is compared

- **Katran:** `katran/lib/bpf/balancer.bpf.c` at f6efb2b3456661bb49220855fddce0336362f89b. The
  numbers in p4c#6276 used clang 18 with the command in `run.sh` (`-O2 -mcpu=v1`).
- **P4:** `../katran.p4`, built with `p4c-ebpf --xdp --xdp2tc=cpumap` (or `head`) and the
  `make -f ../runtime/kernel.mk ... psa` command of p4c's PTF tests, which uses `llc -mcpu=generic`.

The two programs do not do exactly the same work. Even with `F_LRU_BYPASS`, Katran looks up its
per-CPU LRU map, runs its flood check (a statistics lookup and `bpf_ktime_get_ns()`) and updates its
statistics. Its encapsulation also rewrites the Ethernet addresses and derives the outer source
address from the flow. The P4 port keeps the Ethernet header and uses the outer source address from
its table entry, and it picks the server with the ActionSelector's CRC32 hash, while Katran uses
jhash and its hash ring.

## Workload

| | |
|---|---|
| VIPs | 10.200.1.1 and fc00:1::1, TCP port 443, as in `../../../tests/ptf/katran.py` |
| Servers | 10.0.0.1 and 10.0.0.2, fc00::1 and fc00::2; outer source 172.16.7.7 and fc00:2::7 for P4 |
| Clients | 192.168.9.1 and fc00:9::1, source ports 1024 to 2023 (1,000 flows per case) |
| Packets | TCP, 80 bytes for IPv4 and 100 for IPv6 with Ethernet; the TCP checksum is left at 0, which neither program checks |
| Cases | IPv4 to a VIP, IPv6 to a VIP, IPv4 to 10.200.1.2, which is not a VIP and goes to the kernel |

- **P4:** loaded and programmed with `nikss-ctl` as the PTF test does, each VIP's servers as one
  ActionSelector group.
- **Katran:** the same VIPs and servers, with a hash ring that alternates between the two. It runs
  twice: with `F_LRU_BYPASS`, so that it picks a server for every packet as the P4 port does (which
  has no connection table), and with its LRU. Packets that are not for a VIP return before the LRU,
  so both Katran rows time the same path in that case.

## How packets are replayed

- One packet per `BPF_PROG_TEST_RUN` call (`repeat = 1`), as Katran's own
  `BpfTester::testPerfFromFixture` does: with `repeat > 1`, later runs would see the packet that the
  first run encapsulated.
- For each case, every program first gets the 1,000 flows once as SYNs, which fills Katran's LRU for
  the VIP cases.
  Then the timed packets are ACKs: the 1,000 flows 20 times in the same order, 20,000 packets per
  round, 9 rounds. The programs take turns in chunks of 200 packets, in a changing order, and the
  process runs on CPU 2 (`BENCH_CPU` in `katran_bench.c`).
- The result is the median round's median time, minus the same for an empty XDP program. Each line
  also prints the raw median and the range of the round medians.

## Checks

Before timing, one flow is sent to every program as a SYN and as an ACK. Packets to a VIP must come
back with `XDP_TX` from Katran or `XDP_REDIRECT` from P4, encapsulated for one of the two servers,
with the original packet inside, or the run stops. Packets not to a VIP must be passed unchanged with
`XDP_PASS`; a program that fails that is neither warmed up nor timed for them (the P4 port in `head` mode, where the
headers do not fit in front of the packet, p4c#6279). After each VIP case, Katran's statistics show
how many of the timed ACKs missed its LRU.

This is a sanity check, not a functional test; those are in `../../../tests/ptf/katran.py`. These
checks were extended after the numbers in p4c#6276 were taken (the verdicts, the ACKs, the kernel
case and the LRU misses); the timed code did not change. Those runs printed `TX` for Katran and
`REDIRECT` for P4.

## The breakdown

`variants.py` writes the versions used for the breakdown in p4c#6276, each removing one more piece:
`table_fwd`, the ternary VIP port, the ActionSelectors, and then one CRC32 hash added back (F). For
versions C, D and F, the VIP key is exact (`key <vip> 443 6`, no priority), and for D and F each VIP
has one server in a direct table (`action id 1 key 1 data <server> <source>`). `run.sh` only runs
the original; the other versions were loaded the same way with these entries.

The differences between versions are only meaningful within one run, and they are the effect of
removing each piece in this order, not independent costs. F's hash takes the source address before
the destination and a range of 65,537, so it is not the selector's exact hash.

## Limits

- This times the XDP program alone, on one core. It is not a throughput measurement, and no NIC is
  involved.
- The numbers in p4c#6276 come from a WSL2 VM, where the timer moves in steps of about 9 to 10 ns and
  the machine's speed changed between sessions. Katran's time varied more between runs than the P4
  port's.
- For reuse of upstream tooling: Katran's `katran/lib/testing/fixtures/KatranBaseTestFixtures.h` and
  `utils/KatranTestProvision.cpp` use the same VIP addresses with three servers per address family,
  so they are the next step.
- For throughput and scaling, the XDP paper's Katran experiment (6 UDP services with 100 servers each,
  1,000 source addresses, a TRex traffic generator, 1 to 6 cores) needs real NICs and a second machine.

## Running it

- Building needs an x86 machine, p4c's eBPF runtime set up as for the PTF tests (its git submodules
  and libbpf), gcc, make, libelf and zlib, and `p4c-ebpf`, `clang` and `llc`. Running also needs
  CPU 2, `nikss-ctl`, `bpftool`, `flock` and `python3`, all in a `PATH` you trust, since it runs as
  root. Paths must not contain spaces.
- The P4 port is loaded as nikss pipeline 91, or `PIPELINE_ID`. `run.sh` stops if that pipeline
  exists already and allows one run per pipeline number at a time; other tools that load nikss
  pipelines do not take its lock, so use a number that nothing else uses meanwhile. It unloads the
  pipeline at the end and fails if that does not work. It keeps its build directory and mounts bpffs
  if nothing is mounted there.
- libbpf prints that it skips the `.maps.*` sections and retries some maps without BTF, and nikss
  warns that it cannot find the ActionSelector cache. That map is optional, and p4c creates it only
  with `--table-caching`.
