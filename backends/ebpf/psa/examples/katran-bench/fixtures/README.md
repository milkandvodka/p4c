<!--
SPDX-FileCopyrightText: 2027 Subham Shah

SPDX-License-Identifier: Apache-2.0
-->

# Katran's fixtures

Katran's own packet tests, replayed against Katran's XDP program and the P4 port in `../../katran.p4`
with `BPF_PROG_TEST_RUN`: first whether each program gives the expected packet, then the time per
packet. Unlike `../run.sh`, whose workload is custom, the packets and the configuration come from
Katran's test setup:

- **Packets:** the 38 fixtures of `katran/lib/testing/fixtures/KatranBaseTestFixtures.h`, the default
  (IPIP) set of `katran_tester --test_from_fixtures`, built by Katran's `PacketBuilder.cpp`: each
  fixture's input packet, expected XDP action and expected output packet.
- **Configuration:** `prepareLbData()` of `katran/lib/testing/utils/KatranTestProvision.cpp`, as
  `katran_tester` calls it: 11 VIPs (two without servers), 6 servers, 12 QUIC server ids, one down server,
  and a Maglev hash ring per VIP.

```
./run.sh --build <katran> <folly> <build dir>                                        # no root
sudo unshare --mount --propagation private env PATH="$PATH" [PIPELINE_ID=93] [CALLS=1000000] [ORDER=0] ./run.sh --run <build dir>
```

`<katran>` is a Katran checkout, `<folly>` folly at the revision Katran pins in
`tool/deps/github_hashes/facebook/folly-rev.txt`. No Katran code or generated packet is stored here:
`--build` makes the packets and the configuration from the two checkouts, builds both BPF objects and
the two programs below, runs every check that needs no root, and writes `SHA256SUMS`. `--run` builds
nothing: it copies those files into a private directory, checks them against `SHA256SUMS`, loads the P4
port with nikss-ctl, and runs the output check and the timing. Its last line is `SESSION_OK` only if
everything passed and it cleaned up (pipeline unloaded and its pin directory gone, its directory removed). It runs
only in its own mount namespace (`sudo unshare --mount --propagation private`, as the wrapper calls it) and
mounts a fresh bpffs there, which no other process sees and which goes away with the namespace, so it never
unmounts anything. One `--run` at a time: it takes its own lock and, for the pipeline
number, the same lock as `../run.sh` (`/run/katran-bench-<id>.lock`; for pipeline 93, `../run.sh` with
`PIPELINE_ID=93`); other tools that load nikss pipelines do not take these locks.

## How the fixtures and the configuration are made

`katran_export` (`export.cpp`) is built from Katran's `PacketBuilder.cpp`, `KatranTestProvision.cpp`,
`Vip.cpp`, `CHHelpers.cpp`, `MaglevBase.cpp`, `MaglevHash.cpp`, `MaglevHashV2.cpp` and `MurmurHash3.cpp`
and folly's `folly/hash`, all unchanged. `stubs/` replaces what these include of folly (`StringPiece`,
`split`, `Optional.h`), fmt, glog and googletest, and `KatranLb`, which needs libbpf and the rest of
folly: the stand-in numbers VIPs and servers, keeps each VIP's `Vip` object and writes the ring
positions that `Vip::batchRealsUpdate` returns, following the `KatranLb.cpp` methods that
`prepareLbData()` calls. Each server's hash for the ring is `folly::IPAddress::hash()`; `export.cpp`
repeats its statements (from folly, Copyright Meta Platforms, Inc. and affiliates, Apache-2.0), and
`run.sh` checks that folly's source has them. One thing is normalized: `addReals()` leaves
`NewReal::flags` uninitialized, so upstream's flags for a server are whatever that memory held; here they
are only the address family (`F_IPV6`), the one flag the default build reads (`balancer.bpf.c`).

`katran_export selftest` runs Katran's `CHHelpersTest.cpp` and `MurmurHash3Test.cpp` and folly's
`FnvHashTest.cpp` and `SpookyHashV2Test.cpp`. The export checks that every ring holds only its VIP's
servers, about equally often, and is what `MaglevHash` makes in one go from the same endpoint hashes
(which does not check the hashes themselves). The fixtures test the rings only at the positions their
flows hash to: they name the server that Katran must pick for about ten flows. The other positions rest
on the code above being Katran's and folly's.

## The output check

`katran_fixtures check` loads Katran with fresh maps, configured as `prepareLbData(lb)` configures it,
and sends the fixtures in order, as `BpfTester::testFromFixture` does. For each fixture it requires:

- the expected action and the expected packet, every byte;
- exactly the counts that `balancer.bpf.c` and `parse_quic` make for it after the fixtures before it
  (the table `expect_fixture` in `katran_fixtures.c`): the packet to a VIP, the LRU miss or hit, TCP SYN
  and other misses, and for QUIC the route (ring, server id, no id), the connection-id version, whether
  the id is mapped, and whether the flow's LRU entry already held the id's server. The ICMP errors #10 and
  #11 count for the VIP of the flow they quote, as a SYN of it;
- for a flow to a VIP with an LRU, that its `fallback_cache` entry afterwards holds the server the packet
  went to (22 fixtures).

So a QUIC fixture cannot pass by the LRU where it should be routed by its server id. The 12 server ids are
read back from the loaded map, and the data must be the base fixtures' configuration exactly (the VIPs
with their addresses, ports, protocols, flags and servers, the reals, the server ids, the down real). Katran's packet counters per action and per server must match the
fixtures; its totals are printed next to upstream's constants in `KatranTestUtil.cpp`, which differ.

Then the P4 port, loaded by `run.sh` with every VIP and, for each VIP whose servers have its address
family, one ActionSelector group (outer source 172.16.7.7 or fc00:2::7), gets the same fixtures. What is
checked is the XDP stage's result, the only part `BPF_PROG_TEST_RUN` runs:

| Class | Fixtures | Required of the P4 port |
|---|---|---|
| E: the same as Katran | 15, 21 (IPv4 packets for the kernel) | the expected action and packet, every byte |
| N: the same outcome, a normalized XDP-stage result | 1–4, 6, 7 (forwarded: IPv4 in IPv4, IPv6 in IPv6) | `XDP_REDIRECT`; the Ethernet header and the packet unchanged behind an outer header with the fields of Katran's `create_v4_hdr` or `create_v6_hdr`, the outer source of the P4 table and a server of the VIP; #2, #3 and #18 on one server, #6 and #7 on one server |
| | 12–14 (dropped) | `XDP_ABORTED`, the packet unchanged |
| | 16, 17, 22, 23 (IPv6 and ARP packets for the kernel) | `XDP_PASS`, the packet unchanged but for the EtherType, 0x0800, and the original EtherType in `xdp2tc_shared_map` |
| U: not in the P4 port | 5, 8–11, 18–20, 24–38 | no equivalence; compared, as a diagnostic, with what katran.p4's own rules give |

What class N normalizes:

- Forwarded packets: the P4 port keeps the Ethernet header, takes the outer source from its table and
  picks the server with CRC32, where Katran rewrites the Ethernet addresses, derives the outer source
  from the flow and uses its ring. The check for a VIP for all ports also sends #4 to six other
  destination ports: one server for all.
- Dropped packets: p4c's PSA deparser returns `XDP_ABORTED` for a packet marked to drop
  (`ebpfPsaDeparser.cpp`; `run.sh --build` checks the generated code for it). Its error paths return
  `XDP_ABORTED` too, which the XDP result alone cannot tell apart.
- Packets for the kernel: with `--xdp2tc=cpumap`, the XDP program writes 0x0800 into the EtherType and
  the original into `xdp2tc_shared_map`, which the check reads back (the offset is taken from the BTF
  of `p4.o`); the P4 port's TC program puts it back (`ebpfPipeline.cpp`, also checked in the generated
  code). That TC program is not run here.

Class U needs IPv4-in-IPv6 encapsulation, ICMP handling, a connection table, hashing by destination
port only, QUIC server ids, UDP flow migration or the size limit, which the P4 port lacks. For each U
fixture the check also says whether the P4 port did what its own rules give (forward, drop for a VIP
without a group, pass to the kernel), and reports it if not, without stopping. `katran_fixtures dry`
checks the class N check itself: it must accept the P4 port's result and reject it with any other
verdict, one byte short, and with bit 7 of any single byte flipped (1,190 single-bit mutations, one per
byte position).

## Timing

`katran_fixtures time` loads Katran again with fresh maps, now configured as `katran_tester
--perf_testing` configures it (`prepareLbData(lb, true)`: `F_LRU_BYPASS` on every VIP with servers but
10.200.1.3:80, which so still takes an LRU hit in #5, as upstream's perf run does). Each fixture is
checked again in this configuration first and timed only for a program that passes: for Katran an exact
match, for the P4 port class E or N. #29, #31, #32, #35 and #38 expect a server that only Katran's LRU
remembers; with the bypass they must give, exactly, the flow's ring choice (#24's encapsulation), and
are not timed for Katran. Any other result stops the run.

Before timing, each Katran fixture's path is taken from one untimed call after a warm-up call: its counts
per call must be the table `expect_perf` (the ring on every packet, an LRU hit for #5, or a server id).
Every measured block starts after a warm-up call and must count exactly its number of calls times that,
for every counter of `stats`, `reals_stats`, `lru_miss_stats`, `server_id_stats` and `quic_stats_map` but
the new-connection rate; its output is checked again after the block, outside the measured calls, and
every call's verdict is checked. The programs' order alternates between sessions (`ORDER`).

Katran's flood check (`is_under_flood`, over 125,000 new connections a second on a CPU) is read at the end of
each measured block; each block's line says whether it was on then, and the summary counts those blocks. When it
is on, with `F_LRU_BYPASS` it skips only what the bypass skips anyway (the LRU update), the
insertion of a new LRU entry for a QUIC server id (the entry exists after the warm-up call), and, for #36
(the VIP with UDP flow migration), the down-real lookup of `check_udp_flow_migration`. That lookup finds
nothing either way here (no real is chosen yet, real index 0), so the counts are the same and cannot show
which path ran: #36's time may include the lookup or not. #36 is timed for Katran only.

- **A**, as `BpfTester::testPerfFromFixture`: `CALLS` (1,000,000, `katran_tester`'s default) calls in a
  row per fixture and program, with an output buffer; the mean of the durations the kernel reports.
- **B**, as `../katran_bench.c`: 9 rounds of 20,000 calls; the empty program, Katran and the P4 port take
  turns in chunks of 200 in a changing order, without an output buffer; the median round's median, minus
  the empty program's.

In WSL2 the kernel's timer moves in steps of about 9 to 10 ns, so a method B time below 30 ns (about
three steps, as for Katran's drops and most of its packets for the kernel) is given in ns, not as a
ratio. Both methods time one packet per call (`repeat = 1`) on CPU 2; as with `../run.sh`, this is the
XDP program alone on one core, not a throughput measurement.
