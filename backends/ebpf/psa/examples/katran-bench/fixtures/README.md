<!--
SPDX-FileCopyrightText: 2027 Subham Shah

SPDX-License-Identifier: Apache-2.0
-->

# Katran's fixtures

Katran's own packet tests, replayed against Katran's XDP program and the P4 port in `../../katran.p4`
with `BPF_PROG_TEST_RUN`: first whether each program gives the expected packet, then the time per
packet. Unlike `../run.sh`, whose workload is custom, everything here comes from Katran's test setup:

- **Packets:** the 38 fixtures of `katran/lib/testing/fixtures/KatranBaseTestFixtures.h`, the default
  (IPIP) set of `katran_tester --test_from_fixtures`, built by Katran's `PacketBuilder.cpp`: each
  fixture's input packet, expected XDP action and expected output packet.
- **Configuration:** `prepareLbData()` of `katran/lib/testing/utils/KatranTestProvision.cpp`, as
  `katran_tester` calls it: 11 VIPs (two without servers), 6 servers, 12 QUIC server ids, one down server,
  and a Maglev hash ring per VIP.

```
./run.sh --build-only <katran> <folly> [<out dir>]                                  # no root needed
sudo env PATH="$PATH" [PIPELINE_ID=93] [CALLS=1000000] ./run.sh <katran> <folly> [<out dir>]
```

`<katran>` is a Katran checkout, `<folly>` folly at the revision Katran pins in
`tool/deps/github_hashes/facebook/folly-rev.txt`. No Katran code or generated packet is stored here:
`run.sh` builds the packets and the configuration from the two checkouts into `<out dir>`.

## How the fixtures and the configuration are made

`katran_export` (`export.cpp`) is built from Katran's `PacketBuilder.cpp`, `KatranTestProvision.cpp`,
`Vip.cpp`, `CHHelpers.cpp`, `MaglevBase.cpp`, `MaglevHash.cpp`, `MaglevHashV2.cpp` and `MurmurHash3.cpp`
and folly's `folly/hash`, all unchanged. `stubs/` replaces what these include of folly (`StringPiece`,
`split`, `Optional.h`), fmt, glog and googletest, and `KatranLb`, which needs libbpf and the rest of
folly: the stand-in numbers VIPs and servers, keeps each VIP's `Vip` object and writes the ring
positions that `Vip::batchRealsUpdate` returns, following the `KatranLb.cpp` methods that
`prepareLbData()` calls. Each server's hash for the ring is `folly::IPAddress::hash()`; `export.cpp`
repeats its statements, and `run.sh` checks that folly's source has them. `katran_export selftest`
runs Katran's `CHHelpersTest.cpp` and `MurmurHash3Test.cpp` and folly's `FnvHashTest.cpp` and
`SpookyHashV2Test.cpp`; the export checks that every ring holds only its VIP's servers, about equally
often, and is the ring that `MaglevHash` makes in one go. Whether the rings are Katran's own is shown by
the fixtures themselves, which name the server that Katran must pick.

## The output check

`katran_fixtures check` loads Katran with fresh maps, configured as `prepareLbData(lb)` configures it,
and sends the fixtures in order, as `BpfTester::testFromFixture` does. Each must give the expected
action and the expected packet, every byte, or nothing is timed. Fixtures whose description says "LRU
hit" or "LRU miss" must not or must count one LRU miss. Katran's packet counters per action and per
server must match the fixtures; its other counters are printed next to what `KatranTestUtil.cpp`
expects.

Then the P4 port, loaded by `run.sh` with every VIP and, for each VIP whose servers have its address
family, one ActionSelector group (outer source 172.16.7.7 or fc00:2::7), gets the same fixtures:

| Class | Fixtures | Required of the P4 port |
|---|---|---|
| E: the same as Katran | 15, 21 (IPv4 packets for the kernel) | the expected action and packet, every byte |
| N: the same outcome, in the P4 port's way | 1–4, 6, 7 (forwarded: IPv4 in IPv4, IPv6 in IPv6) | `XDP_REDIRECT` to the port it came in on; the Ethernet header and the packet unchanged behind an outer header with the fields of Katran's `create_v4_hdr` or `create_v6_hdr`, the outer source of the P4 table and a server of the VIP; #2, #3 and #18 on one server, #6 and #7 on one server |
| | 12–14 (dropped) | `XDP_ABORTED`, the packet unchanged |
| | 16, 17, 22, 23 (IPv6 and ARP packets for the kernel) | `XDP_PASS`, the packet unchanged but for the EtherType, 0x0800 |
| U: not in the P4 port | 5, 8–11, 18–20, 24–38 | nothing; the result is printed |

In class N the P4 port differs from Katran in these ways:

- Forwarded packets: it keeps the Ethernet header, takes the outer source from its table and picks the
  server with CRC32, where Katran rewrites the Ethernet addresses, derives the outer source from the flow
  and uses its ring.
- Dropped packets: p4c's PSA programs for XDP return `XDP_ABORTED` for a dropped packet
  (`abortReturnCode()` in `backends/ebpf/psa/ebpfPsaDeparser.cpp`), not `XDP_DROP`.
- Packets for the kernel: with `--xdp2tc=cpumap`, the XDP program writes 0x0800 into the EtherType and
  keeps the original in `xdp2tc_shared_map`, from where the P4 port's TC program puts it back
  (`ebpfPsaDeparser.cpp`, `ebpfPipeline.cpp`). `BPF_PROG_TEST_RUN` runs the XDP program alone, so the
  output has 0x0800; for IPv4 packets that is their EtherType anyway (class E).

Class U needs IPv4-in-IPv6 encapsulation, ICMP handling, a connection table, hashing by destination
port only, QUIC server ids, UDP flow migration or the size limit, which the P4 port lacks.
`katran_fixtures dry` checks the class N check itself: it must accept the P4 port's result and reject
it with another verdict, one byte less or any one byte changed.

## Timing

`katran_fixtures time` loads Katran again with fresh maps, now configured as `katran_tester
--perf_testing` configures it (`prepareLbData(lb, true)`: `F_LRU_BYPASS` on every VIP with servers but
10.200.1.3:80). Each fixture is checked again in this configuration first and timed only for a program
that passes: for Katran an exact match, for the P4 port class E or N. Fixtures whose expected packet
depends on Katran's LRU do not pass with the bypass, so they are not timed for Katran. Every call's
verdict is checked.

- **A**, as `BpfTester::testPerfFromFixture`: `CALLS` (1,000,000, `katran_tester`'s default) calls in a
  row per fixture and program, with an output buffer; the mean of the durations the kernel reports.
- **B**, as `../katran_bench.c`: 9 rounds of 20,000 calls; the empty program, Katran and the P4 port take
  turns in chunks of 200 in a changing order, without an output buffer; the median round's median, minus
  the empty program's.

Both time one packet per call (`repeat = 1`) on CPU 2; as with `../run.sh`, this is the XDP program
alone on one core, not a throughput measurement.
