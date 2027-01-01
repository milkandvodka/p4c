#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Subham Shah
#
# SPDX-License-Identifier: Apache-2.0
"""Writes the versions of ../katran.p4 used for the breakdown in p4c#6276, each removing one more piece.

A  as is
B  A without table_fwd, the ternary table every packet looks up first
C  B with an exact match on the VIP port instead of a ternary one
D  C without the ActionSelectors: one server per VIP, no hash
F  D plus one CRC32 hash of the flow, written into the outer header so that it stays in the program

Usage: variants.py <katran.p4> <output folder>
"""
import os
import sys


def drop(s, line, n):
    if s.count(line) != n:
        sys.exit("expected %d times, found %d: %s" % (n, s.count(line), line))
    return s.replace(line, "")


def one(s, old, new):
    if s.count(old) != 1:
        sys.exit("expected once: " + old)
    return s.replace(old, new)


src, out = open(sys.argv[1]).read(), sys.argv[2]
a = src
b = drop(a, "        table_ingress.apply(hdr, local_metadata, standard_metadata, ostd);\n", 1)
if b.count("local_metadata.l4_dst_port:  ternary;") != 2:
    sys.exit("expected two ternary VIP ports")
c = b.replace("local_metadata.l4_dst_port:  ternary;", "local_metadata.l4_dst_port:  exact;")
d = c
for field in ["hdr.v_ipv4.dst_addr", "hdr.v_ipv4.src_addr", "hdr.v_ipv4.protocol",
              "hdr.v_ipv6.dst_addr", "hdr.v_ipv6.src_addr", "hdr.v_ipv6.next_header"]:
    d = drop(d, "           %s:%s selector;\n" % (field, " " * (28 - len(field) - 1)), 1)
d = drop(d, "           local_metadata.l4_src_port:  selector;\n", 2)
d = drop(d, "           local_metadata.l4_dst_port:  selector;\n", 2)
d = drop(d, "        psa_implementation = as1;\n", 1)
d = drop(d, "        psa_implementation = as2;\n", 1)
d = drop(d, "    ActionSelector(PSA_HashAlgorithm_t.CRC32, 128, 10) as1;\n", 1)
d = drop(d, "    ActionSelector(PSA_HashAlgorithm_t.CRC32, 128, 10) as2;\n", 1)
f = one(d, "    // Like XDP_TX: the packet leaves on the port on which it arrived.\n",
        "    Hash<bit<32>>(PSA_HashAlgorithm_t.CRC32) flow_hash_v4;\n"
        "    Hash<bit<32>>(PSA_HashAlgorithm_t.CRC32) flow_hash_v6;\n\n"
        "    // Like XDP_TX: the packet leaves on the port on which it arrived.\n")
f = one(f, """    apply {
        if (hdr.v_ipv4.isValid()) {
            table_fwd_encap_v4.apply();
        } else if (hdr.v_ipv6.isValid()) {
            table_fwd_encap_v6.apply();
        }
     }""", """    apply {
        if (hdr.v_ipv4.isValid()) {
            table_fwd_encap_v4.apply();
            hdr.encap_ipv4.identification = (bit<16>) flow_hash_v4.get_hash((bit<32>) 0,
                { hdr.v_ipv4.src_addr, hdr.v_ipv4.dst_addr, hdr.v_ipv4.protocol,
                  local_metadata.l4_src_port, local_metadata.l4_dst_port }, (bit<32>) 65537);
        } else if (hdr.v_ipv6.isValid()) {
            table_fwd_encap_v6.apply();
            hdr.encap_ipv6.flow_label = (bit<20>) flow_hash_v6.get_hash((bit<32>) 0,
                { hdr.v_ipv6.src_addr, hdr.v_ipv6.dst_addr, hdr.v_ipv6.next_header,
                  local_metadata.l4_src_port, local_metadata.l4_dst_port }, (bit<32>) 65537);
        }
     }""")
os.makedirs(out, exist_ok=True)
for name, text in zip("ABCDF", (a, b, c, d, f)):
    open("%s/%s.p4" % (out, name), "w").write(text)
print("wrote A, B, C, D and F")
