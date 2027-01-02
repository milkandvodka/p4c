// SPDX-FileCopyrightText: 2027 Subham Shah
//
// SPDX-License-Identifier: Apache-2.0
//
// Replays Katran's base test fixtures, as katran_export writes them, against Katran's XDP program and the
// P4 port of p4c #6280, with BPF_PROG_TEST_RUN, one packet per call (repeat = 1, as Katran's BpfTester):
//   katran_fixtures dry   <build>                           no root: checks the data, Katran's maps, the P4 checks
//   katran_fixtures check <build> <pipeline>                root: Katran must give every expected packet and count
//                                                           what each fixture should; then the P4 port's results
//   katran_fixtures time  <build> <pipeline> <calls> <order>  root: both timing methods for each fixture that passed
// <build> is what run.sh --build makes: katran.o, fixtures.txt, provision.txt, rings.bin and p4-xdp2tc.txt.
// <pipeline> is the nikss pipeline directory of the P4 port (/sys/fs/bpf/pipeline<id>), loaded by run.sh.
// Katran is loaded and configured here, with fresh maps for each command, as katran_tester configures it.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/bpf.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define RING 65537
#define MAX_VIPS 512             // balancer_consts.h; the global counters follow the per-VIP ones in stats
#define LRU_CNTRS 0              // v1: packets to a VIP, v2: LRU misses
#define LRU_MISS_CNTR 1          // v1: TCP SYNs, v2: TCP packets other than SYNs that missed the LRU
#define NEW_CONN_RATE_CNTR 2     // v1: new connections in the current second, v2: when that second began
#define FALLBACK_LRU_CNTR 3      // v1: packets that used fallback_cache (there is no per-CPU LRU)
#define XDP_TOTAL_CNTR 16        // then XDP_TX_CNTR, XDP_DROP_CNTR, XDP_PASS_CNTR
#define MAX_CONN_RATE 125000     // balancer_consts.h: above this many new connections a second, is_under_flood
#define F_HASH_NO_SRC_PORT 1     // balancer_consts.h: VIP flags
#define F_LRU_BYPASS 2
#define F_HASH_DPORT_ONLY 8
#define F_HASH_SRC_DST_PORT 128
#define F_UDP_FLOW_MIGRATION 512
#define BENCH_CPU 2
#define PKT 4096                 // output buffer
#define MAXIN (PKT - 64)         // longest fixture packet: room for an outer header in PKT
#define DIE(...) do { fprintf(stderr, "STOPPED: " __VA_ARGS__); fprintf(stderr, " (errno %d: %s)\n", errno, strerror(errno)); exit(1); } while (0)
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64;

struct vip_definition { u32 vip[4]; u16 port; u8 proto; };                       // katran
struct vip_meta { u32 flags, vip_num; };                                         // katran
struct real_definition { u32 dst[4]; u8 flags; };                                // katran
struct ctl_value { union { u64 value; u8 mac[6]; }; };                           // katran
struct lb_stats { u64 v1, v2; };                                                 // katran
struct flow_key { u32 src[4], dst[4]; u16 port[2]; u8 proto; };                 // katran
struct real_pos_lru { u32 pos; u64 atime; };                                     // katran
struct quic_stats {                                                              // katran, lb_quic_packets_stats
    u64 ch_routed, cid_initial, cid_invalid_server_id, cid_invalid_server_id_sample, cid_routed,
        cid_unknown_real_dropped, cid_v0, cid_v1, cid_v2, cid_v3, dst_match_in_lru, dst_mismatch_in_lru,
        dst_not_found_in_lru, cid_server_id_zero;
};

// ---- the data from run.sh --build, all checked before it is used (this program runs as root)
enum { NFX = 38, NVIP = 11, NREAL = 6, NQUIC = 12, NDOWN = 1, MAXM = 8 };   // what prepareLbData() and the base fixtures have
struct fixture { int n; u32 ret, inlen, outlen; u8 *in, *out; char desc[256]; };
struct vipc { u32 num; char addr[64]; int v6; u8 a[16]; u16 port; u8 proto; u32 flags[2]; int nm; u32 m[MAXM]; };
struct realc { u32 num; char addr[64]; int v6; u8 a[16]; u8 flags; };
static struct fixture fx[NFX]; static int nfx;
static struct vipc vip[NVIP]; static int nvip;
static struct realc real[NREAL]; static int nreal;
static u32 quic[NQUIC][2]; static int nquic;
static u32 down[NDOWN][2]; static int ndown;
static u8 mac[6]; static int nmac; static u32 *rings;
static struct { char addr[64]; u64 pkts, bytes; } ureal[NREAL]; static int nureal;
static u32 ho_size, ho_off;    // struct xdp2tc_metadata in p4.o: its size and where pkt_ether_type is

// What prepareLbData() configures for the base fixtures (KatranTestProvision.cpp:86-105, 108-210; FIXTURES-SPEC.md
// 2.2, 2.3): provision.txt must be exactly this, VIP numbers 0 to 10 and real numbers 1 to 6 in this order.
static const struct { const char *addr; u16 port; u8 proto; u32 flags[2]; const char *members; } want_vip[NVIP] = {
    {"10.200.1.1", 80, 17, {0, 2}, "1 2 3"}, {"10.200.1.1", 80, 6, {0, 2}, "1 2 3"}, {"10.200.1.2", 0, 6, {0, 2}, "1 2 3"},
    {"10.200.1.4", 0, 6, {8, 10}, "1 2 3"}, {"10.200.1.3", 80, 6, {0, 0}, "4 5 6"}, {"fc00:1::1", 80, 6, {0, 2}, "4 5 6"},
    {"10.200.1.5", 443, 17, {4, 6}, "1 2 3"}, {"fc00:1::2", 443, 17, {4, 6}, "4 5 6"}, {"10.200.1.6", 80, 17, {512, 514}, "1 2 3"},
    {"10.200.1.99", 80, 6, {0, 0}, ""}, {"fc00:1::11", 80, 17, {0, 0}, ""}};
static const char *want_real[NREAL] = {"10.0.0.1", "10.0.0.2", "10.0.0.3", "fc00::1", "fc00::2", "fc00::3"};
static const u32 want_quic[NQUIC][2] = {{1022, 1}, {1023, 2}, {1025, 3}, {1024, 4}, {1026, 5}, {1027, 6}, {0x030000 | 1022, 1},
    {0x030000 | 1023, 2}, {0x030000 | 1025, 3}, {0x030000 | 1024, 4}, {0x030000 | 1026, 5}, {0x030000 | 1027, 6}};
static const u32 want_down[2] = {8, 1};             // VIP 10.200.1.6:80 UDP, real 10.0.0.1
static const u8 want_mac[6] = {0, 0, 0xde, 0xad, 0xbe, 0xaf};
static int addr(const char *s, u8 *a);
static void check_provisioning(void) {
    u8 a[16];
    if (memcmp(mac, want_mac, 6)) DIE("provision.txt: not the MAC of the base fixtures' configuration");
    for (int r = 0; r < NREAL; r++) {
        int v6 = addr(want_real[r], a);
        if (real[r].num != (u32)r + 1 || real[r].v6 != v6 || memcmp(real[r].a, a, 16)) DIE("provision.txt: real %d is not %s", r + 1, want_real[r]);
    }
    for (int v = 0; v < NVIP; v++) {
        char m[64] = ""; size_t o = 0; int v6 = addr(want_vip[v].addr, a);
        for (int i = 0; i < vip[v].nm; i++) o += snprintf(m + o, sizeof m - o, "%s%u", i ? " " : "", vip[v].m[i]);
        if (vip[v].v6 != v6 || memcmp(vip[v].a, a, 16) || vip[v].port != want_vip[v].port || vip[v].proto != want_vip[v].proto ||
            vip[v].flags[0] != want_vip[v].flags[0] || vip[v].flags[1] != want_vip[v].flags[1] || strcmp(m, want_vip[v].members))
            DIE("provision.txt: VIP %d is not %s:%u/%u, flags %u/%u, reals %s", v, want_vip[v].addr, want_vip[v].port, want_vip[v].proto,
                want_vip[v].flags[0], want_vip[v].flags[1], *want_vip[v].members ? want_vip[v].members : "none");
    }
    for (int q = 0; q < NQUIC; q++) {
        int found = 0;
        for (int i = 0; i < nquic; i++) found |= quic[i][0] == want_quic[q][0] && quic[i][1] == want_quic[q][1];
        if (!found) DIE("provision.txt: no server id %u for real %u", want_quic[q][0], want_quic[q][1]);
    }
    if (down[0][0] != want_down[0] || down[0][1] != want_down[1]) DIE("provision.txt: the down real is not real 1 of VIP 8");
}

static const char *verdict(u32 r) { static const char *v[] = {"ABORTED", "DROP", "PASS", "TX", "REDIRECT"}; return r < 5 ? v[r] : "?"; }
static u64 unum(const char *s, u64 max, const char *what) {   // a decimal number up to max, or stop
    u64 v = 0;
    if (!s || !*s) DIE("%s: no number", what);
    for (const char *c = s; *c; c++) {
        if (*c < '0' || *c > '9') DIE("%s: not a number: %s", what, s);
        u64 digit = (u64)(*c - '0');
        if (v > max / 10 || (v == max / 10 && digit > max % 10)) DIE("%s: out of range: %s", what, s);
        v = v * 10 + digit;
    }
    return v;
}
static int addr(const char *s, u8 *a) { memset(a, 0, 16); if (inet_pton(AF_INET, s, a) == 1) return 0; if (inet_pton(AF_INET6, s, a) == 1) return 1; DIE("not an address: %s", s); }
static const char *ntop(const u8 *a, int v6) { static char b[4][INET6_ADDRSTRLEN]; static int i; i = (i + 1) & 3; inet_ntop(v6 ? AF_INET6 : AF_INET, a, b[i], sizeof b[i]); return b[i]; }
static struct realc *realnum(u32 n) { for (int i = 0; i < nreal; i++) if (real[i].num == n) return &real[i]; return NULL; }
static int nib(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; }
static u8 *unhex(const char *s, u32 *len) {   // lower-case hex, a packet of 14 to MAXIN bytes
    size_t n = strlen(s);
    if (n % 2 || n / 2 < 14 || n / 2 > MAXIN) DIE("fixtures.txt: a packet of %zu hex digits", n);
    u8 *b = malloc(n / 2); if (!b) DIE("out of memory");
    for (size_t i = 0; i < n / 2; i++) {
        int hi = nib(s[2 * i]), lo = nib(s[2 * i + 1]);
        if (hi < 0 || lo < 0) DIE("fixtures.txt: not hex: %.16s", s + 2 * i);
        b[i] = hi << 4 | lo;
    }
    *len = n / 2; return b;
}
static FILE *open_in(const char *dir, const char *name) {
    char p[4096]; if ((size_t)snprintf(p, sizeof p, "%s/%s", dir, name) >= sizeof p) DIE("path too long");
    FILE *f = fopen(p, "r"); if (!f) DIE("cannot open %s", p); return f;
}
static int getl(char **line, size_t *cap, FILE *f) {   // a line of printable ASCII without its newline
    ssize_t n = getline(line, cap, f);
    if (n <= 0) return 0;
    if ((*line)[n - 1] != '\n') DIE("a line without a newline at the end");
    (*line)[--n] = 0;
    for (ssize_t i = 0; i < n; i++) if ((unsigned char)(*line)[i] < 0x20 || (unsigned char)(*line)[i] > 0x7e) DIE("a line with a control character");
    return 1;
}
static int words(char *s, char **w, int max) {
    int n = 0; char *save;
    for (char *t = strtok_r(s, " ", &save); t; t = strtok_r(NULL, " ", &save)) { if (n == max) return max + 1; w[n++] = t; }
    return n;
}
static void load_data(const char *dir) {
    char *line = NULL, *w[8]; size_t cap = 0; FILE *f = open_in(dir, "fixtures.txt");
    while (getl(&line, &cap, f)) {
        if (line[0] == '#') continue;
        char *t[4], *p = line;
        for (int j = 0; j < 4; j++) { t[j] = p; if (!(p = strchr(p, ' '))) DIE("fixtures.txt: a short line"); *p++ = 0; }
        if (nfx == NFX) DIE("fixtures.txt: more than %d fixtures", NFX);
        struct fixture *x = &fx[nfx++];
        x->n = unum(t[0], NFX, "fixture number"); x->ret = unum(t[1], 4, "fixture action");
        if (x->n != nfx) DIE("fixtures.txt: fixture %d out of order", x->n);
        if (x->ret != XDP_TX && x->ret != XDP_PASS && x->ret != XDP_DROP) DIE("fixtures.txt: #%d expects %s", x->n, verdict(x->ret));
        x->in = unhex(t[2], &x->inlen); x->out = unhex(t[3], &x->outlen);
        if (!*p || strlen(p) >= sizeof x->desc) DIE("fixtures.txt: #%d: description", x->n);
        strcpy(x->desc, p);
    }
    fclose(f); f = open_in(dir, "provision.txt");
    while (getl(&line, &cap, f)) {
        if (line[0] == '#') continue;
        int n = words(line, w, 8);
        if (n == 2 && !strcmp(w[0], "mac")) {
            const char *s = w[1];
            if (strlen(s) != 17 || nmac++) DIE("provision.txt: mac");
            for (int i = 0; i < 6; i++) {
                int hi = nib(s[3 * i]), lo = nib(s[3 * i + 1]);
                if (hi < 0 || lo < 0 || (i < 5 && s[3 * i + 2] != ':')) DIE("provision.txt: mac");
                mac[i] = hi << 4 | lo;
            }
        } else if (n == 4 && !strcmp(w[0], "real")) {
            if (nreal == NREAL) DIE("provision.txt: more than %d reals", NREAL);
            struct realc *x = &real[nreal]; x->num = unum(w[1], 4095, "real number");
            if (!x->num || realnum(x->num) || strlen(w[2]) >= sizeof x->addr) DIE("provision.txt: real %s", w[1]);
            snprintf(x->addr, sizeof x->addr, "%s", w[2]); x->v6 = addr(w[2], x->a); x->flags = unum(w[3], 1, "real flags");
            for (int i = 0; i < nreal; i++) if (!memcmp(real[i].a, x->a, 16) && real[i].v6 == x->v6) DIE("provision.txt: real %s twice", w[2]);
            if (x->flags != (u8)x->v6) DIE("provision.txt: real %u: flags %u for its address family", x->num, x->flags);
            nreal++;
        } else if (n == 7 && !strcmp(w[0], "vip")) {
            if (nvip == NVIP) DIE("provision.txt: more than %d VIPs", NVIP);
            struct vipc *x = &vip[nvip]; x->num = unum(w[1], MAX_VIPS - 1, "VIP number");
            if (x->num != (u32)nvip || strlen(w[2]) >= sizeof x->addr) DIE("provision.txt: VIP %s out of order", w[1]);
            snprintf(x->addr, sizeof x->addr, "%s", w[2]); x->v6 = addr(w[2], x->a);
            x->port = unum(w[3], 65535, "VIP port"); x->proto = unum(w[4], 255, "VIP protocol");
            x->flags[0] = unum(w[5], 0xffffffffULL, "VIP flags"); x->flags[1] = unum(w[6], 0xffffffffULL, "VIP flags");
            for (int i = 0; i < nvip; i++)
                if (vip[i].v6 == x->v6 && !memcmp(vip[i].a, x->a, 16) && vip[i].port == x->port && vip[i].proto == x->proto) DIE("provision.txt: VIP %s twice", w[1]);
            nvip++;
        } else if (n == 3 && !strcmp(w[0], "member")) {
            u32 v = unum(w[1], MAX_VIPS - 1, "member VIP"), r = unum(w[2], 4095, "member real");
            if (v >= (u32)nvip || vip[v].nm == MAXM || !realnum(r)) DIE("provision.txt: member %u %u", v, r);
            for (int i = 0; i < vip[v].nm; i++) if (vip[v].m[i] == r) DIE("provision.txt: member %u %u twice", v, r);
            vip[v].m[vip[v].nm++] = r;
        } else if (n == 3 && !strcmp(w[0], "quic")) {
            if (nquic == NQUIC) DIE("provision.txt: more than %d server ids", NQUIC);
            u32 id = unum(w[1], 0x00fffffe - 1, "server id"), r = unum(w[2], 4095, "server id real");
            if (!id || !realnum(r)) DIE("provision.txt: server id %u", id);
            for (int i = 0; i < nquic; i++) if (quic[i][0] == id) DIE("provision.txt: server id %u twice", id);
            quic[nquic][0] = id; quic[nquic++][1] = r;
        } else if (n == 3 && !strcmp(w[0], "down")) {
            if (ndown == NDOWN) DIE("provision.txt: more than %d down reals", NDOWN);
            u32 v = unum(w[1], MAX_VIPS - 1, "down VIP"), r = unum(w[2], 4095, "down real");
            if (v >= (u32)nvip || !realnum(r)) DIE("provision.txt: down %u %u", v, r);
            down[ndown][0] = v; down[ndown++][1] = r;
        } else if (n == 4 && !strcmp(w[0], "upstream-real-stats")) {
            if (nureal == NREAL || strlen(w[1]) >= sizeof ureal[0].addr) DIE("provision.txt: upstream-real-stats");
            snprintf(ureal[nureal].addr, sizeof ureal[0].addr, "%s", w[1]);
            ureal[nureal].pkts = unum(w[2], 1000000, "upstream packets"); ureal[nureal++].bytes = unum(w[3], 100000000, "upstream bytes");
        } else DIE("provision.txt: cannot read a line");
    }
    fclose(f);
    if (nfx != NFX || nvip != NVIP || nreal != NREAL || nquic != NQUIC || ndown != NDOWN || nureal != NREAL || nmac != 1)
        DIE("the data has %d fixtures, %d VIPs, %d reals, %d server ids, %d down reals, %d upstream real counts, %d MACs; "
            "the base fixtures' configuration has %d, %d, %d, %d, %d, %d, 1", nfx, nvip, nreal, nquic, ndown, nureal, nmac,
            NFX, NVIP, NREAL, NQUIC, NDOWN, NREAL);
    check_provisioning();
    f = open_in(dir, "rings.bin");
    size_t n = (size_t)nvip * RING; rings = malloc(n * 4);
    if (!rings || fread(rings, 4, n, f) != n || fgetc(f) != EOF) DIE("rings.bin does not hold %d rings", nvip);
    fclose(f);
    for (int v = 0; v < nvip; v++) for (u32 j = 0; j < RING; j++) {
        u32 x = rings[(size_t)v * RING + j]; int ok = vip[v].nm == 0 ? x == 0 : 0;
        for (int m = 0; m < vip[v].nm; m++) ok |= x == vip[v].m[m];
        if (!ok) DIE("rings.bin: VIP %d position %u holds %u, not one of its reals", v, j, x);
    }
    f = open_in(dir, "p4-xdp2tc.txt");
    if (!getl(&line, &cap, f) || words(line, w, 8) != 3 || strcmp(w[0], "xdp2tc_metadata") || getl(&line, &cap, f)) DIE("p4-xdp2tc.txt");
    ho_size = unum(w[1], PKT, "xdp2tc_metadata size"); ho_off = unum(w[2], PKT, "pkt_ether_type offset");
    if (ho_off + 2 > ho_size) DIE("p4-xdp2tc.txt: pkt_ether_type outside the struct");
    fclose(f); free(line);
}

// ---- Katran's expected counting in the fixture run, per fixture, besides XDP_TOTAL and the counter of its
// action: what balancer.bpf.c (process_packet, get_packet_dst, connection_table_lookup,
// check_and_update_real_index_in_lru) and pckt_parsing.h (parse_quic) count for it after the fixtures before it.
// vip: LRU_CNTRS v1 (a packet to a VIP), fb: FALLBACK_LRU_CNTR v1 (fallback_cache, no per-CPU LRU),
// miss: LRU_CNTRS v2, syn/nonsyn: LRU_MISS_CNTR v1/v2; the rest are fields of lb_quic_packets_stats.
// #24, #25, #28: QUIC Initial and 0-RTT fall back to the ring. #26, #27, #30: CID v1 ids 1024 and 1026 (server_id_map),
// the LRU entry of the flow moves to the id's real (mismatch) or has it (match). #31, #35: ids 1092 and 197700
// have no mapping (array value 0). #32: id 0. #34: CID v2 id 197634. #37: CID v3 id 1024. #38: CID v3 with the top
// bit set is no id. #29: too short for a connection id.
enum { C_VIP, C_MISS, C_SYN, C_NONSYN, C_FB, C_CH, C_INITIAL, C_INVALID, C_CID, C_UNKNOWN, C_V0, C_V1, C_V2, C_V3, C_MATCH,
       C_MISMATCH, C_NOTFOUND, C_ZERO, C_XDP, C_TX, C_DROP, C_PASS, NAMED };
static const char *cname[NAMED] = {"vip", "miss", "syn", "nonsyn", "fb", "ch", "initial", "invalid", "cid", "unknown", "v0",
                                   "v1", "v2", "v3", "match", "mismatch", "notfound", "zero", "xdp", "tx", "drop", "pass"};
static const char *expect_fixture[NFX + 1] = {
    [1] = "vip fb miss", [2] = "vip fb miss nonsyn", [3] = "vip fb", [4] = "vip fb miss nonsyn", [5] = "vip fb miss nonsyn",
    [6] = "vip fb miss nonsyn", [7] = "vip fb", [10] = "vip fb miss syn", [11] = "vip fb miss syn", [18] = "vip fb",
    [19] = "vip fb miss nonsyn", [20] = "vip fb miss nonsyn", [24] = "vip fb miss initial", [25] = "vip fb initial",
    [26] = "vip fb v1 mismatch cid", [27] = "vip fb v1 match cid", [28] = "vip fb miss initial", [29] = "vip fb ch",
    [30] = "vip fb v1 mismatch cid", [31] = "vip fb v1 invalid ch", [32] = "vip fb zero ch", [34] = "vip fb v2 match cid",
    [35] = "vip fb v2 invalid ch", [36] = "vip fb miss", [37] = "vip fb v3 mismatch cid", [38] = "vip fb ch"};
// In the perf configuration (prepareLbData(lb, true)), per call, once a warm-up call has settled the flow's state:
// F_LRU_BYPASS sends every packet to the ring, an LRU miss each time, but on 10.200.1.3:80 (#5), whose VIP keeps its
// LRU: a hit. A QUIC packet with a mapped server id goes to its real and finds it in the flow's LRU entry (match).
// #10 and #11, ICMP errors, count as the SYNs of the flows they quote. Not for the fixtures that are not timed for
// Katran (#29, #31, #32, #35, #38).
static const char *expect_perf[NFX + 1] = {
    [1] = "vip fb miss", [2] = "vip fb miss nonsyn", [3] = "vip fb miss nonsyn", [4] = "vip fb miss nonsyn", [5] = "vip fb",
    [6] = "vip fb miss nonsyn", [7] = "vip fb miss nonsyn", [10] = "vip fb miss syn", [11] = "vip fb miss syn",
    [18] = "vip fb miss nonsyn", [19] = "vip fb miss nonsyn", [20] = "vip fb miss nonsyn", [24] = "vip fb miss initial",
    [25] = "vip fb miss initial", [26] = "vip fb v1 match cid", [27] = "vip fb v1 match cid", [28] = "vip fb miss initial",
    [30] = "vip fb v1 match cid", [34] = "vip fb v2 match cid", [36] = "vip fb miss", [37] = "vip fb v3 match cid"};
static void expected_counts(const struct fixture *f, long *e, const char **table) {
    memset(e, 0, NAMED * sizeof *e);
    e[C_XDP] = 1; e[f->ret == XDP_TX ? C_TX : f->ret == XDP_DROP ? C_DROP : C_PASS] = 1;
    char s[128]; snprintf(s, sizeof s, "%s", table[f->n] ? table[f->n] : ""); char *save;
    for (char *t = strtok_r(s, " ", &save); t; t = strtok_r(NULL, " ", &save)) {
        int k = 0; while (k < NAMED && strcmp(cname[k], t)) k++;
        if (k == NAMED) DIE("unknown counter %s", t);
        e[k] = 1;
    }
}
static void counted(const long *d, char *b, size_t n) {   // the named counters that changed
    size_t o = 0; b[0] = 0;
    for (int k = 0; k < NAMED; k++) if (d[k] && o < n) o += snprintf(b + o, n - o, "%s%s%+ld", o ? " " : "", cname[k], d[k]);
    if (!o) snprintf(b, n, "nothing");
}

// Katran's outputs in the perf configuration for the fixtures whose expected packet depends on Katran's LRU:
// with F_LRU_BYPASS the flow is not looked up in the LRU, so these QUIC packets without a usable server id go to the
// flow's hash-ring choice, which is what #24 (an LRU miss of the same flow) expects: the same outer header.
static const int skip_perf[] = {29, 31, 32, 35, 38};
#define ALT_FROM 24
static int is_skip(int n) { for (size_t i = 0; i < sizeof skip_perf / sizeof *skip_perf; i++) if (skip_perf[i] == n) return 1; return 0; }
static u32 fold(const u8 *b, int n) { u32 s = 0; for (int i = 0; i < n; i += 2) s += b[i] << 8 | b[i + 1]; while (s >> 16) s = (s & 0xffff) + (s >> 16); return s; }
static u32 alternate(const struct fixture *f, u8 *o) {
    const struct fixture *t = &fx[ALT_FROM - 1];
    memcpy(o, t->out, 34); memcpy(o + 34, f->in + 14, f->inlen - 14);
    u16 tot = f->inlen - 14 + 20, c;
    o[16] = tot >> 8; o[17] = tot; o[24] = o[25] = 0; c = ~fold(o + 14, 20); o[24] = c >> 8; o[25] = c;
    return f->inlen + 20;
}

// ---- how the P4 port should handle each fixture, from katran.p4 (p4c #6280 at e960c4e638) and the XDP code that
// p4c-ebpf makes of it, as seen by BPF_PROG_TEST_RUN of the XDP program alone.
// E: the same verdict and output as Katran. N: the same outcome, normalized to how the P4 port's XDP stage reports it:
//  - forwarded: it keeps the Ethernet header, takes the outer source from its table, picks the server with its
//    ActionSelector's CRC32 and returns XDP_REDIRECT to the port it came in on;
//  - dropped: XDP_ABORTED, which p4c's PSA deparser returns for a packet marked to drop (ebpfPsaDeparser.cpp; its
//    error paths return XDP_ABORTED too, which this cannot tell apart);
//  - to the kernel: XDP_PASS with the EtherType set to 0x0800 and the original in xdp2tc_shared_map (checked), for the
//    P4 port's TC program to put back (ebpfPipeline.cpp; the TC program is not run here).
// U: Katran does something that the P4 port does not have. No equivalence is claimed; the result is compared, as a
// diagnostic, with what katran.p4's own rules give (p4_model).
static const char p4class[] = "?NNNNUNNUUUUNNNENNUUUENNUUUUUUUUUUUUUUU";
static const char *p4missing(int n) {
    switch (n) {
    case 5: return "IPv4 VIP with IPv6 servers (IPv4 in IPv6)";
    case 8: case 9: return "answering ICMP echo requests";
    case 10: case 11: return "ICMP errors for the flow they quote";
    case 18: return "connection table (this fixture is an LRU hit)";
    case 19: case 20: return "hashing the destination port only";
    case 33: return "dropping packets larger than MAX_PCKT_SIZE";
    case 36: return "UDP flow migration (down reals)";
    default: return n >= 24 && n <= 38 ? "QUIC: connection IDs, server IDs and their LRU use" : "?";
    }
}
static const u8 p4src4[4] = {172, 16, 7, 7}, p4src6[16] = {0xfc, 0, 0, 2, [15] = 7};   // as run.sh programs it

static int vip_find(int v6, const u8 *dst, u16 port, u8 proto) {
    for (int v = 0; v < nvip; v++) if (vip[v].v6 == v6 && !memcmp(vip[v].a, dst, v6 ? 16 : 4) && vip[v].port == port && vip[v].proto == proto) return v;
    return -1;
}
// The VIP of a fixture's input packet, as Katran's lookup_vip: the exact port, then port 0. An ICMP error (parse_icmp:
// IPv4 destination unreachable quoting an IPv4 header without options; parse_icmpv6: packet too big or destination
// unreachable) is looked up by the flow it quotes, reversed: the quoted source address and port (parse_tcp, parse_udp).
static int fixture_vip(const struct fixture *f) {
    const u8 *p = f->in, *dst; u32 n = f->inlen, l4; int v6; u8 proto; u16 port = 0;
    if (p[12] == 8 && p[13] == 0 && n >= 34) {
        v6 = 0; proto = p[23]; dst = p + 30; l4 = 14 + (p[14] & 15) * 4;
        if (proto == 1) {   // ICMP
            if (n < l4 + 8 + 20 || p[l4] != 3 || (p[l4 + 8] & 15) != 5) return -1;
            const u8 *q = p + l4 + 8; proto = q[9]; dst = q + 12; l4 += 8 + 20;
            if ((proto == 6 || proto == 17) && n >= l4 + 2) port = p[l4] << 8 | p[l4 + 1];
        } else if ((proto == 6 || proto == 17) && n >= l4 + 4) port = p[l4 + 2] << 8 | p[l4 + 3];
    } else if (p[12] == 0x86 && p[13] == 0xdd && n >= 54) {
        v6 = 1; proto = p[20]; dst = p + 38; l4 = 54;
        if (proto == 58) {   // ICMPv6
            if (n < 54 + 8 + 40 || (p[54] != 1 && p[54] != 2)) return -1;
            const u8 *q = p + 62; proto = q[6]; dst = q + 8; l4 = 102;
            if ((proto == 6 || proto == 17) && n >= l4 + 2) port = p[l4] << 8 | p[l4 + 1];
        } else if ((proto == 6 || proto == 17) && n >= l4 + 4) port = p[l4 + 2] << 8 | p[l4 + 3];
    } else return -1;
    int v = vip_find(v6, dst, port, proto);
    return v >= 0 ? v : vip_find(v6, dst, 0, proto);
}
// Katran's per-real byte count of a packet (pkt_bytes, parse_l3_headers): IPv4 total length, IPv6 payload length.
static u32 pkt_bytes(const struct fixture *f) {
    const u8 *p = f->in;
    if (p[12] == 8 && p[13] == 0 && f->inlen >= 34) return p[16] << 8 | p[17];
    if (p[12] == 0x86 && p[13] == 0xdd && f->inlen >= 54) return p[18] << 8 | p[19];
    return 0;
}
// Katran's flow key of a TCP or UDP packet to a VIP, as it keys its LRU (parse_tcp/parse_udp, lookup_vip: a VIP for
// all ports drops the destination port; process_packet: F_HASH_NO_SRC_PORT drops the source port).
static int flow_of(const struct fixture *f, int v, struct flow_key *k) {
    const u8 *p = f->in, *ip = p + 14; int v6 = vip[v].v6, l4 = v6 ? 54 : 14 + (ip[0] & 15) * 4; u8 proto = v6 ? ip[6] : ip[9];
    if ((proto != 6 && proto != 17) || f->inlen < (u32)l4 + 4) return 0;
    memset(k, 0, sizeof *k);
    memcpy(k->src, ip + (v6 ? 8 : 12), v6 ? 16 : 4); memcpy(k->dst, ip + (v6 ? 24 : 16), v6 ? 16 : 4);
    memcpy(&k->port[0], p + l4, 2); memcpy(&k->port[1], p + l4 + 2, 2); k->proto = proto;
    if (vip[v].port == 0 && !(vip[v].flags[0] & (F_HASH_DPORT_ONLY | F_HASH_SRC_DST_PORT))) k->port[1] = 0;
    if (vip[v].flags[0] & F_HASH_NO_SRC_PORT) k->port[0] = 0;
    return 1;
}
// The server of an encapsulated output packet (a real number), or 0.
static u32 out_real(const struct fixture *f) {
    for (int r = 0; r < nreal; r++) {
        const struct realc *x = &real[r]; u32 h = x->v6 ? 40 : 20;
        if (f->ret == XDP_TX && f->outlen == f->inlen + h && f->out[12] == (x->v6 ? 0x86 : 8) && !memcmp(f->out + (x->v6 ? 38 : 30), x->a, x->v6 ? 16 : 4)) return x->num;
    }
    return 0;
}
static int is_member(const struct vipc *v, const u8 *a, int v6) {
    for (int m = 0; m < v->nm; m++) { struct realc *r = realnum(v->m[m]); if (r->v6 == v6 && !memcmp(r->a, a, v6 ? 16 : 4)) return 1; }
    return 0;
}
static int has_group(const struct vipc *v) {   // run.sh makes a group for a VIP whose servers have its family
    if (!v->nm) return 0;
    for (int m = 0; m < v->nm; m++) if (realnum(v->m[m])->v6 != v->v6) return 0;
    return 1;
}
// What katran.p4 does with a packet by its own rules: drops first, the VIP tables with the parser's ports (the
// first TCP or UDP header, inside IP in IP too; 0 otherwise), then forwarding if run.sh gave the VIP a group.
enum { M_PASS, M_DROP, M_FWD };
static const char *mname[] = {"to the kernel", "dropped", "forwarded"};
static int p4_model(const struct fixture *f, int *vi) {
    const u8 *p = f->in; u32 n = f->inlen; int v6, l4 = 0; u8 proto, inner = 0; u16 port = 0; const u8 *dst;
    *vi = -1;
    if (p[12] == 8 && p[13] == 0) {
        if (n < 34) return M_DROP;   // the parser cannot extract the IPv4 header: a parser error drops
        v6 = 0; proto = p[23]; dst = p + 30;
        if ((p[14] & 15) != 5 || (p[20] & 0x20) || ((p[20] & 0x1f) << 8 | p[21])) return M_DROP;
        if (proto == 4) { if (n < 54) return M_DROP; inner = p[43]; l4 = 54; } else { inner = proto; l4 = 34; }
    } else if (p[12] == 0x86 && p[13] == 0xdd) {
        if (n < 54) return M_DROP;
        v6 = 1; proto = p[20]; dst = p + 38;
        if (proto == 44) return M_DROP;
        if (proto == 41) { if (n < 94) return M_DROP; inner = p[60]; l4 = 94; } else { inner = proto; l4 = 54; }
    } else return M_PASS;
    if (inner == 6 || inner == 17) { if (n < (u32)l4 + (inner == 6 ? 20 : 8)) return M_DROP; port = p[l4 + 2] << 8 | p[l4 + 3]; }
    else if ((inner == 1 || inner == 58) && n < (u32)l4 + 4) return M_DROP;
    int v = vip_find(v6, dst, port, proto); if (v < 0) v = vip_find(v6, dst, 0, proto);
    *vi = v;
    return v < 0 ? M_PASS : has_group(&vip[v]) ? M_FWD : M_DROP;
}
static int p4_forward_ok(const struct fixture *f, int vi, const u8 *o, u32 olen, u32 ret, char *why, size_t wl, char *server) {
    const u8 *in = f->in + 14, *x = o + 14;
    if (vi < 0 || !has_group(&vip[vi])) { snprintf(why, wl, "no VIP with a group for this packet"); return 0; }
    const struct vipc *v = &vip[vi]; u32 h = v->v6 ? 40 : 20;
    if (ret != XDP_REDIRECT) { snprintf(why, wl, "verdict %s, not REDIRECT", verdict(ret)); return 0; }
    if (olen != f->inlen + h) { snprintf(why, wl, "%u bytes, not %u", olen, f->inlen + h); return 0; }
    if (memcmp(o, f->in, 14)) { snprintf(why, wl, "the Ethernet header changed"); return 0; }
    if (memcmp(o + 14 + h, in, f->inlen - 14)) { snprintf(why, wl, "the inner packet changed"); return 0; }
    if ((in[0] >> 4) != (v->v6 ? 6 : 4) || f->inlen < 14 + h) { snprintf(why, wl, "the packet is not IPv%d", v->v6 ? 6 : 4); return 0; }
    if (!v->v6) {
        if (x[0] != 0x45 || x[1] != in[1] || (x[2] << 8 | x[3]) != (in[2] << 8 | in[3]) + 20 || x[4] || x[5] || x[6] || x[7] ||
            x[8] != 64 || x[9] != 4 || fold(x, 20) != 0xffff || memcmp(x + 12, p4src4, 4)) {
            snprintf(why, wl, "wrong outer IPv4 header"); return 0;
        }
        if (!is_member(v, x + 16, 0)) { snprintf(why, wl, "%s is not a server of VIP %u", ntop(x + 16, 0), v->num); return 0; }
        snprintf(server, 64, "%s", ntop(x + 16, 0));
    } else {
        if (x[0] >> 4 != 6 || ((x[0] & 15) << 4 | x[1] >> 4) != ((in[0] & 15) << 4 | in[1] >> 4) || (x[1] & 15) || x[2] || x[3] ||
            (u32)(x[4] << 8 | x[5]) != f->inlen - 14 || x[6] != 41 || x[7] != 64 || memcmp(x + 8, p4src6, 16)) {
            snprintf(why, wl, "wrong outer IPv6 header"); return 0;
        }
        if (!is_member(v, x + 24, 1)) { snprintf(why, wl, "%s is not a server of VIP %u", ntop(x + 24, 1), v->num); return 0; }
        snprintf(server, 64, "%s", ntop(x + 24, 1));
    }
    snprintf(why, wl, "forwarded: IPv%d encapsulation to %s", v->v6 ? 6 : 4, server);
    return 1;
}
static int ether_0800(const struct fixture *f, const u8 *o, u32 olen) {   // unchanged but for the EtherType, 0x0800
    return olen == f->inlen && !memcmp(o, f->in, 12) && o[12] == 8 && !o[13] && !memcmp(o + 14, f->in + 14, olen - 14);
}
// The P4 port's result against a model outcome (M_*): forwarded to a server of the VIP, dropped (ABORTED, unchanged),
// or to the kernel (PASS, unchanged but for the EtherType 0x0800). The xdp2tc handoff is checked by the caller.
static int p4_outcome_ok(int m, const struct fixture *f, int vi, const u8 *o, u32 olen, u32 ret, char *why, size_t wl, char *server) {
    if (m == M_FWD) return p4_forward_ok(f, vi, o, olen, ret, why, wl, server);
    if (m == M_DROP) {
        if (ret == XDP_ABORTED && olen == f->inlen && !memcmp(o, f->in, olen)) { snprintf(why, wl, "dropped: ABORTED, packet unchanged"); return 1; }
        snprintf(why, wl, "not dropped as the P4 port drops (ABORTED, packet unchanged)"); return 0;
    }
    if (ret == XDP_PASS && ether_0800(f, o, olen)) { snprintf(why, wl, "to the kernel: PASS, packet unchanged but for the EtherType, 0x0800"); return 1; }
    snprintf(why, wl, "not passed as the P4 port passes (PASS, packet unchanged but for the EtherType, 0x0800)"); return 0;
}
static int kind_of(u32 katran_ret) { return katran_ret == XDP_TX ? M_FWD : katran_ret == XDP_DROP ? M_DROP : M_PASS; }
static void describe(const struct fixture *f, const u8 *o, u32 olen, u32 ret, char *b, size_t n) {
    if (olen == f->inlen && !memcmp(o, f->in, olen)) snprintf(b, n, "%s, packet unchanged", verdict(ret));
    else if (olen >= 14 && ether_0800(f, o, olen)) snprintf(b, n, "%s, packet unchanged but for the EtherType, 0x0800", verdict(ret));
    else if (olen == f->inlen + 20 && o[12] == 8 && !o[13] && o[23] == 4) snprintf(b, n, "%s, IPv4 encapsulation to %s", verdict(ret), ntop(o + 30, 0));
    else if (olen == f->inlen + 40 && o[12] == 0x86 && (o[20] == 41 || o[20] == 4)) snprintf(b, n, "%s, IPv6 encapsulation to %s", verdict(ret), ntop(o + 38, 1));
    else snprintf(b, n, "%s, %u bytes", verdict(ret), olen);
}
static void hexdump(const char *what, const u8 *b, u32 n) { printf("      %s ", what); for (u32 i = 0; i < n; i++) printf("%02x", b[i]); printf("\n"); }
static void diff(const u8 *want, u32 wlen, u32 wret, const struct fixture *f, const u8 *o, u32 olen, u32 ret) {
    u32 i = 0; while (i < olen && i < wlen && o[i] == want[i]) i++;
    char d[160]; describe(f, o, olen, ret, d, sizeof d);
    printf("      expected %s, %u bytes; got %s; first difference at byte %u\n", verdict(wret), wlen, d, i);
    hexdump("expected", want, wlen); hexdump("got     ", o, olen);
}

// The check of class N itself: it must accept the P4 port's result for each class N fixture (for a forwarded packet,
// what forwarding_encap_v4 or forwarding_encap_v6 in katran.p4 make of it for a server of its VIP), and reject it with
// any other verdict, one byte short, or with bit 7 of any one byte flipped.
static int p4_selftest(void) {
    u8 o[PKT]; char why[200], s[64]; int bad = 0, n = 0, m = 0;
    for (int i = 0; i < nfx; i++) {
        const struct fixture *f = &fx[i]; int vi, k = kind_of(f->ret); u32 olen = f->inlen, ret = k == M_FWD ? XDP_REDIRECT : k == M_DROP ? XDP_ABORTED : XDP_PASS;
        if (p4class[f->n] != 'N') continue;
        p4_model(f, &vi);
        memcpy(o, f->in, f->inlen);
        if (k == M_PASS) { o[12] = 8; o[13] = 0; }
        if (k == M_FWD && (vi < 0 || !has_group(&vip[vi]))) { printf("  #%d: class N forwarding without a VIP with a group\n", f->n); bad = 1; continue; }
        if (k == M_FWD) {
            const struct vipc *v = &vip[vi]; const u8 *in = f->in + 14; u8 *x = o + 14; u32 h = v->v6 ? 40 : 20;
            if (f->inlen + h > sizeof o) DIE("#%d too long", f->n);
            olen = f->inlen + h; memset(x, 0, h); memcpy(x + h, in, f->inlen - 14);
            if (!v->v6) {
                u16 l = (in[2] << 8 | in[3]) + 20; x[0] = 0x45; x[1] = in[1]; x[2] = l >> 8; x[3] = l; x[8] = 64; x[9] = 4;
                memcpy(x + 12, p4src4, 4); memcpy(x + 16, realnum(v->m[0])->a, 4);
                u16 c = ~fold(x, 20); x[10] = c >> 8; x[11] = c;
            } else {
                u16 l = f->inlen - 14; x[0] = 0x60 | (in[0] & 15); x[1] = in[1] & 0xf0; x[4] = l >> 8; x[5] = l; x[6] = 41; x[7] = 64;
                memcpy(x + 8, p4src6, 16); memcpy(x + 24, realnum(v->m[0])->a, 16);
            }
        }
        n++;
        if (!p4_outcome_ok(k, f, vi, o, olen, ret, why, sizeof why, s)) printf("  the P4 check rejects a right packet for #%d: %s\n", f->n, why), bad = 1;
        for (u32 r = 0; r < 5; r++)
            if (r != ret && p4_outcome_ok(k, f, vi, o, olen, r, why, sizeof why, s)) printf("  the P4 check accepts #%d with verdict %s\n", f->n, verdict(r)), bad = 1;
        if (p4_outcome_ok(k, f, vi, o, olen - 1, ret, why, sizeof why, s)) printf("  the P4 check accepts #%d one byte short\n", f->n), bad = 1;
        for (u32 b = 0; b < olen; b++, m++) {
            o[b] ^= 0x80;
            if (p4_outcome_ok(k, f, vi, o, olen, ret, why, sizeof why, s)) printf("  the P4 check accepts #%d with byte %u changed\n", f->n, b), bad = 1;
            o[b] ^= 0x80;
        }
    }
    printf("P4 check (class N): accepts the P4 port's result for %d fixtures; rejects every other verdict, one byte short, and "
           "all %d single-bit (0x80) mutations, one per byte position\n", n, m);
    return bad || n != 13;
}

// ---- Katran's object and maps
struct katran { struct bpf_object *o; struct bpf_program *p; struct bpf_map *vip_map, *reals, *ch_rings, *ctl, *lru_mapping, *fallback,
                *stats, *quic_stats, *server_id, *down_map, *reals_stats, *vip_miss, *lru_miss, *sid_stats; };
static struct bpf_map *map(struct bpf_object *o, const char *name, enum bpf_map_type type, size_t k, size_t v, u32 max) {
    struct bpf_map *m = bpf_object__find_map_by_name(o, name);
    if (!m) DIE("no map %s", name);
    if (bpf_map__type(m) != type || bpf_map__key_size(m) != k || bpf_map__value_size(m) != v || bpf_map__max_entries(m) != max)
        DIE("map %s: type %d, sizes %u/%u, %u entries; expected %d, %zu/%zu, %u", name, bpf_map__type(m), bpf_map__key_size(m),
            bpf_map__value_size(m), bpf_map__max_entries(m), type, k, v, max);
    return m;
}
static void kopen(struct katran *k, const char *dir) {
    char path[4096]; struct bpf_program *p; struct bpf_map *m;
    if ((size_t)snprintf(path, sizeof path, "%s/katran.o", dir) >= sizeof path) DIE("path too long");
    if (!(k->o = bpf_object__open(path))) DIE("cannot open %s", path);
    k->p = NULL;
    bpf_object__for_each_program(p, k->o) {   // only balancer_ingress, as an XDP program
        int want = !strcmp(bpf_program__section_name(p), "xdp");
        bpf_program__set_autoload(p, want);
        if (want) { bpf_program__set_type(p, BPF_PROG_TYPE_XDP); bpf_program__set_expected_attach_type(p, 0); k->p = p; }
    }
    if (!k->p) DIE("no section xdp in %s", path);
    bpf_object__for_each_map(m, k->o) if (bpf_map__set_pin_path(m, NULL)) DIE("cannot unset the pin path");
    // The maps of the default build (balancer_maps.h, control_data_maps.h), as KatranLb uses them.
    k->vip_map = map(k->o, "vip_map", BPF_MAP_TYPE_HASH, sizeof(struct vip_definition), sizeof(struct vip_meta), MAX_VIPS);
    k->reals = map(k->o, "reals", BPF_MAP_TYPE_ARRAY, 4, sizeof(struct real_definition), 4096);
    k->ch_rings = map(k->o, "ch_rings", BPF_MAP_TYPE_ARRAY, 4, 4, MAX_VIPS * RING);
    k->ctl = map(k->o, "ctl_array", BPF_MAP_TYPE_ARRAY, 4, sizeof(struct ctl_value), 16);
    k->lru_mapping = map(k->o, "lru_mapping", BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 128);
    k->fallback = map(k->o, "fallback_cache", BPF_MAP_TYPE_LRU_HASH, sizeof(struct flow_key), sizeof(struct real_pos_lru), 1000);
    k->stats = map(k->o, "stats", BPF_MAP_TYPE_PERCPU_ARRAY, 4, sizeof(struct lb_stats), 2 * MAX_VIPS);
    k->quic_stats = map(k->o, "quic_stats_map", BPF_MAP_TYPE_PERCPU_ARRAY, 4, sizeof(struct quic_stats), 1);
    k->server_id = map(k->o, "server_id_map", BPF_MAP_TYPE_ARRAY, 4, 4, 0x00fffffe);
    k->down_map = map(k->o, "vip_to_down_reals_map", BPF_MAP_TYPE_HASH_OF_MAPS, sizeof(struct vip_definition), 4, MAX_VIPS);
    k->reals_stats = map(k->o, "reals_stats", BPF_MAP_TYPE_PERCPU_ARRAY, 4, sizeof(struct lb_stats), 4096);
    k->vip_miss = map(k->o, "vip_miss_stats", BPF_MAP_TYPE_ARRAY, 4, sizeof(struct vip_definition), 1);
    k->lru_miss = map(k->o, "lru_miss_stats", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 4, 4096);
    k->sid_stats = map(k->o, "server_id_stats", BPF_MAP_TYPE_PERCPU_ARRAY, 4, sizeof(struct lb_stats), MAX_VIPS);
    // Maps of features that the fixtures' configuration does not have (katran_tester finds features by them).
    static const char *feature[] = {"decap_dst", "lpm_src_v4", "lpm_src_v6", "event_pipe", "global_lru_maps", "vip_lpm_map"};
    for (size_t i = 0; i < sizeof feature / sizeof *feature; i++)
        if (bpf_object__find_map_by_name(k->o, feature[i])) DIE("%s has map %s: not the default build", path, feature[i]);
}
static void set(struct bpf_map *m, const void *k, const void *v) { if (bpf_map_update_elem(bpf_map__fd(m), k, v, BPF_ANY)) DIE("cannot update map %s", bpf_map__name(m)); }
static void get(struct bpf_map *m, const void *k, void *v) { if (bpf_map_lookup_elem(bpf_map__fd(m), k, v)) DIE("cannot read map %s", bpf_map__name(m)); }
static struct vip_definition vipdef(const struct vipc *v) {
    struct vip_definition d; memset(&d, 0, sizeof d); memcpy(d.vip, v->a, v->v6 ? 16 : 4); d.port = htons(v->port); d.proto = v->proto; return d;
}
// profile 0: prepareLbData(lb) as in katran_tester's fixture run; 1: prepareLbData(lb, true) as in its perf run.
// What KatranLb writes (KatranLb.cpp: loadBpfProgs 859-925, addVip, updateRealsMap, programHashRing,
// modifyQuicRealsMapping, getOrCreateDownRealsInnerMapFd), then read back.
static void kload(struct katran *k, int profile) {
    if (bpf_object__load(k->o)) DIE("cannot load Katran");
    u32 zero = 0; struct ctl_value c; memset(&c, 0, sizeof c); memcpy(c.mac, mac, 6); set(k->ctl, &zero, &c);
    struct vip_definition none; memset(&none, 0, sizeof none); set(k->vip_miss, &zero, &none);
    for (int i = 0; i < nvip; i++) { struct vip_definition d = vipdef(&vip[i]); struct vip_meta m = {vip[i].flags[profile], vip[i].num}; set(k->vip_map, &d, &m); }
    for (int i = 0; i < nreal; i++) { struct real_definition r; memset(&r, 0, sizeof r); memcpy(r.dst, real[i].a, 16); r.flags = real[i].flags; set(k->reals, &real[i].num, &r); }
    u32 n = (u32)nvip * RING, *keys = malloc(n * 4); if (!keys) DIE("out of memory");
    for (u32 j = 0; j < n; j++) keys[j] = j;
    u32 count = n; if (bpf_map_update_batch(bpf_map__fd(k->ch_rings), keys, rings, &count, NULL) || count != n) DIE("cannot write ch_rings");
    for (int i = 0; i < nquic; i++) set(k->server_id, &quic[i][0], &quic[i][1]);
    for (int i = 0; i < ndown; i++) {
        LIBBPF_OPTS(bpf_map_create_opts, o, .map_flags = BPF_F_NO_PREALLOC);
        int inner = bpf_map_create(BPF_MAP_TYPE_HASH, "down_reals", 4, 1, 4096, &o); u8 dummy = 0;
        if (inner < 0 || bpf_map_update_elem(inner, &down[i][1], &dummy, BPF_ANY)) DIE("cannot make the down reals map");
        struct vip_definition d = vipdef(&vip[down[i][0]]); set(k->down_map, &d, &inner); close(inner);
    }
    // read back, all of it
    struct ctl_value c2; get(k->ctl, &zero, &c2); if (memcmp(c2.mac, mac, 6)) DIE("ctl_array");
    for (int i = 0; i < nvip; i++) { struct vip_definition d = vipdef(&vip[i]); struct vip_meta m; get(k->vip_map, &d, &m); if (m.vip_num != vip[i].num || m.flags != vip[i].flags[profile]) DIE("vip_map"); }
    for (int i = 0; i < nreal; i++) { struct real_definition r; get(k->reals, &real[i].num, &r); if (memcmp(r.dst, real[i].a, 16) || r.flags != real[i].flags) DIE("reals"); }
    for (u32 j = 0; j < n; j++) { u32 v; get(k->ch_rings, &j, &v); if (v != rings[j]) DIE("ch_rings position %u", j); }
    printf("server_id_map, read back:");
    for (int i = 0; i < nquic; i++) { u32 v; get(k->server_id, &quic[i][0], &v); if (v != quic[i][1]) DIE("server_id_map"); printf(" %u->%u", quic[i][0], v); }
    printf(" (%d ids)\n", nquic);
    for (int i = 0; i < ndown; i++) {
        struct vip_definition d = vipdef(&vip[down[i][0]]); u32 id; u8 v; get(k->down_map, &d, &id);
        int fd = bpf_map_get_fd_by_id(id); if (fd < 0 || bpf_map_lookup_elem(fd, &down[i][1], &v) || v) DIE("vip_to_down_reals_map"); close(fd);
    }
    free(keys);
    printf("Katran configured (%s): %d VIPs, %d reals, %d rings of %d positions, %d server ids, %d down real(s); maps read back\n",
           profile ? "perf run, prepareLbData(lb, true)" : "fixture run, prepareLbData(lb)", nvip, nreal, nvip, RING, nquic, ndown);
}
static int ncpu(void) { int n = libbpf_num_possible_cpus(); if (n < 1 || n > 4096 || n <= BENCH_CPU) DIE("cannot count the CPUs"); return n; }
static void pcpu(struct bpf_map *m, u32 key, u64 *sum, int nv, int per_cpu_u32) {   // the per-CPU values summed
    int n = ncpu(); size_t stride = per_cpu_u32 ? 8 : nv * 8; u8 *b = calloc(n, stride); if (!b) DIE("out of memory");
    get(m, &key, b);
    for (int j = 0; j < nv; j++) sum[j] = 0;
    for (int i = 0; i < n; i++) {
        if (per_cpu_u32) { u32 v; memcpy(&v, b + i * stride, 4); sum[0] += v; }
        else for (int j = 0; j < nv; j++) { u64 v; memcpy(&v, b + i * stride + j * 8, 8); sum[j] += v; }
    }
    free(b);
}
static struct lb_stats stat(struct bpf_map *m, u32 key) { u64 s[2]; pcpu(m, key, s, 2, 0); struct lb_stats r = {s[0], s[1]}; return r; }
// Katran's counters: the named ones, then all others these maps count (the per-VIP and global stats but
// NEW_CONN_RATE_CNTR, which is a rate and a time; per real; LRU misses per real; server-id routing per VIP).
enum { MAXC = 512 };
struct ctr { u64 v[MAXC]; int n; };
static void snapshot(struct katran *k, struct ctr *c) {
    u64 q[14], s[2]; int n = NAMED;
    pcpu(k->stats, MAX_VIPS + LRU_CNTRS, s, 2, 0); c->v[C_VIP] = s[0]; c->v[C_MISS] = s[1];
    pcpu(k->stats, MAX_VIPS + LRU_MISS_CNTR, s, 2, 0); c->v[C_SYN] = s[0]; c->v[C_NONSYN] = s[1];
    pcpu(k->stats, MAX_VIPS + FALLBACK_LRU_CNTR, s, 2, 0); c->v[C_FB] = s[0];
    pcpu(k->quic_stats, 0, q, 14, 0);   // the fields of struct quic_stats, in order; 3 is a sample, not a count
    u64 *x = &c->v[C_CH]; x[0] = q[0]; x[1] = q[1]; x[2] = q[2]; x[3] = q[4]; x[4] = q[5];
    for (int j = 0; j < 8; j++) x[5 + j] = q[6 + j];
    for (int a = 0; a < 4; a++) { pcpu(k->stats, MAX_VIPS + XDP_TOTAL_CNTR + a, s, 2, 0); c->v[C_XDP + a] = s[0]; }
    for (int v = 0; v < nvip; v++) { pcpu(k->stats, v, s, 2, 0); c->v[n++] = s[0]; c->v[n++] = s[1]; }
    for (int g = 0; g < 32; g++) { if (g == NEW_CONN_RATE_CNTR) continue; pcpu(k->stats, MAX_VIPS + g, s, 2, 0); c->v[n++] = s[0]; c->v[n++] = s[1]; }
    for (int r = 0; r < nreal; r++) {
        pcpu(k->reals_stats, real[r].num, s, 2, 0); c->v[n++] = s[0]; c->v[n++] = s[1];
        pcpu(k->lru_miss, real[r].num, s, 1, 1); c->v[n++] = s[0];
    }
    for (int v = 0; v < nvip; v++) { pcpu(k->sid_stats, v, s, 2, 0); c->v[n++] = s[0]; c->v[n++] = s[1]; }
    c->n = n;
}
static void named_delta(const struct ctr *a, const struct ctr *b, long *d) { for (int i = 0; i < NAMED; i++) d[i] = (long)(b->v[i] - a->v[i]); }
// Is Katran's flood check on, on the benchmark CPU (is_under_flood, balancer.bpf.c:42-67)?
static const char *flood(struct katran *k) {
    int n = ncpu(); struct lb_stats *b = calloc(n, sizeof *b); u32 key = MAX_VIPS + NEW_CONN_RATE_CNTR; struct timespec ts;
    if (!b) DIE("out of memory");
    get(k->stats, &key, b); clock_gettime(CLOCK_MONOTONIC, &ts);   // bpf_ktime_get_ns() is CLOCK_MONOTONIC
    u64 now = (u64)ts.tv_sec * 1000000000ULL + ts.tv_nsec; int on = b[BENCH_CPU].v1 > MAX_CONN_RATE && now - b[BENCH_CPU].v2 <= 1000000000ULL;
    free(b); return on ? "on" : "off";
}
static u32 cached_real(struct katran *k, const struct flow_key *key) {
    struct real_pos_lru v; return bpf_map_lookup_elem(bpf_map__fd(k->fallback), key, &v) ? 0 : v.pos;
}

static u32 run(int fd, const u8 *in, u32 len, u8 *out, u32 *olen, u32 *ret) {
    LIBBPF_OPTS(bpf_test_run_opts, o, .data_in = in, .data_size_in = len, .repeat = 1);
    if (out) { o.data_out = out; o.data_size_out = PKT; }
    if (bpf_prog_test_run_opts(fd, &o)) DIE("test run failed");
    if (out && o.data_size_out > PKT) DIE("output larger than the buffer");
    if (olen) *olen = o.data_size_out;
    *ret = o.retval;
    return o.duration;
}
static int exact(const struct fixture *f, const u8 *o, u32 olen, u32 ret) { return ret == f->ret && olen == f->outlen && !memcmp(o, f->out, olen); }
static void info(const char *name, int fd) {
    struct bpf_prog_info i; u32 n = sizeof i; memset(&i, 0, sizeof i);
    if (bpf_prog_get_info_by_fd(fd, &i, &n)) DIE("prog info");
    printf("  %-8s instructions %5u  JIT %6u bytes  verifier processed %7u\n", name, i.xlated_prog_len / 8, i.jited_prog_len, i.verified_insns);
}
static void pin_cpu(void) { cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(BENCH_CPU, &cs); if (sched_setaffinity(0, sizeof cs, &cs)) DIE("cannot run on CPU %d", BENCH_CPU); }
static int pinned(const char *pipe, const char *name) {
    char p[4096]; if ((size_t)snprintf(p, sizeof p, "%s/%s", pipe, name) >= sizeof p) DIE("path too long");
    int fd = bpf_obj_get(p); if (fd < 0) DIE("cannot open %s", p); return fd;
}

// The P4 port's handoff to its TC program: xdp2tc_shared_map, a per-CPU array of one struct xdp2tc_metadata.
struct handoff { int fd, n; u8 *b; size_t stride; };
static void handoff_open(struct handoff *h, const char *pipe) {
    struct bpf_map_info mi; u32 n = sizeof mi; memset(&mi, 0, sizeof mi);
    h->fd = pinned(pipe, "maps/xdp2tc_shared_map");
    if (bpf_map_get_info_by_fd(h->fd, &mi, &n) || mi.type != BPF_MAP_TYPE_PERCPU_ARRAY || mi.key_size != 4 || mi.value_size != ho_size || mi.max_entries != 1)
        DIE("xdp2tc_shared_map is not a per-CPU array of one %u-byte value", ho_size);
    h->n = ncpu(); h->stride = (ho_size + 7) & ~7u; if (!(h->b = calloc(h->n, h->stride))) DIE("out of memory");
}
static void handoff_clear(struct handoff *h) { u32 zero = 0; memset(h->b, 0, h->n * h->stride); if (bpf_map_update_elem(h->fd, &zero, h->b, BPF_ANY)) DIE("cannot clear xdp2tc_shared_map"); }
static int handoff_read(struct handoff *h, u8 *ether) {   // 0: nothing handed over on the benchmark CPU
    u32 zero = 0; if (bpf_map_lookup_elem(h->fd, &zero, h->b)) DIE("cannot read xdp2tc_shared_map");
    const u8 *v = h->b + BENCH_CPU * h->stride; int any = 0;
    for (u32 i = 0; i < ho_size; i++) any |= v[i];
    memcpy(ether, v + ho_off, 2); return any;
}

// ---- dry: everything that needs no root
static int dry(void) {
    int n[5] = {0}, bad = 0; long e[NAMED];
    for (int i = 0; i < nfx; i++) {
        struct fixture *f = &fx[i]; char c = p4class[f->n]; int vi, m = p4_model(f, &vi); n[f->ret]++;
        if ((f->ret == XDP_PASS || f->ret == XDP_DROP) && (f->inlen != f->outlen || memcmp(f->in, f->out, f->inlen)))
            printf("  #%d: a PASS or DROP fixture whose expected packet is not its input\n", f->n), bad = 1;
        if (c == 'E' && (f->ret != XDP_PASS || f->in[12] != 8 || f->in[13])) printf("  #%d: class E but not an IPv4 packet for the kernel\n", f->n), bad = 1;
        if (c == 'N' && f->ret == XDP_PASS && f->in[12] == 8 && !f->in[13]) printf("  #%d: class N but an IPv4 packet for the kernel\n", f->n), bad = 1;
        if ((c == 'E' || c == 'N') && (m != kind_of(f->ret) || (m == M_FWD && vi != fixture_vip(f))))
            printf("  #%d: class %c, but katran.p4's rules give %s\n", f->n, c, mname[m]), bad = 1;
        if (c == 'U') printf("  #%d U: katran.p4's rules give: %s%s%s%s\n", f->n, mname[m], vi >= 0 ? " (VIP " : "", vi >= 0 ? vip[vi].addr : "", vi >= 0 ? ")" : "");
        expected_counts(f, e, expect_fixture);   // the expected counts must agree with the fixture's own description
        if ((strstr(f->desc, "LRU hit") && e[C_MISS]) || (strstr(f->desc, "LRU miss") && !e[C_MISS])) printf("  #%d: expected counts contradict \"%s\"\n", f->n, f->desc), bad = 1;
        if (f->ret != XDP_TX && e[C_VIP]) printf("  #%d: counts a VIP packet but is not forwarded\n", f->n), bad = 1;
        int kv = fixture_vip(f);
        if (e[C_VIP] && kv < 0) printf("  #%d: counts a VIP packet but has no VIP\n", f->n), bad = 1;
        expected_counts(f, e, expect_perf);   // ... and with the VIP's flags in the perf configuration
        if (is_skip(f->n) != (expect_perf[f->n] == NULL && f->ret == XDP_TX && kv >= 0)) printf("  #%d: perf counts for a skipped fixture, or none\n", f->n), bad = 1;
        if (e[C_VIP] && (kv < 0 || (!e[C_CID] && !!e[C_MISS] != !!(vip[kv].flags[1] & F_LRU_BYPASS))))
            printf("  #%d: perf counts contradict the VIP's F_LRU_BYPASS\n", f->n), bad = 1;
        if (is_skip(f->n)) {   // the alternate output in the perf configuration: #24's flow, #24's outer header
            const struct fixture *t = &fx[ALT_FROM - 1];
            if (f->ret != XDP_TX || t->inlen < 42 || t->outlen != t->inlen + 20 || t->out[12] != 8 || t->out[23] != 4 || f->in[12] != 8 || f->inlen < 42 ||
                memcmp(f->in + 14 + 12, t->in + 14 + 12, 8) || memcmp(f->in + 34, t->in + 34, 4) || f->in[23] != t->in[23] || f->in[15] != t->in[15])
                printf("  #%d: not the flow of #%d\n", f->n, ALT_FROM), bad = 1;
        }
    }
    if (bad) return 1;   // the self-test only on data that has the structure it needs
    bad |= p4_selftest();
    int k = 0; for (int i = 1; i <= NFX; i++) k += p4class[i] == 'E' ? 100 : p4class[i] == 'N' ? 1 : 0;
    if (k != 213) printf("  P4 classes: not 2 E and 13 N\n"), bad = 1;
    printf("%d fixtures: %d TX, %d PASS, %d DROP; %d VIPs, %d reals, %d server ids, %d down real(s)\n",
           nfx, n[XDP_TX], n[XDP_PASS], n[XDP_DROP], nvip, nreal, nquic, ndown);
    return bad;
}

// ---- check
static int check(struct katran *k, const char *pipe) {
    u8 out[PKT]; u32 olen, ret; int good = 0, asexp = 0, ncache = 0, gcache = 0, bad = 0; struct ctr s0, a, b; long d[NAMED], e[NAMED], tot[NAMED] = {0};
    int kfd = bpf_program__fd(k->p); char cs[256], es[256], cache[128];
    snapshot(k, &s0);
    printf("\nKatran, the fixtures in order, fresh maps (one call each):\n");
    for (int i = 0; i < nfx; i++) {
        struct fixture *f = &fx[i]; struct flow_key key; int vi = fixture_vip(f);
        snapshot(k, &a); run(kfd, f->in, f->inlen, out, &olen, &ret); snapshot(k, &b);
        int ok = exact(f, out, olen, ret); named_delta(&a, &b, d); expected_counts(f, e, expect_fixture);
        int cok = !memcmp(d, e, sizeof d); good += ok; asexp += cok;
        for (int j = 0; j < NAMED; j++) tot[j] += e[j];
        counted(d, cs, sizeof cs); counted(e, es, sizeof es); cache[0] = 0;
        // After a packet to a VIP with an LRU, the flow's entry holds the server the packet went to (not for ICMP,
        // whose flow is the quoted one, nor for hashing by destination port, which keys the LRU differently).
        if (f->ret == XDP_TX && vi >= 0 && out_real(f) && !(vip[vi].flags[0] & (F_LRU_BYPASS | F_HASH_DPORT_ONLY)) && flow_of(f, vi, &key)) {
            u32 c = cached_real(k, &key), want = out_real(f); ncache++; gcache += c == want;
            snprintf(cache, sizeof cache, " | cached: real %u, %s", c, c == want ? "the server the packet went to" : "NOT the server the packet went to");
        }
        printf("  C  #%-2d %-4s %4u -> %4u bytes  %s | counted: %s | %s%s%s\n", f->n, verdict(ret), f->inlen, olen, ok ? "exact" : "DIFFERENT",
               cs, cok ? "as expected" : "NOT AS EXPECTED, expected: ", cok ? "" : es, cache);
        if (!ok) { printf("      %s\n", f->desc); diff(f->out, f->outlen, f->ret, f, out, olen, ret); }
    }
    printf("Katran: %d of %d fixtures exact (verdict and every byte), %d of %d counted as expected, %d of %d flows cached to their server\n",
           good, nfx, asexp, nfx, gcache, ncache);
    if (ncache != 22) printf("  %d flows to check in the LRU, not 22\n", ncache), bad = 1;
    u64 want[4][2] = {{0}};   // Katran's own counters against the fixtures (spec 4.4)
    for (int i = 0; i < nfx; i++) {
        int c = fx[i].ret == XDP_TX ? 1 : fx[i].ret == XDP_DROP ? 2 : 3;
        want[0][0]++; want[0][1] += fx[i].inlen; want[c][0]++; want[c][1] += fx[i].inlen;
    }
    static const char *xname[] = {"all", "TX", "DROP", "PASS"};
    for (int c = 0; c < 4; c++) {
        struct lb_stats s = stat(k->stats, MAX_VIPS + XDP_TOTAL_CNTR + c);
        int ok = s.v1 == want[c][0] && s.v2 == want[c][1]; bad |= !ok;
        printf("  XDP counter %-4s %3llu packets, %5llu bytes; the fixtures: %3llu, %5llu  %s\n", xname[c], s.v1, s.v2, want[c][0], want[c][1], ok ? "same" : "DIFFERENT");
    }
    for (int r = 0; r < nreal; r++) {   // packets and bytes per real: the fixtures' outer destinations
        u64 w = 0, wb = 0; struct realc *x = &real[r];
        for (int i = 0; i < nfx; i++) if (out_real(&fx[i]) == x->num) { w++; wb += pkt_bytes(&fx[i]); }
        struct lb_stats s = stat(k->reals_stats, x->num); int ok = s.v1 == w && s.v2 == wb; bad |= !ok;
        u64 up = 0, upb = 0; for (int u = 0; u < nureal; u++) if (!strcmp(ureal[u].addr, x->addr)) { up = ureal[u].pkts; upb = ureal[u].bytes; }
        printf("  real %u %-8s %2llu packets, %4llu bytes; the fixtures: %2llu, %4llu  %s (upstream's counter check expects %llu, %llu)\n",
               x->num, x->addr, s.v1, s.v2, w, wb, ok ? "same" : "DIFFERENT", up, upb);
    }
    // The totals: measured, from the expected counts above, and KatranTestUtil.cpp:146-157,170 (for information).
    int a1 = vip_find(0, (const u8 *)"\x0a\xc8\x01\x01", 80, 6); if (a1 < 0) DIE("no VIP 10.200.1.1:80 TCP");
    snapshot(k, &b); named_delta(&s0, &b, d); struct lb_stats v1 = stat(k->stats, vip[a1].num);
    static const struct { int c; long up; } upc[] = {{C_VIP, 25}, {C_MISS, 11}, {C_SYN, 2}, {C_NONSYN, 6}, {C_FB, 19}, {C_CH, 7}, {C_CID, 4},
        {C_V1, 4}, {C_V2, 2}, {C_INVALID, 0}, {C_UNKNOWN, 2}, {C_ZERO, 1}, {C_INITIAL, -1}, {C_V3, -1}, {C_MATCH, -1}, {C_MISMATCH, -1}};
    printf("  totals (measured, expected from the counts above, upstream's constant):\n");
    for (size_t i = 0; i < sizeof upc / sizeof *upc; i++) {
        char u[24] = "none"; if (upc[i].up >= 0) snprintf(u, sizeof u, "%ld", upc[i].up);
        printf("    %-9s %5ld %5ld  %s\n", cname[upc[i].c], d[upc[i].c], tot[upc[i].c], u);
    }
    printf("    VIP 10.200.1.1:80 TCP %llu packets, %llu bytes; upstream's constant 4, 248\n", v1.v1, v1.v2);
    if (good != nfx || asexp != nfx || gcache != ncache || bad) { printf("STOPPED: Katran did not reproduce its fixtures, see above\n"); return 1; }
    printf("C_CHECK_OK\n");

    int pfd = pinned(pipe, "xdp_ingress_xdp-ingress"), n[3] = {0}, fail = 0, unexpected = 0; char srv[NFX][64], why[200];
    struct handoff h; handoff_open(&h, pipe); memset(srv, 0, sizeof srv);
    printf("\nP4 port, the same fixtures (E: the same output as Katran; N: the same outcome, normalized XDP-stage result;\n"
           "U: not in the P4 port, compared with katran.p4's own rules as a diagnostic, no equivalence claimed):\n");
    for (int i = 0; i < nfx; i++) {
        struct fixture *f = &fx[i]; char c = p4class[f->n], tail[96] = ""; int vi, m = p4_model(f, &vi); u8 eth[2];
        handoff_clear(&h); run(pfd, f->in, f->inlen, out, &olen, &ret);
        int handed = handoff_read(&h, eth), hok = ret == XDP_PASS ? handed && eth[0] == f->in[12] && eth[1] == f->in[13] : !handed;
        if (ret == XDP_PASS) snprintf(tail, sizeof tail, "; EtherType 0x%02x%02x handed to TC %s", eth[0], eth[1], hok ? "as it came in" : "WRONGLY");
        else if (!hok) snprintf(tail, sizeof tail, "; a handoff to TC WRONGLY written");
        if (c == 'E') {
            int ok = exact(f, out, olen, ret) && hok; n[0] += ok; fail |= !ok;
            printf("  P4 #%-2d E %-8s %4u -> %4u bytes  %s%s\n", f->n, verdict(ret), f->inlen, olen, ok ? "exact" : "FAILED", tail);
            if (!ok) diff(f->out, f->outlen, f->ret, f, out, olen, ret);
        } else if (c == 'N') {
            int ok = p4_outcome_ok(kind_of(f->ret), f, vi, out, olen, ret, why, sizeof why, srv[i]) && hok; n[1] += ok; fail |= !ok;
            printf("  P4 #%-2d N %-8s %4u -> %4u bytes  %s %s%s\n", f->n, verdict(ret), f->inlen, olen, ok ? "normalized" : "FAILED", why, tail);
        } else {
            int ok = p4_outcome_ok(m, f, vi, out, olen, ret, why, sizeof why, srv[i]) && hok; char d2[160] = ""; n[2]++; unexpected += !ok;
            if (!ok) describe(f, out, olen, ret, d2, sizeof d2);
            printf("  P4 #%-2d U %-8s %4u -> %4u bytes  not in the P4 port (%s): %s%s%s%s%s\n", f->n, verdict(ret), f->inlen, olen, p4missing(f->n),
                   ok ? "as katran.p4's rules give, " : "UNEXPECTED: katran.p4's rules give ", ok ? why : mname[m], ok ? "" : ", it gave ", ok ? "" : d2, tail);
        }
    }
    // One flow keeps its server: TOS and traffic class are not part of the flow; the same packet, the same server.
    int pairs[][2] = {{2, 3}, {2, 18}, {6, 7}};
    for (int p = 0; p < 3; p++) {
        const char *x = srv[pairs[p][0] - 1], *y = srv[pairs[p][1] - 1]; int ok = *x && !strcmp(x, y); fail |= !ok;
        printf("  P4 #%d and #%d: %s and %s, %s\n", pairs[p][0], pairs[p][1], *x ? x : "-", *y ? y : "-", ok ? "same server" : "NOT the same server");
    }
    // A VIP for all ports (SPEC.md 6.3, as katran.py's AnyPortVip): #4 to other destination ports keeps its server and
    // the inner packet (the TCP checksum is not updated; neither program checks it).
    {
        static const u16 ports[] = {1, 42, 80, 443, 8000, 65535}; struct fixture w = fx[3]; u8 in[PKT]; char s[64], first[64] = ""; int ok = 1, vi;
        memcpy(in, fx[3].in, fx[3].inlen); w.in = in;
        for (size_t j = 0; j < sizeof ports / sizeof *ports; j++) {
            in[36] = ports[j] >> 8; in[37] = ports[j];
            if (p4_model(&w, &vi) != M_FWD) DIE("the wildcard test is not for a VIP with a group");
            run(pfd, in, w.inlen, out, &olen, &ret);
            int k2 = p4_forward_ok(&w, vi, out, olen, ret, why, sizeof why, s);
            if (!k2 || (*first && strcmp(s, first))) ok = 0;
            if (k2 && !*first) snprintf(first, sizeof first, "%s", s);
        }
        fail |= !ok;
        printf("  P4 VIP 10.200.1.2 for all TCP ports, #4 to ports 1 42 80 443 8000 65535: %s\n", ok ? "all forwarded to one server, same server" : "NOT all to one server");
    }
    printf("P4: %d exact (E), %d normalized (N), %d not in the P4 port (U), %d of them as katran.p4's rules give\n", n[0], n[1], n[2], n[2] - unexpected);
    if (fail) { printf("STOPPED: a fixture that the P4 port should handle failed, see above\n"); return 1; }
    printf("P4_CHECK_OK\n");
    return 0;
}

// ---- time: both methods, for each fixture whose output passed its check in this same configuration
static int gate(int prog, struct fixture *f, const u8 *o, u32 olen, u32 ret, char *why, size_t wl) {
    char s[64]; int vi;
    if (prog == 0) return ret == XDP_TX;   // the empty program
    if (prog == 1) { if (exact(f, o, olen, ret)) return 1; describe(f, o, olen, ret, why, wl); return 0; }
    char c = p4class[f->n]; p4_model(f, &vi);
    if (c == 'E') { if (exact(f, o, olen, ret)) return 1; describe(f, o, olen, ret, why, wl); return 0; }
    if (c == 'N') return p4_outcome_ok(kind_of(f->ret), f, vi, o, olen, ret, why, wl, s);
    snprintf(why, wl, "not in the P4 port (%s)", p4missing(f->n));
    return 0;
}
// Katran's path per call in the perf configuration: its counts must be expect_perf's.
static const char *perf_path(const struct fixture *f, const long *d, char *why, size_t wl) {
    long e[NAMED]; char a[128], b[128]; int vi = fixture_vip(f);
    expected_counts(f, e, expect_perf);
    if (memcmp(d, e, sizeof e)) { counted(d, a, sizeof a); counted(e, b, sizeof b); snprintf(why, wl, "counted %s, expected %s", a, b); return NULL; }
    if (!e[C_VIP]) return "no VIP packet counted (dropped, passed or answered before that)";
    if (e[C_CID]) return "server id, the LRU entry already the id's real";
    if (!e[C_MISS]) return "LRU hit (prepareLbData gives this VIP no F_LRU_BYPASS)";
    if (vi >= 0 && (vip[vi].flags[1] & F_UDP_FLOW_MIGRATION))
        return "hash ring on every packet (F_LRU_BYPASS); under flood its UDP flow-migration check is skipped, which the counts cannot show";
    return "hash ring on every packet (F_LRU_BYPASS)";
}
static int cmp(const void *a, const void *b) { u32 x = *(u32 *)a, y = *(u32 *)b; return (x > y) - (x < y); }
static int fd[3]; static u32 want[3][NFX]; static int ok[3][NFX];
static const char *pname[3] = {"empty", "Katran", "P4"};
static void validate(int p, struct fixture *f) {   // one call with an output buffer, outside any measured interval
    u8 out[PKT]; u32 olen, ret; char why[200] = "";
    run(fd[p], f->in, f->inlen, out, &olen, &ret);
    if (ret != want[p][f->n - 1] || !gate(p, f, out, olen, ret, why, sizeof why)) DIE("#%d %s: output changed: %s", f->n, pname[p], why);
}
static void same_counts(struct ctr *ref, struct ctr *a, struct ctr *b, u64 calls, int n, const char *what) {
    for (int i = 0; i < a->n; i++)
        if (b->v[i] - a->v[i] != calls * ref->v[i]) DIE("#%d %s: counter %d counted %llu, not %llu x the reference %llu", n, what, i, b->v[i] - a->v[i], calls, ref->v[i]);
}
static int timing(struct katran *k, const char *pipe, u32 calls, u32 order) {
    enum { NP = 3, N = 20000, REP = 9, CHUNK = 200 };
    static u32 t[NP][N]; static struct ctr ref[NFX]; u8 out[PKT], alt[PKT]; u32 olen, ret; char why[320], cs[256];
    struct bpf_insn e[] = {{.code = BPF_ALU64 | BPF_MOV | BPF_K, .imm = XDP_TX}, {.code = BPF_JMP | BPF_EXIT}};
    if ((fd[0] = bpf_prog_load(BPF_PROG_TYPE_XDP, "empty", "GPL", e, 2, NULL)) < 0) DIE("cannot load the empty program");
    fd[1] = bpf_program__fd(k->p); fd[2] = pinned(pipe, "xdp_ingress_xdp-ingress");
    printf("Programs as loaded by the kernel\n"); info("Katran", fd[1]); info("P4", fd[2]);

    printf("\nOutput check in this configuration, before timing (Katran: exact; P4: class E exact, class N normalized):\n");
    for (int i = 0; i < nfx; i++) for (int p = 0; p < NP; p++) {
        struct fixture *f = &fx[i]; run(fd[p], f->in, f->inlen, out, &olen, &ret); want[p][i] = ret;
        ok[p][i] = gate(p, f, out, olen, ret, why, sizeof why);
        if (p == 0 && !ok[p][i]) DIE("the empty program gave %s", verdict(ret));
        if (p == 1 && ok[p][i] && is_skip(f->n)) DIE("#%d Katran: its exact output also with F_LRU_BYPASS, which should not happen", f->n);
        if (p == 1 && !ok[p][i]) {
            u32 alen = is_skip(f->n) ? alternate(f, alt) : 0;
            if (!alen || ret != XDP_TX || olen != alen || memcmp(out, alt, alen)) {
                printf("  #%-2d Katran: %s\n", f->n, why); if (alen) diff(alt, alen, XDP_TX, f, out, olen, ret);
                DIE("#%d Katran: an output in the perf configuration that is neither the fixture's nor the expected alternative", f->n);
            }
            printf("  #%-2d Katran not timed: its expected packet depends on Katran's LRU, which F_LRU_BYPASS skips; it gave the flow's "
                   "hash-ring choice, exactly #%d's encapsulation\n", f->n, ALT_FROM);
        }
        if (p == 2 && !ok[p][i]) {
            if (p4class[f->n] != 'U') DIE("#%d P4: class %c failed in the perf run: %s", f->n, p4class[f->n], why);
            printf("  #%-2d P4     not timed: %s\n", f->n, why);
        }
    }
    int nt[NP] = {0}; for (int i = 0; i < nfx; i++) for (int p = 1; p < NP; p++) nt[p] += ok[p][i];
    printf("  timed: Katran %d fixtures, P4 %d fixtures\n", nt[1], nt[2]);
    if (nt[1] != NFX - 5 || nt[2] != 15) DIE("expected 33 Katran and 15 P4 fixtures to time");

    // Each fixture's path, from one untimed call after a warm-up call, in this configuration: every measured block
    // must count exactly its number of calls times this reference (all counters but the new-connection rate).
    printf("\nKatran's path per fixture in this configuration (one call after a warm-up call, counters per call):\n");
    for (int i = 0; i < nfx; i++) {
        struct fixture *f = &fx[i]; struct ctr a, b; long d[NAMED]; const char *path;
        if (!ok[1][i]) continue;
        validate(1, f); snapshot(k, &a); validate(1, f); snapshot(k, &b);
        ref[i].n = a.n; for (int j = 0; j < a.n; j++) ref[i].v[j] = b.v[j] - a.v[j];
        named_delta(&a, &b, d); counted(d, cs, sizeof cs);
        if (!(path = perf_path(f, d, why, sizeof why))) DIE("#%d Katran: %s", f->n, why);
        printf("  R #%-2d Katran %s; per call: %s; flood check %s\n", f->n, path, cs, flood(k));
    }

    printf("\nMethod A, as katran_tester --perf_testing (BpfTester::testPerfFromFixture): %u calls in a row per fixture and\n"
           "program, with an output buffer; the mean of the durations the kernel reports, no subtraction; order %u\n", calls, order);
    double meanA[NP][NFX] = {{0}};
    for (int i = 0; i < nfx; i++) for (int q = 0; q < 2; q++) {
        int p = 1 + ((q + i + order) & 1); struct fixture *f = &fx[i]; u64 sum = 0; struct ctr a, b;
        if (!ok[p][i]) continue;
        validate(p, f); if (p == 1) snapshot(k, &a);
        for (u32 c = 0; c < calls; c++) { sum += run(fd[p], f->in, f->inlen, out, &olen, &ret); if (ret != want[p][i]) DIE("#%d %s: verdict %s during timing", f->n, pname[p], verdict(ret)); }
        if (p == 1) { snapshot(k, &b); same_counts(&ref[i], &a, &b, calls, f->n, "method A"); }
        const char *fl = p == 1 ? flood(k) : "-";
        validate(p, f); meanA[p][i] = (double)sum / calls;
        printf("  A #%-2d %-6s %8.2f ns  (sum %llu ns, %u calls, integer mean %llu; counters: %s; flood check at the end: %s)\n", f->n, pname[p],
               meanA[p][i], sum, calls, sum / calls, p == 1 ? "the reference times the calls" : "-", fl);
    }

    printf("\nMethod B, as ../katran_bench.c: %d calls per round, %d rounds, the programs take turns in chunks of %d in a changing\n"
           "order, no output buffer; the median round's median, minus the empty program's (raw and round range in brackets)\n", N, REP, CHUNK);
    int medB[NP][NFX]; memset(medB, 0, sizeof medB);
    for (int i = 0; i < nfx; i++) {
        struct fixture *f = &fx[i]; u32 med[NP][REP]; struct ctr a, b;
        if (!ok[1][i] && !ok[2][i]) continue;
        for (int p = 0; p < NP; p++) if (ok[p][i]) validate(p, f);
        if (ok[1][i]) snapshot(k, &a);
        for (int j = 0; j < REP; j++) {
            for (int ch = 0; ch < N / CHUNK; ch++) for (int o = 0; o < NP; o++) {
                int p = (ch + o + order) % NP; if (!ok[p][i]) continue;
                for (int c = ch * CHUNK; c < (ch + 1) * CHUNK; c++) {
                    t[p][c] = run(fd[p], f->in, f->inlen, NULL, NULL, &ret);
                    if (ret != want[p][i]) DIE("#%d %s: verdict %s during timing", f->n, pname[p], verdict(ret));
                }
            }
            for (int p = 0; p < NP; p++) if (ok[p][i]) { qsort(t[p], N, 4, cmp); med[p][j] = t[p][N / 2]; }
        }
        const char *fl = "-";
        if (ok[1][i]) { snapshot(k, &b); same_counts(&ref[i], &a, &b, (u64)REP * N, f->n, "method B"); fl = flood(k); }
        for (int p = 0; p < NP; p++) if (ok[p][i]) validate(p, f);
        for (int p = 0; p < NP; p++) if (ok[p][i]) {
            qsort(med[p], REP, 4, cmp); medB[p][i] = med[p][REP / 2];
            printf("  B #%-2d %-6s %5d ns  (raw %u, rounds %u-%u)\n", f->n, pname[p], (int)med[p][REP / 2] - (int)med[0][REP / 2], med[p][REP / 2], med[p][0], med[p][REP - 1]);
        }
        if (ok[1][i]) printf("  B #%-2d counters: Katran the reference times %d calls; flood check at the end: %s\n", f->n, REP * N, fl);
    }

    printf("\nSummary (ns; A: mean, B: median minus the empty program's; - = not timed)\n");
    printf("  fix  Katran verdict   A Katran     A P4   B Katran   B P4   B empty raw\n");
    for (int i = 0; i < nfx; i++) {
        char a1[24] = "-", a2[24] = "-", b1[16] = "-", b2[16] = "-", b0[16] = "-";
        if (ok[1][i]) { snprintf(a1, sizeof a1, "%.2f", meanA[1][i]); snprintf(b1, 16, "%d", medB[1][i] - medB[0][i]); }
        if (ok[2][i]) { snprintf(a2, sizeof a2, "%.2f", meanA[2][i]); snprintf(b2, 16, "%d", medB[2][i] - medB[0][i]); }
        if (ok[1][i] || ok[2][i]) snprintf(b0, 16, "%d", medB[0][i]);
        printf("  #%-2d  %-8s %c   %9s %9s %9s %6s %8s\n", fx[i].n, verdict(fx[i].ret), p4class[fx[i].n], a1, a2, b1, b2, b0);
    }
    printf("TIME_DONE\n");
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 3) { fprintf(stderr, "usage: %s dry <build> | check <build> <pipeline> | time <build> <pipeline> <calls> <order>\n", argv[0]); return 2; }
    load_data(argv[2]);
    struct katran k; kopen(&k, argv[2]);
    if (dry()) { printf("STOPPED: the data is not as expected\n"); return 1; }
    printf("Katran's maps are as expected\n");
    if (!strcmp(argv[1], "dry") && argc == 3) { printf("DRY_OK\n"); return 0; }
    if (!strcmp(argv[1], "check") && argc == 4) {
        pin_cpu(); kload(&k, 0);
        int r = check(&k, argv[3]);
        if (!r) printf("CHECK_DONE\n");
        return r;
    }
    if (!strcmp(argv[1], "time") && argc == 6) {
        u32 calls = unum(argv[4], 100000000, "calls"), order = unum(argv[5], 1000000, "order");   // katran_tester's --repeat is 1000000
        if (!calls) DIE("no calls");
        pin_cpu(); kload(&k, 1);
        return timing(&k, argv[3], calls, order);
    }
    fprintf(stderr, "unknown command or arguments\n");
    return 2;
}
