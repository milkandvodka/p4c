// SPDX-FileCopyrightText: 2027 Subham Shah
// SPDX-FileCopyrightText: Meta Platforms, Inc. and affiliates (the statements of folly's IPAddressV4::hash() and IPAddressV6::hash())
//
// SPDX-License-Identifier: Apache-2.0
//
// Writes Katran's base test fixtures and katran_tester's configuration for them, made by Katran's own code:
//   katran_export selftest        Katran's unit tests of its hash ring and folly's of the hashes it uses
//   katran_export export <dir>    writes <dir>/fixtures.txt, <dir>/provision.txt and <dir>/rings.bin
// run.sh builds it from a Katran checkout and from folly at the revision that Katran pins. The packets come
// from KatranBaseTestFixtures.h and PacketBuilder.cpp, the configuration from prepareLbData() in
// KatranTestProvision.cpp, run against the KatranLb stand-in of stubs/katran/lib/KatranLb.h, which builds
// the hash rings with Katran's Vip and MaglevHash classes. Line numbers are for Katran f6efb2b3.
#include <arpa/inet.h>

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include <folly/hash/Hash.h>
#include <folly/hash/SpookyHashV2.h>
#include <gtest/gtest.h>

#include "katran/lib/MaglevHash.h"
#include "katran/lib/MaglevHashV2.h"
#include "katran/lib/testing/fixtures/KatranBaseTestFixtures.h"
#include "katran/lib/testing/utils/KatranTestProvision.h"

namespace {
[[noreturn]] void die(const std::string &why) {
    fprintf(stderr, "STOPPED: %s\n", why.c_str());
    exit(1);
}
[[noreturn]] void unused(const char *what) { die(std::string("KatranLb::") + what + " is not part of prepareLbData()"); }

// An address as folly::IPAddress parses it (IPAddress::tryFromString: with a ':' it is IPv6), in network order.
struct Address {
    int family;
    in_addr v4;
    in6_addr v6;
};
Address parse(const std::string &s) {
    Address a{};
    a.family = s.find(':') != std::string::npos ? AF_INET6 : AF_INET;
    if (inet_pton(a.family, s.c_str(), a.family == AF_INET ? (void *)&a.v4 : (void *)&a.v6) != 1)
        die("not an IP address: " + s);
    return a;
}
std::string canonical(const std::string &s) {
    Address a = parse(s);
    char buf[INET6_ADDRSTRLEN];
    inet_ntop(a.family, a.family == AF_INET ? (void *)&a.v4 : (void *)&a.v6, buf, sizeof buf);
    return buf;
}

// The statements of folly's IPAddressV4::hash() (folly/IPAddressV4.h) and IPAddressV6::hash()
// (folly/IPAddressV6.cpp; folly is Copyright (c) Meta Platforms, Inc. and affiliates, Apache-2.0), with addr_ the
// in_addr or in6_addr of the address. run.sh checks that the folly source it compiles still has these statements.
size_t v4Hash(const in_addr &addr_) {
    static const uint32_t seed = AF_INET;
    uint32_t hashed = folly::hash::fnv32_buf(&addr_, 4);
    return folly::hash::hash_combine(seed, hashed);
}
size_t v6Hash(const in6_addr &addr_) {
    static const uint64_t seed = AF_INET6;
    uint64_t hash1 = 0, hash2 = 0;
    folly::hash::SpookyHashV2::Hash128(&addr_, 16, &hash1, &hash2);
    return folly::hash::hash_combine(seed, hash1, hash2);
}

constexpr uint32_t kMaxVips = 512;             // katran_tester.cpp sets maxVips to MAX_VIPS
constexpr uint32_t kMaxQuicIdV2 = 0x00fffffe;  // KatranLb.h
}  // namespace

namespace katran {

// folly::IPAddress(address).hash(), as KatranLb::modifyRealsForVip uses it (KatranLb.cpp:1333, 1381).
// An IPv4-mapped IPv6 address hashes as its IPv4 address (IPAddressV6::hash()).
uint64_t ipAddressHash(const std::string &address) {
    Address a = parse(address);
    if (a.family == AF_INET) return v4Hash(a.v4);
    if (IN6_IS_ADDR_V4MAPPED(&a.v6)) {
        in_addr v4;
        memcpy(&v4, a.v6.s6_addr + 12, 4);
        return v4Hash(v4);
    }
    return v6Hash(a.v6);
}

// KatranLb.cpp:52-120: VIP numbers from 0, real numbers from 1 (0 marks an unused ring position).
KatranLb::KatranLb() {
    for (uint32_t i = 0; i < kMaxVips; i++) vipNums_.push_back(i);
    for (uint32_t i = 1; i < kDefaultMaxReals; i++) realNums_.push_back(i);
}

KatranLb::VipEntry *KatranLb::findVip(const VipKey &vip) {
    for (auto &v : vips)
        if (v.key == vip) return &v;
    return nullptr;
}

// KatranLb.cpp:1089-1129, with KatranConfig's default ring size and hash function (KatranLbStructs.h),
// which katran_tester does not change.
bool KatranLb::addVip(const VipKey &vip, const uint32_t flags) {
    if (vip.cidrVipPrefixLen > 0) unused("addVip with a CIDR VIP");
    parse(vip.address);
    if (vipNums_.empty() || findVip(vip)) return false;
    uint32_t num = vipNums_.front();
    vipNums_.pop_front();
    vips.push_back({vip, Vip(num, flags, kLbDefaultChRingSize, HashFunction::Maglev)});
    rings[num].assign(kLbDefaultChRingSize, 0);  // a BPF array starts zeroed
    members[num];
    return true;
}

// KatranLb.cpp:1247-1273
bool KatranLb::modifyVip(const VipKey &vip, uint32_t flag, bool set) {
    VipEntry *v = findVip(vip);
    if (!v) return false;
    if (set)
        v->vip.setVipFlags(flag);
    else
        v->vip.unsetVipFlags(flag);
    return true;
}

// KatranLb.cpp:3371-3402. The real's flags are not kept: addReals() in KatranTestProvision.cpp:61-72 leaves
// NewReal::flags uninitialized, and the reals map gets only the address family (export(), below).
uint32_t KatranLb::increaseRefCountForReal(const std::string &address) {
    auto it = reals_.find(address);
    if (it != reals_.end()) {
        it->second.refCount++;
        return it->second.num;
    }
    if (realNums_.empty()) return kDefaultMaxReals;
    uint32_t num = realNums_.front();
    realNums_.pop_front();
    reals_[address] = RealMeta{num, 1, 0};
    realAddress[num] = address;
    return num;
}

// KatranLb.cpp:1275-1279, and modifyRealsForVip (1313-1390) for ModifyAction::ADD, then programHashRing
// (1392-1415): the positions that Vip::batchRealsUpdate returns are written to ch_rings.
bool KatranLb::addRealForVip(const NewReal &real, const VipKey &vip) {
    VipEntry *v = findVip(vip);
    if (!v) return false;
    uint32_t vipNum = v->vip.getVipNum();
    auto cur_reals = v->vip.getReals();
    std::string raddr = canonical(real.address);
    UpdateReal ureal;
    ureal.action = ModifyAction::ADD;
    auto it = reals_.find(raddr);
    if (it != reals_.end()) {
        if (std::find(cur_reals.begin(), cur_reals.end(), it->second.num) == cur_reals.end()) {
            increaseRefCountForReal(raddr);
            members[vipNum].push_back(it->second.num);
        }
        ureal.updatedReal.num = it->second.num;
    } else {
        uint32_t rnum = increaseRefCountForReal(raddr);
        if (rnum == kDefaultMaxReals) return true;
        members[vipNum].push_back(rnum);
        ureal.updatedReal.num = rnum;
    }
    ureal.updatedReal.weight = real.weight;
    ureal.updatedReal.hash = ipAddressHash(real.address);
    std::vector<UpdateReal> ureals{ureal};
    auto &ring = rings[vipNum];
    for (const RealPos &p : v->vip.batchRealsUpdate(ureals)) ring.at(p.pos) = p.real;
    return true;
}

// KatranLb.cpp:1853-1928 for ModifyAction::ADD; enableCidV3 is false by default (KatranLbStructs.h).
void KatranLb::modifyQuicRealsMapping(const ModifyAction action, const std::vector<QuicReal> &reals) {
    if (action != ModifyAction::ADD) unused("modifyQuicRealsMapping(DEL)");
    std::map<uint32_t, uint32_t> to_update;
    for (const auto &real : reals) {
        if (real.id > kMaxQuicIdV2) continue;
        std::string raddr = canonical(real.address);
        auto it = quicMapping_.find(real.id);
        if (it != quicMapping_.end()) {
            if (it->second == raddr) continue;
            unused("modifyQuicRealsMapping for an id that is mapped already");
        }
        uint32_t rnum = increaseRefCountForReal(raddr);
        if (rnum == kDefaultMaxReals) continue;
        to_update[real.id] = rnum;
        quicMapping_[real.id] = raddr;
    }
    for (const auto &m : to_update) quicIds[m.first] = m.second;
}

// KatranLb.cpp:3582-3615: an inner hash map per VIP, holding the real's number.
bool KatranLb::addDownRealToVipToDownRealsMap(const VipKey &vip, uint32_t realIndex) {
    VipEntry *v = findVip(vip);
    if (!v) return false;
    auto &down = downReals[v->vip.getVipNum()];
    if (std::find(down.begin(), down.end(), realIndex) == down.end()) down.push_back(realIndex);
    return true;
}

// KatranLb.cpp:2482-2487: healthchecking is off (katran_tester turns it on only with --healthchecking_prog).
bool KatranLb::addHealthcheckerDst(const uint32_t, const std::string &) { return false; }
// KatranLb.cpp:1653-1658: without introspection in the BPF program there is no monitor.
bool KatranLb::restartKatranMonitor(uint32_t, std::optional<PcapStorageFormat>) { return false; }

bool KatranLb::delRealForVip(const NewReal &, const VipKey &) { unused("delRealForVip"); }
bool KatranLb::modifyReal(const std::string &, uint8_t, bool) { unused("modifyReal"); }
int KatranLb::addSrcRoutingRule(const std::vector<std::string> &, const std::string &) { unused("addSrcRoutingRule"); }
bool KatranLb::addInlineDecapDst(const std::string &) { unused("addInlineDecapDst"); }
bool KatranLb::addEgressDecapDst(const std::string &) { unused("addEgressDecapDst"); }

}  // namespace katran

namespace {
std::string hex(const std::vector<uint8_t> &b) {
    static const char d[] = "0123456789abcdef";
    std::string s;
    for (uint8_t x : b) {
        s += d[x >> 4];
        s += d[x & 15];
    }
    return s;
}

// BpfTester.cpp:31-37
int retval(const std::string &name) {
    static const std::map<std::string, int> v = {
        {"XDP_ABORTED", 0}, {"XDP_DROP", 1}, {"XDP_PASS", 2}, {"XDP_TX", 3}, {"XDP_REDIRECT", 4}};
    auto it = v.find(name);
    if (it == v.end()) die("unknown expected return value " + name);
    return it->second;
}

// Output files: every write is checked, and the file is flushed and closed without an error, or the export stops.
struct Out {
    FILE *f;
    std::string path;
};
Out create(const std::string &path) {
    FILE *f = fopen(path.c_str(), "wx");   // a new file only
    if (!f) die("cannot create " + path);
    return {f, path};
}
__attribute__((format(printf, 2, 3))) void put(Out &o, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vfprintf(o.f, fmt, ap);
    va_end(ap);
    if (r < 0) die("cannot write " + o.path);
}
void finish(Out &o) {
    if (fflush(o.f) || ferror(o.f) || fclose(o.f)) die("cannot write " + o.path);
}

void writeFixtures(const std::string &dir) {
    Out f = create(dir + "/fixtures.txt");
    put(f, "# number, expected XDP action, input packet, expected output packet, description\n");
    int n = 0;
    for (const auto &t : katran::testing::testFixtures) {
        n++;
        if (!t.inputPacketBuilder || !t.expectedOutputPacketBuilder || !t.inputPacket.empty() ||
            !t.expectedOutputPacket.empty())
            die("fixture " + std::to_string(n) + " is not made with PacketBuilder only");
        if (t.description.find('\n') != std::string::npos) die("newline in a description");
        put(f, "%d %d %s %s %s\n", n, retval(t.expectedReturnValue),
                hex(t.inputPacketBuilder->buildAsBytes()).c_str(),
                hex(t.expectedOutputPacketBuilder->buildAsBytes()).c_str(), t.description.c_str());
    }
    finish(f);
    if (n != 38) die("KatranBaseTestFixtures.h has " + std::to_string(n) + " fixtures, not the 38 of f6efb2b3");
    printf("fixtures: %d from KatranBaseTestFixtures.h\n", n);
}

// The ring of a VIP with these members, made in one go: Vip::getActiveEndpoints sorts them by hash.
std::vector<uint32_t> oneShot(katran::ConsistentHash &&ch, const std::vector<katran::Endpoint> &endpoints) {
    std::vector<uint32_t> r;
    for (int x : ch.generateHashRing(endpoints, katran::kLbDefaultChRingSize)) r.push_back(x < 0 ? 0 : x);
    return r;
}

// Checks of the rings that need no reference ring. The fixtures check the rings too, but only at the positions
// their flows hash to (they name the server that Katran must pick).
void checkRings(katran::KatranLb &lb) {
    for (auto &v : lb.vips) {
        uint32_t num = v.vip.getVipNum();
        const auto &ring = lb.rings.at(num);
        const auto &mem = lb.members.at(num);
        if (ring.size() != katran::kLbDefaultChRingSize) die("ring size");
        std::map<uint32_t, uint32_t> count;
        for (uint32_t x : ring) count[x]++;
        if (mem.empty()) {
            if (count.size() != 1 || !count.count(0)) die("VIP " + std::to_string(num) + " has no reals but a ring");
            printf("  VIP %2u  no reals: ring left zeroed\n", num);
            continue;
        }
        uint32_t lo = ~0u, hi = 0;
        for (uint32_t m : mem) {
            lo = std::min(lo, count[m]);
            hi = std::max(hi, count[m]);
        }
        if (count.size() != mem.size() || hi - lo > 1) die("VIP " + std::to_string(num) + ": bad ring occupancy");
        std::vector<katran::Endpoint> e;
        for (uint32_t m : mem) e.push_back({m, 1, katran::ipAddressHash(lb.realAddress.at(m))});
        std::sort(e.begin(), e.end(), [](auto &a, auto &b) { return a.hash < b.hash; });
        bool v1 = oneShot(katran::MaglevHash(), e) == ring, v2 = oneShot(katran::MaglevHashV2(), e) == ring;
        if (!v1) die("VIP " + std::to_string(num) + ": ring differs from MaglevHash in one go");
        printf("  VIP %2u  %zu reals, each on %u to %u of %u positions; what MaglevHash makes in one go from the same "
               "endpoint hashes: yes, MaglevHashV2: %s\n", num, mem.size(), lo, hi, katran::kLbDefaultChRingSize, v2 ? "yes" : "no");
    }
}

bool sameExceptFlags(const katran::KatranLb &a, const katran::KatranLb &b) {
    if (a.vips.size() != b.vips.size()) return false;
    for (size_t i = 0; i < a.vips.size(); i++)
        if (!(a.vips[i].key == b.vips[i].key) || a.vips[i].vip.getVipNum() != b.vips[i].vip.getVipNum()) return false;
    return a.realAddress == b.realAddress && a.members == b.members && a.rings == b.rings && a.quicIds == b.quicIds &&
           a.downReals == b.downReals;
}

void writeProvision(const std::string &dir) {
    // katran_tester's fixture run calls prepareLbData(lb) (katran_tester.cpp:138), its perf run
    // prepareLbData(*lb, FLAGS_perf_testing) (katran_tester.cpp:416), which adds F_LRU_BYPASS to most VIPs.
    katran::KatranLb lb, perf;
    katran::testing::prepareLbData(lb, false);
    katran::testing::prepareLbData(perf, true);
    if (!sameExceptFlags(lb, perf)) die("prepareLbData with and without skipLru differ in more than flags");

    // The configuration that the base fixtures need (KatranTestProvision.cpp:108-210): a different Katran stops here.
    if (lb.vips.size() != 11 || lb.realAddress.size() != 6 || lb.quicIds.size() != 12 || lb.downReals.size() != 1 ||
        lb.downReals.begin()->second.size() != 1)
        die("prepareLbData() made " + std::to_string(lb.vips.size()) + " VIPs, " + std::to_string(lb.realAddress.size()) +
            " reals, " + std::to_string(lb.quicIds.size()) + " server ids; the base fixtures need 11, 6, 12 and one down real");
    for (const auto &m : lb.members)
        if (m.second.size() != 0 && m.second.size() != 3) die("VIP " + std::to_string(m.first) + " has neither 0 nor 3 reals");
    Out f = create(dir + "/provision.txt");
    put(f, "# made by prepareLbData() of Katran's KatranTestProvision.cpp\n");
    const auto &mac = katran::testing::kDefaultMac;
    put(f, "mac %02x:%02x:%02x:%02x:%02x:%02x\n", mac.at(0), mac.at(1), mac.at(2), mac.at(3), mac.at(4), mac.at(5));
    printf("reals (folly::IPAddress::hash()):\n");
    for (const auto &r : lb.realAddress) {
        bool v6 = parse(r.second).family == AF_INET6;
        put(f, "real %u %s %d\n", r.first, r.second.c_str(), v6 ? 1 : 0);  // flags: F_IPV6
        printf("  %u  %-9s %016llx\n", r.first, r.second.c_str(), (unsigned long long)katran::ipAddressHash(r.second));
    }
    put(f, "# vip <number> <address> <port> <protocol> <flags, fixture run> <flags, perf run>\n");
    printf("VIPs (flags in the fixture run / perf run):\n");
    for (size_t i = 0; i < lb.vips.size(); i++) {
        const auto &v = lb.vips[i];
        uint32_t num = v.vip.getVipNum();
        if (num != i) die("VIP numbers are not 0, 1, 2, ...");
        put(f, "vip %u %s %u %u %u %u\n", num, v.key.address.c_str(), v.key.port, v.key.proto, v.vip.getVipFlags(),
                perf.vips[i].vip.getVipFlags());
        printf("  %2u  %-11s %3u %2u  flags %3u / %3u  reals", num, v.key.address.c_str(), v.key.port, v.key.proto,
               v.vip.getVipFlags(), perf.vips[i].vip.getVipFlags());
        for (uint32_t m : lb.members.at(num)) {
            put(f, "member %u %u\n", num, m);
            printf(" %u", m);
        }
        printf("\n");
    }
    for (const auto &q : lb.quicIds) put(f, "quic %u %u\n", q.first, q.second);
    for (const auto &d : lb.downReals)
        for (uint32_t r : d.second) put(f, "down %u %u\n", d.first, r);
    // What KatranTestUtil.cpp's counter check expects per real (KatranTestProvision.cpp:37-45), for the report.
    katran::testing::KatranTestParam param;
    auto stats = param.expectedRealStats();
    for (size_t i = 0; i < katran::testing::kReals.size() && i < stats.size(); i++)
        put(f, "upstream-real-stats %s %llu %llu\n", katran::testing::kReals[i].c_str(),
                (unsigned long long)stats[i].v1, (unsigned long long)stats[i].v2);
    finish(f);
    printf("server ids: %zu, down reals: %zu VIP(s)\n", lb.quicIds.size(), lb.downReals.size());

    printf("rings:\n");
    checkRings(lb);
    Out r = create(dir + "/rings.bin");  // VIP 0, 1, 2, ...: 65537 native u32 each
    for (size_t i = 0; i < lb.vips.size(); i++)
        if (fwrite(lb.rings.at(i).data(), 4, katran::kLbDefaultChRingSize, r.f) != katran::kLbDefaultChRingSize)
            die("cannot write rings.bin");
    finish(r);
}
}  // namespace

int main(int argc, char **argv) {
    setvbuf(stdout, nullptr, _IOLBF, 0);
    if (argc == 2 && !strcmp(argv[1], "selftest")) {
        int failed = stub_gtest::runAll();
        printf("%zu tests, %d failed checks\n", stub_gtest::tests().size(), failed);
        return failed ? 1 : 0;
    }
    if (argc == 3 && !strcmp(argv[1], "export")) {
        writeFixtures(argv[2]);
        writeProvision(argv[2]);
        printf("EXPORT_DONE\n");
        return 0;
    }
    fprintf(stderr, "usage: %s selftest | export <dir>\n", argv[0]);
    return 2;
}
