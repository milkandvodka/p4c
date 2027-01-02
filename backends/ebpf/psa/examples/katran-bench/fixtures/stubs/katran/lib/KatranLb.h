// SPDX-FileCopyrightText: 2027 Subham Shah
//
// SPDX-License-Identifier: Apache-2.0
//
// Stand-in for katran::KatranLb, so that Katran's own prepareLbData() (katran/lib/testing/utils/
// KatranTestProvision.cpp) runs without folly, libbpf or the kernel. It records what KatranLb writes to
// the BPF maps during katran_tester's fixture run: vip_map, reals, ch_rings, server_id_map and
// vip_to_down_reals_map. The methods are defined in ../../../export.cpp, each following the KatranLb
// method named there. Methods that prepareLbData() does not call stop the program.
#pragma once
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <glog/logging.h>

#include "katran/lib/BalancerStructs.h"
#include "katran/lib/KatranLbStructs.h"
#include "katran/lib/Vip.h"

namespace katran {

class KatranLb {
 public:
    KatranLb();

    bool addVip(const VipKey &vip, const uint32_t flags = 0);
    bool modifyVip(const VipKey &vip, uint32_t flag, bool set = true);
    bool addRealForVip(const NewReal &real, const VipKey &vip);
    void modifyQuicRealsMapping(const ModifyAction action, const std::vector<QuicReal> &reals);
    bool addDownRealToVipToDownRealsMap(const VipKey &vip, uint32_t realIndex);
    bool addHealthcheckerDst(const uint32_t somark, const std::string &dst);
    bool restartKatranMonitor(uint32_t limit, std::optional<PcapStorageFormat> storage = std::nullopt);

    // Used by the other setups in KatranTestProvision.cpp, not by prepareLbData().
    bool delRealForVip(const NewReal &real, const VipKey &vip);
    bool modifyReal(const std::string &real, uint8_t flags, bool set = true);
    int addSrcRoutingRule(const std::vector<std::string> &srcs, const std::string &dst);
    bool addInlineDecapDst(const std::string &dst);
    bool addEgressDecapDst(const std::string &dst);

    // What the BPF maps hold afterwards.
    struct VipEntry {
        VipKey key;
        Vip vip;
    };
    std::vector<VipEntry> vips;                          // vip_map, in the order added
    std::map<uint32_t, std::string> realAddress;         // reals: number -> address
    std::map<uint32_t, std::vector<uint32_t>> members;   // VIP number -> real numbers, in the order added
    std::map<uint32_t, std::vector<uint32_t>> rings;     // ch_rings: VIP number -> its 65537 positions
    std::map<uint32_t, uint32_t> quicIds;                // server_id_map: server id -> real number
    std::map<uint32_t, std::vector<uint32_t>> downReals; // vip_to_down_reals_map: VIP number -> real numbers

 private:
    VipEntry *findVip(const VipKey &vip);
    uint32_t increaseRefCountForReal(const std::string &address);
    std::deque<uint32_t> vipNums_, realNums_;
    std::map<std::string, RealMeta> reals_;              // canonical address -> number, reference count
    std::map<uint32_t, std::string> quicMapping_;        // server id -> canonical address
};

// folly::IPAddress(address).hash(), defined in export.cpp.
uint64_t ipAddressHash(const std::string &address);

}  // namespace katran
