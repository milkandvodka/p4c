// SPDX-FileCopyrightText: 2027 Subham Shah
//
// SPDX-License-Identifier: Apache-2.0
//
// Stand-in for folly/base64.h. Only PacketBuilder::build() encodes packets in base64; the exporter
// takes the bytes from PacketBuilder::buildAsBytes() and never calls this.
#pragma once
#include <stdexcept>
#include <string>

#include <folly/String.h>

namespace folly {
inline std::string base64Encode(StringPiece) {
    throw std::logic_error("folly::base64Encode is not part of this stand-in");
}
}  // namespace folly
