// SPDX-FileCopyrightText: 2027 Subham Shah
//
// SPDX-License-Identifier: Apache-2.0
//
// Stand-in for the part of folly/String.h that Katran's PacketBuilder.cpp uses: StringPiece and split(),
// for the MAC address strings of Eth().
#pragma once
#include <string>
#include <string_view>
#include <vector>

namespace folly {
struct StringPiece : std::string_view {
    using std::string_view::string_view;
    StringPiece(std::string_view s) : std::string_view(s) {}
    std::string str() const { return std::string(*this); }
};

// Like folly::split(delimiter, input, out): appends the pieces between the delimiters to out,
// empty ones included.
inline void split(char delimiter, std::string_view input, std::vector<StringPiece> &out) {
    size_t start = 0;
    for (size_t i = 0; i <= input.size(); i++) {
        if (i == input.size() || input[i] == delimiter) {
            out.emplace_back(input.substr(start, i - start));
            start = i + 1;
        }
    }
}
}  // namespace folly
