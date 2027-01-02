// SPDX-FileCopyrightText: 2027 Subham Shah
//
// SPDX-License-Identifier: Apache-2.0
//
// Stand-in for fmt/format.h: folly/lang/cstring_view.h, which folly/hash/Hash.h includes, declares a
// fmt::formatter for folly::cstring_view, which nothing here uses.
#pragma once

namespace fmt {
template <typename T, typename Char = char, typename Enable = void>
struct formatter;
}  // namespace fmt
