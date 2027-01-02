// SPDX-FileCopyrightText: 2027 Subham Shah
//
// SPDX-License-Identifier: Apache-2.0
//
// Stand-in for the glog macros used by the Katran and folly files that the exporter compiles.
// LOG lines go to stderr, VLOG lines are dropped, a failed CHECK stops the program.
#pragma once
#include <cstdlib>
#include <iostream>

namespace stub_glog {
struct Line {
    ~Line() { std::cerr << '\n'; }
    template <class T> Line &operator<<(const T &v) { std::cerr << v; return *this; }
};
struct Drop {
    template <class T> Drop &operator<<(const T &) { return *this; }
};
[[noreturn]] inline void fail(const char *what, const char *file, int line) {
    std::cerr << file << ":" << line << ": CHECK failed: " << what << '\n';
    std::abort();
}
}  // namespace stub_glog

#define LOG(severity) stub_glog::Line() << "[" #severity "] "
#define VLOG(level) stub_glog::Drop()
#define CHECK(c) ((c) ? (void)0 : stub_glog::fail(#c, __FILE__, __LINE__))
#define CHECK_EQ(a, b) CHECK((a) == (b))
