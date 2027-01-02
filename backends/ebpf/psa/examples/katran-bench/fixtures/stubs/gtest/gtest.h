// SPDX-FileCopyrightText: 2027 Subham Shah
//
// SPDX-License-Identifier: Apache-2.0
//
// Stand-in for the googletest macros used by Katran's CHHelpersTest.cpp and MurmurHash3Test.cpp and by
// folly's FnvHashTest.cpp and SpookyHashV2Test.cpp, so that they run unmodified in "katran_export selftest".
#pragma once
#include <cstdio>
#include <cstring>  // real gtest.h includes these
#include <string>
#include <vector>

namespace stub_gtest {
struct Test {
    const char *name;
    void (*fn)();
};
inline std::vector<Test> &tests() { static std::vector<Test> t; return t; }
inline int &failures() { static int n = 0; return n; }
inline int add(const char *name, void (*fn)()) { tests().push_back({name, fn}); return 0; }
inline void fail(const char *file, int line, const char *what) {
    std::printf("  failed at %s:%d: %s\n", file, line, what);
    failures()++;
}
// Runs every test, returns the number of failed checks.
inline int runAll() {
    for (auto &t : tests()) {
        int before = failures();
        t.fn();
        std::printf("  %-6s %s\n", failures() == before ? "ok" : "FAILED", t.name);
    }
    return failures();
}
}  // namespace stub_gtest

#define TEST(suite, name)                                                                  \
    static void suite##_##name();                                                          \
    static const int suite##_##name##_registered = stub_gtest::add(#suite "." #name, suite##_##name); \
    static void suite##_##name()
#define STUB_GTEST_CHECK(c, what, on_failure) \
    do { if (!(c)) { stub_gtest::fail(__FILE__, __LINE__, what); on_failure; } } while (0)
#define EXPECT_EQ(a, b) STUB_GTEST_CHECK((a) == (b), #a " == " #b, (void)0)
#define EXPECT_NE(a, b) STUB_GTEST_CHECK((a) != (b), #a " != " #b, (void)0)
#define EXPECT_GT(a, b) STUB_GTEST_CHECK((a) > (b), #a " > " #b, (void)0)
#define ASSERT_EQ(a, b) STUB_GTEST_CHECK((a) == (b), #a " == " #b, return)
#define ASSERT_NE(a, b) STUB_GTEST_CHECK((a) != (b), #a " != " #b, return)
