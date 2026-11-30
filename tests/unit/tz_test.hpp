// Minimal self-contained test harness (no external dependency).
#pragma once
#include <cmath>
#include <cstdio>
#include <functional>
#include <sstream>
#include <string>
#include <vector>

namespace tztest {

struct Case {
    const char* name;
    std::function<void()> fn;
};

inline std::vector<Case>& registry() {
    static std::vector<Case> r;
    return r;
}
inline int& failures() {
    static int f = 0;
    return f;
}
inline bool& current_failed() {
    static bool f = false;
    return f;
}

struct Reg {
    Reg(const char* n, std::function<void()> f) { registry().push_back({n, std::move(f)}); }
};

inline void fail(const char* file, int line, const std::string& msg) {
    std::printf("    %s:%d: %s\n", file, line, msg.c_str());
    current_failed() = true;
}

template <class A, class B>
std::string show(const A& a, const B& b) {
    std::ostringstream o;
    o << "expected " << b << ", got " << a;
    return o.str();
}

inline int run_all(int argc, char** argv) {
    int run = 0;
    for (auto& c : registry()) {
        if (argc > 1 && std::string(c.name).find(argv[1]) == std::string::npos) continue;
        current_failed() = false;
        ++run;
        try {
            c.fn();
        } catch (const std::exception& e) {
            fail(__FILE__, __LINE__, std::string("exception: ") + e.what());
        }
        std::printf("[%s] %s\n", current_failed() ? "FAIL" : " ok ", c.name);
        if (current_failed()) ++failures();
    }
    std::printf("\n%d tests, %d failed\n", run, failures());
    return failures() ? 1 : 0;
}

}  // namespace tztest

#define TZ_CAT2(a, b) a##b
#define TZ_CAT(a, b) TZ_CAT2(a, b)
#define TEST(name)                                                           \
    static void TZ_CAT(test_, name)();                                       \
    static tztest::Reg TZ_CAT(reg_, name)(#name, TZ_CAT(test_, name));       \
    static void TZ_CAT(test_, name)()

#define CHECK(cond) \
    do { if (!(cond)) tztest::fail(__FILE__, __LINE__, "CHECK(" #cond ")"); } while (0)
#define CHECK_EQ(a, b) \
    do { auto _a = (a); auto _b = (b); if (!(_a == _b)) tztest::fail(__FILE__, __LINE__, #a " == " #b ": " + tztest::show(_a, _b)); } while (0)
#define CHECK_NEAR(a, b, eps) \
    do { double _a = (a), _b = (b); if (std::fabs(_a - _b) > (eps)) tztest::fail(__FILE__, __LINE__, #a " ~= " #b ": " + tztest::show(_a, _b)); } while (0)
#define REQUIRE(cond) \
    do { if (!(cond)) { tztest::fail(__FILE__, __LINE__, "REQUIRE(" #cond ")"); return; } } while (0)
