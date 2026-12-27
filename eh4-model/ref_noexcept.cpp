/* Native C++17 reference for noexcept termination behavior (normal, direct throw, nested throw). */
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>

struct OuterGuard {
    unsigned *log;
    ~OuterGuard() { log[log[0]++ + 1] = 0x909u; }
};

struct InnerGuard {
    unsigned *log;
    unsigned tag;
    ~InnerGuard() { log[log[0]++ + 1] = tag; }
};

static int ref_throw_direct() { throw 0x77; }

static int ref_inner_throws(unsigned *log) {
    InnerGuard a{log, 0x101u};
    InnerGuard b{log, 0x202u};
    InnerGuard c{log, 0x303u};
    throw 0x42;
}

static int ref_noexcept(unsigned *log, int mode) noexcept {
    if (mode == 1) return ref_throw_direct();
    if (mode == 2) return ref_inner_throws(log);
    return 0x5566;
}

static int ref_outer(unsigned *log, int mode) {
    OuterGuard g{log};
    return ref_noexcept(log, mode);
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    unsigned log[16] = {0};
    if (std::strcmp(argv[1], "normal") == 0) {
        int r = ref_outer(log, 0);
        return (r == 0x5566 && log[0] == 1 && log[1] == 0x909u) ? 0 : 1;
    }
    int mode = std::strcmp(argv[1], "direct") == 0 ? 1 : (std::strcmp(argv[1], "nested") == 0 ? 2 : -1);
    if (mode < 0) return 2;
    std::set_terminate([]() {
        std::fputs("native_terminate_called\n", stderr);
        std::fflush(stderr);
        std::_Exit(86);
    });
    try {
        (void)ref_outer(log, mode);
        return 1; /* must not return normally */
    } catch (...) {
        std::fputs("ERROR: outer catch ran!\n", stderr);
        return 1;
    }
}
