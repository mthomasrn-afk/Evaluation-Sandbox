// SPDX-License-Identifier: MIT-0
// Arithmetic-only debugger fixture. No network, files, DLLs, or child processes.
#ifdef _MSC_VER
#define EXPORT __declspec(dllexport) __declspec(noinline)
#else
#define EXPORT __attribute__((noinline, noclone))
#endif
EXPORT unsigned arithmetic(unsigned a, unsigned b) {
    return 3u * a + 2u * b + 1u;
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1)
        return 7;
    volatile unsigned result = arithmetic(10u, 5u);
    return result == 41u ? 41 : 9;
}
