/* The only kernel-image fixture admitted by G0. No pointers, imports or globals. */
typedef unsigned long long u64;
__attribute__((sysv_abi, noinline)) u64 g0_kernel_entry(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f, u64 g, u64 h) {
    u64 sp;
    __asm__ volatile("movq %%rsp, %0" : "=r"(sp));
    return a + 3*b + 5*c + 7*d + 11*e + 13*f + 17*g + 19*h + ((sp & 15) ^ 8);
}
