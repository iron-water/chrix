/* Experimental native frames only. No managed callback, private TEB fields or policy changes. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>

struct result { DWORD switches, bad, shadow_stack, strict_shadow_stack, prohibit_dynamic_code; };
struct context {
    void *caller;
    DWORD thread_id;
    ULONG_PTR low, high;
    struct result *r;
};

static VOID WINAPI on_fiber(void *arg) {
    struct context *c = arg;
    for (;;) {
        ULONG_PTR low, high, marker = (ULONG_PTR)&low;
        GetCurrentThreadStackLimits(&low, &high);
        if (GetCurrentThreadId() != c->thread_id || marker < low || marker >= high ||
            (marker >= c->low && marker < c->high)) c->r->bad++;
        c->r->switches++;
        SwitchToFiber(c->caller);
    }
}

__declspec(dllexport) DWORD fiber_probe(DWORD count, struct result *r) {
    PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY cet = {0};
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dynamic = {0};
    struct context c = {0};
    void *other;
    DWORD i, error = ERROR_SUCCESS;
    ZeroMemory(r, sizeof(*r));
    if (!GetProcessMitigationPolicy(GetCurrentProcess(), ProcessUserShadowStackPolicy, &cet, sizeof(cet)) ||
        !GetProcessMitigationPolicy(GetCurrentProcess(), ProcessDynamicCodePolicy, &dynamic, sizeof(dynamic))) return GetLastError();
    r->shadow_stack = cet.EnableUserShadowStack;
    r->strict_shadow_stack = cet.EnableUserShadowStackStrictMode;
    r->prohibit_dynamic_code = dynamic.ProhibitDynamicCode;
    if (IsThreadAFiber()) return ERROR_ALREADY_FIBER;
    c.r = r;
    c.thread_id = GetCurrentThreadId();
    GetCurrentThreadStackLimits(&c.low, &c.high);
    c.caller = ConvertThreadToFiberEx(NULL, FIBER_FLAG_FLOAT_SWITCH);
    if (!c.caller) return GetLastError();
    other = CreateFiberEx(0, 0, FIBER_FLAG_FLOAT_SWITCH, on_fiber, &c);
    if (!other) error = GetLastError();
    else {
        for (i = 0; i < count; i++) {
            ULONG_PTR low, high;
            SwitchToFiber(other);
            GetCurrentThreadStackLimits(&low, &high);
            if (low != c.low || high != c.high || GetCurrentThreadId() != c.thread_id) r->bad++;
        }
        DeleteFiber(other);
    }
    if (!ConvertFiberToThread()) return GetLastError();
    return error;
}
