// SPDX-License-Identifier: GPL-2.0-or-later
// Lightweight native guardian launcher: calls chrix_runtime_owner_ex2 in sibling chrix-job.dll
// without starting a second .NET CLR process, preserving identical Job/AppContainer/ACL invariants.
#ifndef UNICODE
#define UNICODE
#endif
#include <windows.h>
#include <cstdlib>
#include <cwchar>

typedef int (*OwnerEx2Fn)(const wchar_t *, const wchar_t *, unsigned, const wchar_t *, const wchar_t *, unsigned);

int wmain(int argc, wchar_t **argv) {
    if (argc < 4 || argc > 7) return 2;
    DWORD mode = 0;
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hIn == INVALID_HANDLE_VALUE || hOut == INVALID_HANDLE_VALUE || GetConsoleMode(hIn, &mode) || GetConsoleMode(hOut, &mode))
        return 2;

    wchar_t *end = nullptr;
    unsigned long machine = wcstoul(argv[3], &end, 10);
    if (!end || *end != L'\0' || (machine != 62ul && machine != 183ul)) return 2;

    const wchar_t *kOverride = (argc >= 5 && argv[4][0] != L'\0' && wcscmp(argv[4], L"-") != 0) ? argv[4] : nullptr;
    const wchar_t *aotOverride = (argc >= 6 && argv[5][0] != L'\0' && wcscmp(argv[5], L"-") != 0) ? argv[5] : nullptr;
    unsigned flags = 0u;
    if (argc >= 7) {
        wchar_t *fend = nullptr;
        unsigned long fv = wcstoul(argv[6], &fend, 10);
        if (fend && *fend == L'\0') flags = static_cast<unsigned>(fv);
    }

    HMODULE mod = LoadLibraryExW(L"chrix-job.dll", nullptr, LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!mod) return 3;
    auto fn = reinterpret_cast<OwnerEx2Fn>(GetProcAddress(mod, "chrix_runtime_owner_ex2"));
    if (!fn) return 4;
    return fn(argv[1], argv[2], static_cast<unsigned>(machine), kOverride, aotOverride, flags);
}
