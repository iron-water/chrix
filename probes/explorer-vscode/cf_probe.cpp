// SPDX-License-Identifier: GPL-2.0-or-later
#define UNICODE
#define _UNICODE
#define NOMINMAX
#include <windows.h>
#include <cfapi.h>
#include <stdio.h>
#include <string>
#include <vector>

#ifndef CF_SIZE_OF_OP_PARAM
#define CF_SIZE_OF_OP_PARAM(field) (FIELD_OFFSET(CF_OPERATION_PARAMETERS, field) + sizeof(((CF_OPERATION_PARAMETERS*)0)->field))
#endif

static CF_CONNECTION_KEY g_conn = {};
static const char kInitialBytes[] = "hello-from-chrix-cloudfiles-probe\n";

static void FillMetadata(CF_FS_METADATA& meta, LONGLONG size, bool isDir) {
    ZeroMemory(&meta, sizeof(meta));
    FILETIME ft = {};
    GetSystemTimeAsFileTime(&ft);
    LARGE_INTEGER now = {};
    now.LowPart = ft.dwLowDateTime;
    now.HighPart = (LONG)ft.dwHighDateTime;
    meta.BasicInfo.CreationTime = now;
    meta.BasicInfo.LastAccessTime = now;
    meta.BasicInfo.LastWriteTime = now;
    meta.BasicInfo.ChangeTime = now;
    meta.BasicInfo.FileAttributes = isDir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    meta.FileSize.QuadPart = isDir ? 0 : size;
}

static void CALLBACK OnFetchPlaceholders(const CF_CALLBACK_INFO* info, const CF_CALLBACK_PARAMETERS* params) {
    wprintf(L"[cb] FETCH_PLACEHOLDERS path='%ls' pattern='%ls'\n",
            info->NormalizedPath ? info->NormalizedPath : L"",
            params->FetchPlaceholders.Pattern ? params->FetchPlaceholders.Pattern : L"");

    CF_PLACEHOLDER_CREATE_INFO items[2] = {};
    const char id0[] = "file:/hello.txt";
    items[0].RelativeFileName = L"hello.txt";
    FillMetadata(items[0].FsMetadata, sizeof(kInitialBytes) - 1, false);
    items[0].FileIdentity = id0;
    items[0].FileIdentityLength = (DWORD)(sizeof(id0) - 1);
    items[0].Flags = CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC;

    const char id1[] = "dir:/sub";
    items[1].RelativeFileName = L"sub";
    FillMetadata(items[1].FsMetadata, 0, true);
    items[1].FileIdentity = id1;
    items[1].FileIdentityLength = (DWORD)(sizeof(id1) - 1);
    items[1].Flags = CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC;

    // Only populate top-level root for this smoke probe; subdirectory returns 0 children.
    bool isRoot = (info->NormalizedPath == nullptr || wcscmp(info->NormalizedPath, L"\\") == 0 ||
                   wcslen(info->NormalizedPath) <= wcslen(L"\\"));
    // Check FileIdentity to distinguish root vs /sub
    std::string fid;
    if (info->FileIdentity && info->FileIdentityLength > 0) {
        fid.assign((const char*)info->FileIdentity, info->FileIdentityLength);
    }

    CF_OPERATION_INFO op = {};
    op.StructSize = sizeof(op);
    op.Type = CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS;
    op.ConnectionKey = info->ConnectionKey;
    op.TransferKey = info->TransferKey;

    CF_OPERATION_PARAMETERS opParams = {};
    opParams.ParamSize = CF_SIZE_OF_OP_PARAM(TransferPlaceholders);
    opParams.TransferPlaceholders.CompletionStatus = 0; // STATUS_SUCCESS
    if (fid == "dir:/sub") {
        opParams.TransferPlaceholders.PlaceholderTotalCount.QuadPart = 0;
        opParams.TransferPlaceholders.PlaceholderArray = nullptr;
        opParams.TransferPlaceholders.PlaceholderCount = 0;
    } else {
        (void)isRoot;
        opParams.TransferPlaceholders.Flags = CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_DISABLE_ON_DEMAND_POPULATION;
        opParams.TransferPlaceholders.PlaceholderTotalCount.QuadPart = 2;
        opParams.TransferPlaceholders.PlaceholderArray = items;
        opParams.TransferPlaceholders.PlaceholderCount = 2;
    }
    HRESULT hr = CfExecute(&op, &opParams);
    wprintf(L"[cb] TRANSFER_PLACEHOLDERS fid='%S' hr=0x%08lX processed=%lu\n",
            fid.c_str(), (unsigned long)hr, opParams.TransferPlaceholders.EntriesProcessed);
}

static void CALLBACK OnFetchData(const CF_CALLBACK_INFO* info, const CF_CALLBACK_PARAMETERS* params) {
    std::string fid;
    if (info->FileIdentity && info->FileIdentityLength > 0) {
        fid.assign((const char*)info->FileIdentity, info->FileIdentityLength);
    }
    wprintf(L"[cb] FETCH_DATA path='%ls' fid='%S' off=%lld len=%lld\n",
            info->NormalizedPath ? info->NormalizedPath : L"",
            fid.c_str(),
            params->FetchData.RequiredFileOffset.QuadPart,
            params->FetchData.RequiredLength.QuadPart);

    CF_OPERATION_INFO op = {};
    op.StructSize = sizeof(op);
    op.Type = CF_OPERATION_TYPE_TRANSFER_DATA;
    op.ConnectionKey = info->ConnectionKey;
    op.TransferKey = info->TransferKey;

    CF_OPERATION_PARAMETERS opParams = {};
    opParams.ParamSize = CF_SIZE_OF_OP_PARAM(TransferData);
    opParams.TransferData.CompletionStatus = 0;
    opParams.TransferData.Buffer = kInitialBytes;
    opParams.TransferData.Offset.QuadPart = 0;
    opParams.TransferData.Length.QuadPart = (LONGLONG)(sizeof(kInitialBytes) - 1);

    HRESULT hr = CfExecute(&op, &opParams);
    wprintf(L"[cb] TRANSFER_DATA hr=0x%08lX\n", (unsigned long)hr);
}

int wmain(int argc, wchar_t** argv) {
    CF_PLATFORM_INFO plat = {};
    HRESULT hr = CfGetPlatformInfo(&plat);
    wprintf(L"CfGetPlatformInfo hr=0x%08lX build=%lu rev=%lu integ=%lu\n",
            (unsigned long)hr, plat.BuildNumber, plat.RevisionNumber, plat.IntegrationNumber);
    if (FAILED(hr) || argc < 2) return 1;

    std::wstring root = argv[1];
    CreateDirectoryW(root.c_str(), nullptr);

    // GUID {9A7E0F61-2C6D-4B5B-9A2D-001122334455}
    GUID provId = {0x9a7e0f61, 0x2c6d, 0x4b5b, {0x9a, 0x2d, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55}};
    const char rootId[] = "root:/";

    CF_SYNC_REGISTRATION reg = {};
    reg.StructSize = sizeof(reg);
    reg.ProviderName = L"ChrixProbe";
    reg.ProviderVersion = L"0.1";
    reg.SyncRootIdentity = rootId;
    reg.SyncRootIdentityLength = (DWORD)(sizeof(rootId) - 1);
    reg.ProviderId = provId;

    CF_SYNC_POLICIES pol = {};
    pol.StructSize = sizeof(pol);
    pol.Hydration.Primary = CF_HYDRATION_POLICY_FULL;
    pol.Population.Primary = CF_POPULATION_POLICY_PARTIAL;
    pol.InSync = CF_INSYNC_POLICY_NONE;
    pol.HardLink = CF_HARDLINK_POLICY_NONE;
    pol.PlaceholderManagement = CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT;

    hr = CfRegisterSyncRoot(root.c_str(), &reg, &pol, CF_REGISTER_FLAG_NONE);
    wprintf(L"CfRegisterSyncRoot hr=0x%08lX\n", (unsigned long)hr);
    if (FAILED(hr)) return 2;

    CF_CALLBACK_REGISTRATION cbs[] = {
        {CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS, OnFetchPlaceholders},
        {CF_CALLBACK_TYPE_FETCH_DATA, OnFetchData},
        CF_CALLBACK_REGISTRATION_END
    };

    hr = CfConnectSyncRoot(root.c_str(), cbs, nullptr, CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO | CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH, &g_conn);
    wprintf(L"CfConnectSyncRoot hr=0x%08lX\n", (unsigned long)hr);
    if (FAILED(hr)) {
        CfUnregisterSyncRoot(root.c_str());
        return 3;
    }

    // Test listing & reading from a SEPARATE child process so cldflt routes through sync callbacks!
    std::wstring cmd = L"cmd.exe /c \"dir /b \"" + root + L"\" && type \"" + root + L"\\hello.txt\"\"";
    wprintf(L"[spawn] %ls\n", cmd.c_str());
    STARTUPINFOW si = {sizeof(si)};
    PROCESS_INFORMATION pi = {};
    if (CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    // Also test modifying the hydrated file from a separate child process!
    std::wstring fpath = root + L"\\hello.txt";
    HANDLE hw = CreateFileW(fpath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hw != INVALID_HANDLE_VALUE) {
        const char edited[] = "edited-from-win32!\n";
        DWORD written = 0;
        SetFilePointer(hw, 0, nullptr, FILE_BEGIN);
        SetEndOfFile(hw);
        BOOL ok = WriteFile(hw, edited, sizeof(edited) - 1, &written, nullptr);
        wprintf(L"[write] ok=%d bytes=%lu\n", ok, written);
        CloseHandle(hw);
    } else {
        wprintf(L"[write] CreateFileW failed err=%lu\n", GetLastError());
    }

    // Re-read edited file
    HANDLE hf = CreateFileW(fpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf != INVALID_HANDLE_VALUE) {
        char buf[128] = {};
        DWORD read = 0;
        ReadFile(hf, buf, sizeof(buf) - 1, &read, nullptr);
        wprintf(L"[re-read] bytes=%lu content='%S'\n", read, buf);
        CloseHandle(hf);
    }

    HRESULT hrDisc = CfDisconnectSyncRoot(g_conn);
    HRESULT hrUnreg = CfUnregisterSyncRoot(root.c_str());
    wprintf(L"Disconnect=0x%08lX Unregister=0x%08lX\n", (unsigned long)hrDisc, (unsigned long)hrUnreg);
    return 0;
}
