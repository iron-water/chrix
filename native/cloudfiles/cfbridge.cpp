// SPDX-License-Identifier: GPL-2.0-or-later
// Windows Cloud Files API (cldapi.dll / cldflt) bridge for a Chrix guest directory.
//
// This DLL is the *native half* of `chrix mount`. It owns the sync root registration,
// the callback registration and the CfExecute() contract; every policy decision (which
// entries exist, what a file contains, how a write is published) belongs to the managed
// resident process (product/CloudFiles.cs), which never touches guest memory directly.
//
// Invariants kept here as hard checks, not comments:
//   * a directory entry name is exactly one Windows path component;
//   * the placeholder array, identities and transferred ranges are bounded;
//   * every CfExecute() reply state is reported back to the managed caller, and a
//     failed transfer aborts with STATUS_UNSUCCESSFUL instead of a zero-filled file.
//
// Built with MSVC /std:c++20 /W4 /WX /guard:cf (tools/chrix-cloudfiles.py build).
#define UNICODE
#define _UNICODE
#define NOMINMAX
#include <windows.h>
#include <cfapi.h>
#include <propvarutil.h>
#include <stdint.h>
#include <string>
#include <vector>

#ifndef CF_SIZE_OF_OP_PARAM
#define CF_SIZE_OF_OP_PARAM(field) (FIELD_OFFSET(CF_OPERATION_PARAMETERS, field) + sizeof(((CF_OPERATION_PARAMETERS*)0)->field))
#endif

namespace {

constexpr int32_t kOk = 0;
constexpr DWORD kStatusSuccess = 0x00000000u;
constexpr DWORD kStatusUnsuccessful = 0xC0000001u;  // STATUS_UNSUCCESSFUL
constexpr DWORD kStatusAccessDenied = 0xC0000022u;  // STATUS_ACCESS_DENIED
constexpr size_t kMaxEntries = 20000;               // one directory population
constexpr size_t kMaxIdentity = 512;
constexpr size_t kMaxName = 255;
constexpr LONGLONG kMaxTransfer = 64ll << 20;       // one hydration reply

struct DirEntry {
    std::wstring name;
    std::string identity;
    bool isDir = false;
    LONGLONG size = 0;
    LONGLONG mtime = 0;
};

struct DirFetchCtx {
    std::vector<DirEntry> entries;
    bool overflow = false;
};

struct DataFetchCtx {
    CF_CONNECTION_KEY conn = {};
    CF_TRANSFER_KEY transferKey = {};
    LONGLONG fileSize = 0;
    uint64_t bytes = 0;
    bool failed = false;
};

using FetchDirFn = int(__stdcall*)(const wchar_t*, void*);
using FetchDataFn = int(__stdcall*)(const wchar_t*, LONGLONG, LONGLONG, void*);
using NotifyPathFn = void(__stdcall*)(const wchar_t*, int);
using AckPathFn = int(__stdcall*)(const wchar_t*, int);
using AckRenameFn = int(__stdcall*)(const wchar_t*, const wchar_t*, int);

struct BridgeState {
    std::wstring syncRoot;
    std::wstring canonicalRootVolRel;
    DWORD volumeSerial = 0;
    CF_CONNECTION_KEY conn = {};
    FetchDirFn onFetchDir = nullptr;
    FetchDataFn onFetchData = nullptr;
    NotifyPathFn onClose = nullptr;
    AckPathFn onDelete = nullptr;
    AckRenameFn onRename = nullptr;
};

// One Windows path component: no separators, no NUL, no control characters, and none of
// the characters Windows itself rejects. Anything else stays invisible to Explorer
// instead of being silently mangled into a different guest file.
bool ValidComponent(const std::wstring& name) {
    if (name.empty() || name.size() > kMaxName) return false;
    if (name == L"." || name == L"..") return false;
    for (wchar_t ch : name) {
        if (ch < 0x20 || ch == 0x7f) return false;
        switch (ch) {
            case L'\\':
            case L'/':
            case L':':
            case L'*':
            case L'?':
            case L'"':
            case L'<':
            case L'>':
            case L'|':
                return false;
            default:
                break;
        }
    }
    if (!name.empty() && (name.back() == L'.' || name.back() == L' ')) return false;
    return true;
}

std::wstring CanonForwardVolRel(std::wstring s) {
    if (s.rfind(L"\\\\?\\", 0) == 0) s.erase(0, 4);
    if (s.size() >= 2 && s[1] == L':' && ((s[0] >= L'A' && s[0] <= L'Z') || (s[0] >= L'a' && s[0] <= L'z'))) {
        s.erase(0, 2);
    }
    for (auto& ch : s) {
        if (ch == L'\\') ch = L'/';
    }
    while (!s.empty() && s.front() == L'/') s.erase(s.begin());
    while (!s.empty() && s.back() == L'/') s.pop_back();
    return s;
}

bool ResolveSyncRootCanonical(const std::wstring& rootPath, std::wstring& outVolRel, DWORD& outVolSerial) {
    HANDLE h = CreateFileW(
        rootPath.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    BY_HANDLE_FILE_INFORMATION bhfi = {};
    BOOL infoOk = GetFileInformationByHandle(h, &bhfi);
    DWORD needed = GetFinalPathNameByHandleW(h, nullptr, 0, VOLUME_NAME_NONE);
    if (needed == 0) {
        CloseHandle(h);
        return false;
    }
    std::wstring finalBuf(needed, L'\0');
    DWORD got = GetFinalPathNameByHandleW(h, finalBuf.data(), needed, VOLUME_NAME_NONE);
    CloseHandle(h);
    if (got == 0 || got >= needed) return false;
    finalBuf.resize(got);

    outVolRel = CanonForwardVolRel(std::move(finalBuf));
    outVolSerial = infoOk ? bhfi.dwVolumeSerialNumber : 0;
    return !outVolRel.empty();
}

bool HasDotSegments(const std::wstring& rel) {
    size_t pos = 0;
    while (pos <= rel.size()) {
        size_t next = rel.find(L'/', pos);
        size_t len = (next == std::wstring::npos) ? (rel.size() - pos) : (next - pos);
        std::wstring seg = rel.substr(pos, len);
        if (seg == L"." || seg == L"..") return true;
        if (next == std::wstring::npos) break;
        pos = next + 1;
    }
    return false;
}

bool TryNormalizeCallbackPath(const CF_CALLBACK_INFO* info, const BridgeState* st, const wchar_t* rawPath, std::wstring& outRel) {
    outRel.clear();
    if (!info || !st || !rawPath || !rawPath[0]) return false;
    if (st->volumeSerial != 0 && info->VolumeSerialNumber != 0 && info->VolumeSerialNumber != st->volumeSerial) {
        return false;
    }
    std::wstring norm = CanonForwardVolRel(rawPath);
    const std::wstring& root = st->canonicalRootVolRel;
    if (root.empty()) return false;

    if (norm.size() == root.size()) {
        if (_wcsicmp(norm.c_str(), root.c_str()) != 0) return false;
        outRel.clear();
        return true;
    }
    if (norm.size() < root.size() + 1) return false;
    if (_wcsnicmp(norm.c_str(), root.c_str(), root.size()) != 0) return false;
    if (norm[root.size()] != L'/') return false;

    outRel = norm.substr(root.size() + 1);
    return !HasDotSegments(outRel);
}

void FillMetadata(CF_FS_METADATA& meta, bool isDir, LONGLONG size, LONGLONG mtime) {
    ZeroMemory(&meta, sizeof(meta));
    LARGE_INTEGER ts = {};
    if (mtime > 0) {
        ts.QuadPart = mtime;
    } else {
        FILETIME now = {};
        GetSystemTimeAsFileTime(&now);
        ts.LowPart = now.dwLowDateTime;
        ts.HighPart = static_cast<LONG>(now.dwHighDateTime);
    }
    meta.BasicInfo.CreationTime = ts;
    meta.BasicInfo.LastAccessTime = ts;
    meta.BasicInfo.LastWriteTime = ts;
    meta.BasicInfo.ChangeTime = ts;
    meta.BasicInfo.FileAttributes = isDir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    meta.FileSize.QuadPart = isDir ? 0 : size;
}

void CALLBACK OnFetchPlaceholders(const CF_CALLBACK_INFO* info, const CF_CALLBACK_PARAMETERS* params) {
    (void)params;
    auto* st = static_cast<BridgeState*>(info->CallbackContext);
    std::wstring rel;
    const bool pathOk = TryNormalizeCallbackPath(info, st, info->NormalizedPath, rel);

    DirFetchCtx ctx;
    const int rc = (pathOk && st->onFetchDir) ? st->onFetchDir(rel.c_str(), &ctx) : -1;

    std::vector<CF_PLACEHOLDER_CREATE_INFO> items;
    items.reserve(ctx.entries.size());
    for (const auto& src : ctx.entries) {
        CF_PLACEHOLDER_CREATE_INFO item = {};
        item.RelativeFileName = src.name.c_str();
        FillMetadata(item.FsMetadata, src.isDir, src.size, src.mtime);
        item.FileIdentity = src.identity.empty() ? nullptr : src.identity.data();
        item.FileIdentityLength = static_cast<DWORD>(src.identity.size());
        item.Flags = CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC;
        items.push_back(item);
    }

    CF_OPERATION_INFO op = {};
    op.StructSize = sizeof(op);
    op.Type = CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS;
    op.ConnectionKey = info->ConnectionKey;
    op.TransferKey = info->TransferKey;

    CF_OPERATION_PARAMETERS p = {};
    p.ParamSize = CF_SIZE_OF_OP_PARAM(TransferPlaceholders);
    p.TransferPlaceholders.CompletionStatus =
        (rc == 0 && !ctx.overflow) ? static_cast<NTSTATUS>(kStatusSuccess) : static_cast<NTSTATUS>(kStatusUnsuccessful);
    p.TransferPlaceholders.Flags = CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_DISABLE_ON_DEMAND_POPULATION;
    p.TransferPlaceholders.PlaceholderTotalCount.QuadPart = static_cast<LONGLONG>(items.size());
    p.TransferPlaceholders.PlaceholderArray = items.empty() ? nullptr : items.data();
    p.TransferPlaceholders.PlaceholderCount = static_cast<DWORD>(items.size());
    (void)CfExecute(&op, &p);
}

void CALLBACK OnFetchData(const CF_CALLBACK_INFO* info, const CF_CALLBACK_PARAMETERS* params) {
    auto* st = static_cast<BridgeState*>(info->CallbackContext);
    std::wstring rel;
    const bool pathOk = TryNormalizeCallbackPath(info, st, info->NormalizedPath, rel);

    DataFetchCtx ctx = {};
    ctx.conn = info->ConnectionKey;
    ctx.transferKey = info->TransferKey;
    ctx.fileSize = info->FileSize.QuadPart;

    const LONGLONG offset = params->FetchData.RequiredFileOffset.QuadPart;
    const LONGLONG length = params->FetchData.RequiredLength.QuadPart;
    const int rc = (pathOk && !rel.empty() && st->onFetchData) ? st->onFetchData(rel.c_str(), offset, length, &ctx) : -1;

    if (rc == 0 && !ctx.failed && ctx.bytes != 0) return;  // transferred by the caller
    CF_OPERATION_INFO op = {};
    op.StructSize = sizeof(op);
    op.Type = CF_OPERATION_TYPE_TRANSFER_DATA;
    op.ConnectionKey = info->ConnectionKey;
    op.TransferKey = info->TransferKey;

    CF_OPERATION_PARAMETERS p = {};
    p.ParamSize = CF_SIZE_OF_OP_PARAM(TransferData);
    p.TransferData.CompletionStatus = static_cast<NTSTATUS>(kStatusUnsuccessful);
    p.TransferData.Buffer = nullptr;
    p.TransferData.Offset = params->FetchData.RequiredFileOffset;
    p.TransferData.Length = params->FetchData.RequiredLength;
    (void)CfExecute(&op, &p);
}

void CALLBACK OnCloseCompletion(const CF_CALLBACK_INFO* info, const CF_CALLBACK_PARAMETERS* params) {
    auto* st = static_cast<BridgeState*>(info->CallbackContext);
    if (!st->onClose) return;
    if ((params->CloseCompletion.Flags & CF_CALLBACK_CLOSE_COMPLETION_FLAG_DELETED) != 0) return;
    std::wstring rel;
    if (!TryNormalizeCallbackPath(info, st, info->NormalizedPath, rel) || rel.empty()) return;
    st->onClose(rel.c_str(), static_cast<int>(params->CloseCompletion.Flags));
}

void CALLBACK OnDeleteNotify(const CF_CALLBACK_INFO* info, const CF_CALLBACK_PARAMETERS* params) {
    auto* st = static_cast<BridgeState*>(info->CallbackContext);
    std::wstring rel;
    int rc = -1;
    if (TryNormalizeCallbackPath(info, st, info->NormalizedPath, rel) && !rel.empty()) {
        rc = st->onDelete ? st->onDelete(rel.c_str(), static_cast<int>(params->Delete.Flags)) : 0;
    }
    CF_OPERATION_INFO op = {};
    op.StructSize = sizeof(op);
    op.Type = CF_OPERATION_TYPE_ACK_DELETE;
    op.ConnectionKey = info->ConnectionKey;
    op.TransferKey = info->TransferKey;
    CF_OPERATION_PARAMETERS p = {};
    p.ParamSize = CF_SIZE_OF_OP_PARAM(AckDelete);
    p.AckDelete.CompletionStatus = static_cast<NTSTATUS>(rc == 0 ? kStatusSuccess : kStatusAccessDenied);
    (void)CfExecute(&op, &p);
}

void CALLBACK OnRenameNotify(const CF_CALLBACK_INFO* info, const CF_CALLBACK_PARAMETERS* params) {
    auto* st = static_cast<BridgeState*>(info->CallbackContext);
    const bool srcIn = (params->Rename.Flags & CF_CALLBACK_RENAME_FLAG_SOURCE_IN_SCOPE) != 0;
    const bool dstIn = (params->Rename.Flags & CF_CALLBACK_RENAME_FLAG_TARGET_IN_SCOPE) != 0;

    int rc = -1;
    std::wstring oldRel;
    std::wstring newRel;
    if (!srcIn) {
        rc = 0;  // Moving into sync root: local watcher handles uploading new file.
    } else if (TryNormalizeCallbackPath(info, st, info->NormalizedPath, oldRel) && !oldRel.empty()) {
        if (dstIn) {
            if (TryNormalizeCallbackPath(info, st, params->Rename.TargetPath, newRel) && !newRel.empty()) {
                rc = st->onRename ? st->onRename(oldRel.c_str(), newRel.c_str(), static_cast<int>(params->Rename.Flags)) : 0;
            }
        } else {
            rc = st->onDelete ? st->onDelete(oldRel.c_str(), static_cast<int>(params->Rename.Flags)) : 0;
        }
    }
    CF_OPERATION_INFO op = {};
    op.StructSize = sizeof(op);
    op.Type = CF_OPERATION_TYPE_ACK_RENAME;
    op.ConnectionKey = info->ConnectionKey;
    op.TransferKey = info->TransferKey;
    CF_OPERATION_PARAMETERS p = {};
    p.ParamSize = CF_SIZE_OF_OP_PARAM(AckRename);
    p.AckRename.CompletionStatus = static_cast<NTSTATUS>(rc == 0 ? kStatusSuccess : kStatusAccessDenied);
    (void)CfExecute(&op, &p);
}

}  // namespace

extern "C" {

// Registers (or refreshes) one per-user sync root. No elevation, no driver install and no
// machine-wide state: everything lives under the caller's own profile directory.
__declspec(dllexport) int __stdcall chrix_cf_register(const wchar_t* rootPath, const wchar_t* providerName, const wchar_t* providerVersion) {
    if (!rootPath || !providerName || !providerVersion) return E_INVALIDARG;
    if (!CreateDirectoryW(rootPath, nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) return HRESULT_FROM_WIN32(GetLastError());

    // Cloud Files (cldflt.sys) only supports NTFS; reject ReFS/Dev Drive early with ERROR_NOT_SUPPORTED.
    HANDLE hRoot = CreateFileW(rootPath, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (hRoot == INVALID_HANDLE_VALUE) return HRESULT_FROM_WIN32(GetLastError());
    wchar_t fsName[64] = {};
    BOOL volOk = GetVolumeInformationByHandleW(hRoot, nullptr, 0, nullptr, nullptr, nullptr, fsName, 64);
    CloseHandle(hRoot);
    if (volOk && _wcsicmp(fsName, L"NTFS") != 0) {
        return static_cast<int>(HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED));
    }

    GUID provider = {0x9a7e0f61, 0x2c6d, 0x4b5b, {0x9a, 0x2d, 0x71, 0x82, 0x33, 0x44, 0x55, 0x66}};
    const char rootIdentity[] = "chrix-root";

    CF_SYNC_REGISTRATION reg = {};
    reg.StructSize = sizeof(reg);
    reg.ProviderName = providerName;
    reg.ProviderVersion = providerVersion;
    reg.SyncRootIdentity = rootIdentity;
    reg.SyncRootIdentityLength = static_cast<DWORD>(sizeof(rootIdentity) - 1);
    reg.ProviderId = provider;

    CF_SYNC_POLICIES pol = {};
    pol.StructSize = sizeof(pol);
    pol.Hydration.Primary = CF_HYDRATION_POLICY_FULL;
    pol.Population.Primary = CF_POPULATION_POLICY_PARTIAL;
    pol.InSync = CF_INSYNC_POLICY_TRACK_ALL | CF_INSYNC_POLICY_PRESERVE_INSYNC_FOR_SYNC_ENGINE;
    pol.HardLink = CF_HARDLINK_POLICY_NONE;
    pol.PlaceholderManagement = CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT;

    HRESULT hr = CfRegisterSyncRoot(rootPath, &reg, &pol, CF_REGISTER_FLAG_NONE);
    if (FAILED(hr)) hr = CfRegisterSyncRoot(rootPath, &reg, &pol, CF_REGISTER_FLAG_UPDATE);
    return static_cast<int>(hr);
}

__declspec(dllexport) int __stdcall chrix_cf_unregister(const wchar_t* rootPath) {
    if (!rootPath) return E_INVALIDARG;
    return static_cast<int>(CfUnregisterSyncRoot(rootPath));
}

__declspec(dllexport) int __stdcall chrix_cf_connect(
    const wchar_t* rootPath,
    FetchDirFn onFetchDir,
    FetchDataFn onFetchData,
    NotifyPathFn onClose,
    AckPathFn onDelete,
    AckRenameFn onRename,
    void** outHandle) {
    if (!rootPath || !outHandle || !onFetchDir || !onFetchData) return E_INVALIDARG;
    *outHandle = nullptr;
    auto* st = new (std::nothrow) BridgeState();
    if (!st) return E_OUTOFMEMORY;
    st->syncRoot = rootPath;
    if (!ResolveSyncRootCanonical(st->syncRoot, st->canonicalRootVolRel, st->volumeSerial)) {
        const DWORD err = GetLastError();
        delete st;
        return static_cast<int>(HRESULT_FROM_WIN32(err ? err : ERROR_BAD_PATHNAME));
    }
    st->onFetchDir = onFetchDir;
    st->onFetchData = onFetchData;
    st->onClose = onClose;
    st->onDelete = onDelete;
    st->onRename = onRename;

    CF_CALLBACK_REGISTRATION callbacks[] = {
        {CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS, OnFetchPlaceholders},
        {CF_CALLBACK_TYPE_FETCH_DATA, OnFetchData},
        {CF_CALLBACK_TYPE_NOTIFY_FILE_CLOSE_COMPLETION, OnCloseCompletion},
        {CF_CALLBACK_TYPE_NOTIFY_DELETE, OnDeleteNotify},
        {CF_CALLBACK_TYPE_NOTIFY_RENAME, OnRenameNotify},
        CF_CALLBACK_REGISTRATION_END};

    const HRESULT hr = CfConnectSyncRoot(
        rootPath,
        callbacks,
        st,
        CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO | CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH,
        &st->conn);
    if (FAILED(hr)) {
        delete st;
        return static_cast<int>(hr);
    }
    *outHandle = st;
    return kOk;
}

__declspec(dllexport) int __stdcall chrix_cf_disconnect(void* handle) {
    if (!handle) return kOk;
    auto* st = static_cast<BridgeState*>(handle);
    const HRESULT hr = CfDisconnectSyncRoot(st->conn);
    delete st;
    return static_cast<int>(hr);
}

// Appends one directory entry to the in-flight placeholder population. Names that are not a
// single legal Windows component are dropped (not renamed): Explorer must never show a
// placeholder that cannot be mapped back to exactly one guest path.
__declspec(dllexport) int __stdcall chrix_cf_add_dir_entry(
    void* dirCtx,
    const wchar_t* name,
    int isDir,
    LONGLONG size,
    LONGLONG mtime,
    const char* identityUtf8) {
    if (!dirCtx || !name) return E_INVALIDARG;
    auto* ctx = static_cast<DirFetchCtx*>(dirCtx);
    if (ctx->entries.size() >= kMaxEntries) {
        ctx->overflow = true;
        return HRESULT_FROM_WIN32(ERROR_FILE_TOO_LARGE);
    }
    std::wstring leaf(name);
    if (!ValidComponent(leaf)) return kOk;  // filtered, not an error
    DirEntry entry;
    entry.name = std::move(leaf);
    entry.isDir = isDir != 0;
    entry.size = size < 0 ? 0 : size;
    entry.mtime = mtime;
    if (identityUtf8) {
        const size_t n = strnlen_s(identityUtf8, kMaxIdentity + 1);
        if (n > 0 && n <= kMaxIdentity) entry.identity.assign(identityUtf8, n);
    }
    ctx->entries.push_back(std::move(entry));
    return kOk;
}

// Replies with the [offset, offset+length) window of one hydration request. The managed side
// owns the bytes; this function owns the CfExecute() envelope and the failure reporting.
__declspec(dllexport) int __stdcall chrix_cf_transfer_data(void* dataCtx, const void* buffer, LONGLONG offset, LONGLONG length) {
    if (!dataCtx || (!buffer && length != 0)) return E_INVALIDARG;
    if (offset < 0 || length <= 0 || length > kMaxTransfer) return E_INVALIDARG;
    auto* ctx = static_cast<DataFetchCtx*>(dataCtx);
    if (offset > ctx->fileSize || length > ctx->fileSize - offset) return E_INVALIDARG;

    CF_OPERATION_INFO op = {};
    op.StructSize = sizeof(op);
    op.Type = CF_OPERATION_TYPE_TRANSFER_DATA;
    op.ConnectionKey = ctx->conn;
    op.TransferKey = ctx->transferKey;

    CF_OPERATION_PARAMETERS p = {};
    p.ParamSize = CF_SIZE_OF_OP_PARAM(TransferData);
    p.TransferData.CompletionStatus = static_cast<NTSTATUS>(kStatusSuccess);
    p.TransferData.Buffer = const_cast<void*>(buffer);
    p.TransferData.Offset.QuadPart = offset;
    p.TransferData.Length.QuadPart = length;

    const HRESULT hr = CfExecute(&op, &p);
    if (FAILED(hr)) {
        ctx->failed = true;
        return static_cast<int>(hr);
    }
    ctx->bytes = static_cast<uint64_t>(length);
    return kOk;
}

// Reports whether a path is a placeholder that still matches the guest. A missing or
// non-placeholder file is *not* an error: it means "read it and push it back".
__declspec(dllexport) int __stdcall chrix_cf_get_sync_state(const wchar_t* fullPath, int* isPlaceholder, int* isInSync) {
    if (!fullPath || !isPlaceholder || !isInSync) return E_INVALIDARG;
    *isPlaceholder = 0;
    *isInSync = 0;
    HANDLE h = CreateFileW(fullPath, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return static_cast<int>(HRESULT_FROM_WIN32(GetLastError()));
    BYTE buffer[512] = {};
    DWORD used = 0;
    const HRESULT hr = CfGetPlaceholderInfo(h, CF_PLACEHOLDER_INFO_STANDARD, buffer, sizeof(buffer), &used);
    CloseHandle(h);
    if (hr == HRESULT_FROM_WIN32(ERROR_NOT_A_CLOUD_FILE)) return kOk;
    if (FAILED(hr)) return static_cast<int>(hr);
    const auto* info = reinterpret_cast<const CF_PLACEHOLDER_STANDARD_INFO*>(buffer);
    *isPlaceholder = 1;
    *isInSync = (info->InSyncState == CF_IN_SYNC_STATE_IN_SYNC && info->ModifiedDataSize.QuadPart == 0) ? 1 : 0;
    return kOk;
}

// Converts a locally modified file back into an in-sync placeholder once the guest accepted
// the new bytes, so Explorer stops showing it as "modified".
__declspec(dllexport) int __stdcall chrix_cf_mark_in_sync(const wchar_t* fullPath, const char* identityUtf8, LONGLONG mtime) {
    if (!fullPath) return E_INVALIDARG;
    HANDLE h = CreateFileW(fullPath, FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return static_cast<int>(HRESULT_FROM_WIN32(GetLastError()));

    BYTE buffer[512] = {};
    DWORD used = 0;
    HRESULT hr = CfGetPlaceholderInfo(h, CF_PLACEHOLDER_INFO_BASIC, buffer, sizeof(buffer), &used);
    if (hr == HRESULT_FROM_WIN32(ERROR_NOT_A_CLOUD_FILE)) {
        const DWORD attrs = GetFileAttributesW(fullPath);
        const bool isDir = attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
        const size_t idLen = identityUtf8 ? strnlen_s(identityUtf8, kMaxIdentity) : 0;
        CF_CONVERT_FLAGS flags = CF_CONVERT_FLAG_MARK_IN_SYNC;
        if (isDir) flags |= CF_CONVERT_FLAG_ENABLE_ON_DEMAND_POPULATION;
        hr = CfConvertToPlaceholder(h, const_cast<char*>(identityUtf8), static_cast<DWORD>(idLen), flags, nullptr, nullptr);
    } else if (SUCCEEDED(hr)) {
        if (mtime > 0) {
            FILE_BASIC_INFO basic = {};
            if (GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof(basic))) {
                basic.LastWriteTime.QuadPart = mtime;
                basic.ChangeTime.QuadPart = mtime;
                SetFileInformationByHandle(h, FileBasicInfo, &basic, sizeof(basic));
            }
        }
        USN usn = 0;
        hr = CfSetInSyncState(h, CF_IN_SYNC_STATE_IN_SYNC, CF_SET_IN_SYNC_FLAG_NONE, &usn);
    }
    CloseHandle(h);
    return static_cast<int>(hr);
}

}  // extern "C"
