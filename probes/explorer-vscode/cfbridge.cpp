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

static constexpr DWORD kStatusSuccess = 0x00000000u;
static constexpr DWORD kStatusUnsuccessful = 0xC0000001u;
static constexpr DWORD kStatusAccessDenied = 0xC0000022u;

struct DirEntryItem {
    std::wstring name;
    std::string identity;
    bool isDir;
    LONGLONG size;
    LONGLONG mtimeFileTime;
};

struct DirFetchCtx {
    std::vector<DirEntryItem> entries;
};

struct DataFetchCtx {
    CF_CONNECTION_KEY conn;
    CF_TRANSFER_KEY transferKey;
    LONGLONG fileSize;
    bool failed;
};

typedef int (__stdcall *FetchDirFn)(const wchar_t* relPath, void* dirCtx);
typedef int (__stdcall *FetchDataFn)(const wchar_t* relPath, LONGLONG offset, LONGLONG length, void* dataCtx);
typedef void (__stdcall *NotifyPathFn)(const wchar_t* relPath, int flags);
typedef int (__stdcall *AckPathFn)(const wchar_t* relPath, int flags);
typedef int (__stdcall *AckRenameFn)(const wchar_t* oldRelPath, const wchar_t* newRelPath, int flags);

struct BridgeState {
    std::wstring syncRoot;
    std::wstring canonicalRootVolRel; // Forward-slash normalized volume-relative root without leading/trailing slash.
    DWORD volumeSerial = 0;
    CF_CONNECTION_KEY conn = {};
    FetchDirFn onFetchDir = nullptr;
    FetchDataFn onFetchData = nullptr;
    NotifyPathFn onClose = nullptr;
    AckPathFn onDelete = nullptr;
    AckRenameFn onRename = nullptr;
};

static std::wstring CanonForwardVolRel(std::wstring s) {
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

static bool ResolveSyncRootCanonical(const std::wstring& rootPath, std::wstring& outVolRel, DWORD& outVolSerial) {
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

static bool HasDotSegments(const std::wstring& rel) {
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

static bool TryNormalizeCallbackPath(const CF_CALLBACK_INFO* info, const BridgeState* st, const wchar_t* rawPath, std::wstring& outRel) {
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

static void FillBasicMeta(CF_FS_METADATA& meta, bool isDir, LONGLONG size, LONGLONG mtimeFileTime) {
    ZeroMemory(&meta, sizeof(meta));
    LARGE_INTEGER ts = {};
    if (mtimeFileTime > 0) {
        ts.QuadPart = mtimeFileTime;
    } else {
        FILETIME ft = {};
        GetSystemTimeAsFileTime(&ft);
        ts.LowPart = ft.dwLowDateTime;
        ts.HighPart = (LONG)ft.dwHighDateTime;
    }
    meta.BasicInfo.CreationTime = ts;
    meta.BasicInfo.LastAccessTime = ts;
    meta.BasicInfo.LastWriteTime = ts;
    meta.BasicInfo.ChangeTime = ts;
    meta.BasicInfo.FileAttributes = isDir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    meta.FileSize.QuadPart = isDir ? 0 : size;
}

static void CALLBACK CfCbFetchPlaceholders(const CF_CALLBACK_INFO* info, const CF_CALLBACK_PARAMETERS* params) {
    (void)params;
    auto* st = static_cast<BridgeState*>(info->CallbackContext);
    std::wstring rel;
    bool pathOk = TryNormalizeCallbackPath(info, st, info->NormalizedPath, rel);

    DirFetchCtx ctx;
    int rc = (pathOk && st->onFetchDir) ? st->onFetchDir(rel.c_str(), &ctx) : -1;

    std::vector<CF_PLACEHOLDER_CREATE_INFO> items(ctx.entries.size());
    for (size_t i = 0; i < ctx.entries.size(); ++i) {
        auto& src = ctx.entries[i];
        auto& dst = items[i];
        ZeroMemory(&dst, sizeof(dst));
        dst.RelativeFileName = src.name.c_str();
        FillBasicMeta(dst.FsMetadata, src.isDir, src.size, src.mtimeFileTime);
        dst.FileIdentity = src.identity.data();
        dst.FileIdentityLength = (DWORD)src.identity.size();
        dst.Flags = CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC;
    }

    CF_OPERATION_INFO op = {};
    op.StructSize = sizeof(op);
    op.Type = CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS;
    op.ConnectionKey = info->ConnectionKey;
    op.TransferKey = info->TransferKey;

    CF_OPERATION_PARAMETERS p = {};
    p.ParamSize = CF_SIZE_OF_OP_PARAM(TransferPlaceholders);
    if (rc != 0) {
        p.TransferPlaceholders.CompletionStatus = (NTSTATUS)kStatusUnsuccessful;
        p.TransferPlaceholders.PlaceholderTotalCount.QuadPart = 0;
        p.TransferPlaceholders.PlaceholderArray = nullptr;
        p.TransferPlaceholders.PlaceholderCount = 0;
    } else {
        p.TransferPlaceholders.CompletionStatus = (NTSTATUS)kStatusSuccess;
        p.TransferPlaceholders.Flags = CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_DISABLE_ON_DEMAND_POPULATION;
        p.TransferPlaceholders.PlaceholderTotalCount.QuadPart = (LONGLONG)items.size();
        p.TransferPlaceholders.PlaceholderArray = items.empty() ? nullptr : items.data();
        p.TransferPlaceholders.PlaceholderCount = (DWORD)items.size();
    }
    CfExecute(&op, &p);
}

static void CALLBACK CfCbFetchData(const CF_CALLBACK_INFO* info, const CF_CALLBACK_PARAMETERS* params) {
    auto* st = static_cast<BridgeState*>(info->CallbackContext);
    std::wstring rel;
    bool pathOk = TryNormalizeCallbackPath(info, st, info->NormalizedPath, rel);

    DataFetchCtx ctx = {};
    ctx.conn = info->ConnectionKey;
    ctx.transferKey = info->TransferKey;
    ctx.fileSize = info->FileSize.QuadPart;
    ctx.failed = false;

    int rc = (pathOk && st->onFetchData)
        ? st->onFetchData(rel.c_str(), params->FetchData.RequiredFileOffset.QuadPart, params->FetchData.RequiredLength.QuadPart, &ctx)
        : -1;

    if (rc != 0 || ctx.failed) {
        CF_OPERATION_INFO op = {};
        op.StructSize = sizeof(op);
        op.Type = CF_OPERATION_TYPE_TRANSFER_DATA;
        op.ConnectionKey = info->ConnectionKey;
        op.TransferKey = info->TransferKey;

        CF_OPERATION_PARAMETERS p = {};
        p.ParamSize = CF_SIZE_OF_OP_PARAM(TransferData);
        p.TransferData.CompletionStatus = (NTSTATUS)kStatusUnsuccessful;
        p.TransferData.Buffer = nullptr;
        p.TransferData.Offset = params->FetchData.RequiredFileOffset;
        p.TransferData.Length = params->FetchData.RequiredLength;
        CfExecute(&op, &p);
    }
}

static void CALLBACK CfCbCloseCompletion(const CF_CALLBACK_INFO* info, const CF_CALLBACK_PARAMETERS* params) {
    auto* st = static_cast<BridgeState*>(info->CallbackContext);
    if (!st->onClose) return;
    if ((params->CloseCompletion.Flags & CF_CALLBACK_CLOSE_COMPLETION_FLAG_DELETED) != 0) return;
    std::wstring rel;
    if (!TryNormalizeCallbackPath(info, st, info->NormalizedPath, rel) || rel.empty()) return;
    st->onClose(rel.c_str(), (int)params->CloseCompletion.Flags);
}

static void CALLBACK CfCbDeleteNotify(const CF_CALLBACK_INFO* info, const CF_CALLBACK_PARAMETERS* params) {
    auto* st = static_cast<BridgeState*>(info->CallbackContext);
    std::wstring rel;
    int rc = -1;
    if (TryNormalizeCallbackPath(info, st, info->NormalizedPath, rel) && !rel.empty()) {
        rc = st->onDelete ? st->onDelete(rel.c_str(), (int)params->Delete.Flags) : 0;
    }

    CF_OPERATION_INFO op = {};
    op.StructSize = sizeof(op);
    op.Type = CF_OPERATION_TYPE_ACK_DELETE;
    op.ConnectionKey = info->ConnectionKey;
    op.TransferKey = info->TransferKey;
    CF_OPERATION_PARAMETERS p = {};
    p.ParamSize = CF_SIZE_OF_OP_PARAM(AckDelete);
    p.AckDelete.CompletionStatus = (NTSTATUS)(rc == 0 ? kStatusSuccess : kStatusAccessDenied);
    CfExecute(&op, &p);
}

static void CALLBACK CfCbRenameNotify(const CF_CALLBACK_INFO* info, const CF_CALLBACK_PARAMETERS* params) {
    auto* st = static_cast<BridgeState*>(info->CallbackContext);
    const bool srcIn = (params->Rename.Flags & CF_CALLBACK_RENAME_FLAG_SOURCE_IN_SCOPE) != 0;
    const bool dstIn = (params->Rename.Flags & CF_CALLBACK_RENAME_FLAG_TARGET_IN_SCOPE) != 0;

    int rc = -1;
    std::wstring oldRel;
    std::wstring newRel;
    if (!srcIn) {
        rc = 0; // Moving into sync root: allow NTFS rename; watcher syncs new file to guest.
    } else if (TryNormalizeCallbackPath(info, st, info->NormalizedPath, oldRel) && !oldRel.empty()) {
        if (dstIn) {
            if (TryNormalizeCallbackPath(info, st, params->Rename.TargetPath, newRel) && !newRel.empty()) {
                rc = st->onRename ? st->onRename(oldRel.c_str(), newRel.c_str(), (int)params->Rename.Flags) : 0;
            }
        } else {
            // Moving out of sync root: remove from guest only if guest deletion succeeds.
            rc = st->onDelete ? st->onDelete(oldRel.c_str(), (int)params->Rename.Flags) : 0;
        }
    }

    CF_OPERATION_INFO op = {};
    op.StructSize = sizeof(op);
    op.Type = CF_OPERATION_TYPE_ACK_RENAME;
    op.ConnectionKey = info->ConnectionKey;
    op.TransferKey = info->TransferKey;
    CF_OPERATION_PARAMETERS p = {};
    p.ParamSize = CF_SIZE_OF_OP_PARAM(AckRename);
    p.AckRename.CompletionStatus = (NTSTATUS)(rc == 0 ? kStatusSuccess : kStatusAccessDenied);
    CfExecute(&op, &p);
}

extern "C" {

__declspec(dllexport) int __stdcall chrix_cf_register(const wchar_t* rootPath, const wchar_t* providerName, const wchar_t* providerVersion) {
    if (!rootPath || !providerName || !providerVersion) return E_INVALIDARG;
    CreateDirectoryW(rootPath, nullptr);
    GUID provId = {0x9a7e0f61, 0x2c6d, 0x4b5b, {0x9a, 0x2d, 0x71, 0x82, 0x33, 0x44, 0x55, 0x66}};
    const char rootId[] = "chrix-root";

    CF_SYNC_REGISTRATION reg = {};
    reg.StructSize = sizeof(reg);
    reg.ProviderName = providerName;
    reg.ProviderVersion = providerVersion;
    reg.SyncRootIdentity = rootId;
    reg.SyncRootIdentityLength = (DWORD)(sizeof(rootId) - 1);
    reg.ProviderId = provId;

    CF_SYNC_POLICIES pol = {};
    pol.StructSize = sizeof(pol);
    pol.Hydration.Primary = CF_HYDRATION_POLICY_FULL;
    pol.Population.Primary = CF_POPULATION_POLICY_PARTIAL;
    pol.InSync = CF_INSYNC_POLICY_TRACK_ALL | CF_INSYNC_POLICY_PRESERVE_INSYNC_FOR_SYNC_ENGINE;
    pol.HardLink = CF_HARDLINK_POLICY_NONE;
    pol.PlaceholderManagement = CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT;

    HRESULT hr = CfRegisterSyncRoot(rootPath, &reg, &pol, CF_REGISTER_FLAG_NONE);
    if (FAILED(hr)) {
        hr = CfRegisterSyncRoot(rootPath, &reg, &pol, CF_REGISTER_FLAG_UPDATE);
    }
    return (int)hr;
}

__declspec(dllexport) int __stdcall chrix_cf_unregister(const wchar_t* rootPath) {
    if (!rootPath) return E_INVALIDARG;
    return (int)CfUnregisterSyncRoot(rootPath);
}

__declspec(dllexport) int __stdcall chrix_cf_connect(
    const wchar_t* rootPath,
    FetchDirFn onFetchDir,
    FetchDataFn onFetchData,
    NotifyPathFn onClose,
    AckPathFn onDelete,
    AckRenameFn onRename,
    void** outHandle
) {
    if (!rootPath || !outHandle) return E_INVALIDARG;
    *outHandle = nullptr;
    auto* st = new BridgeState();
    st->syncRoot = rootPath;
    if (!ResolveSyncRootCanonical(st->syncRoot, st->canonicalRootVolRel, st->volumeSerial)) {
        delete st;
        return (int)HRESULT_FROM_WIN32(GetLastError() ? GetLastError() : ERROR_BAD_PATHNAME);
    }
    st->onFetchDir = onFetchDir;
    st->onFetchData = onFetchData;
    st->onClose = onClose;
    st->onDelete = onDelete;
    st->onRename = onRename;

    CF_CALLBACK_REGISTRATION cbs[] = {
        {CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS, CfCbFetchPlaceholders},
        {CF_CALLBACK_TYPE_FETCH_DATA, CfCbFetchData},
        {CF_CALLBACK_TYPE_NOTIFY_FILE_CLOSE_COMPLETION, CfCbCloseCompletion},
        {CF_CALLBACK_TYPE_NOTIFY_DELETE, CfCbDeleteNotify},
        {CF_CALLBACK_TYPE_NOTIFY_RENAME, CfCbRenameNotify},
        CF_CALLBACK_REGISTRATION_END
    };

    HRESULT hr = CfConnectSyncRoot(
        rootPath,
        cbs,
        st,
        CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO | CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH,
        &st->conn);
    if (FAILED(hr)) {
        delete st;
        return (int)hr;
    }
    *outHandle = st;
    return 0;
}

__declspec(dllexport) int __stdcall chrix_cf_disconnect(void* handle) {
    if (!handle) return 0;
    auto* st = static_cast<BridgeState*>(handle);
    HRESULT hr = CfDisconnectSyncRoot(st->conn);
    delete st;
    return (int)hr;
}

__declspec(dllexport) int __stdcall chrix_cf_add_dir_entry(
    void* dirCtx,
    const wchar_t* name,
    int isDir,
    LONGLONG size,
    LONGLONG mtimeFileTime,
    const char* identityUtf8
) {
    if (!dirCtx || !name || !identityUtf8) return E_INVALIDARG;
    auto* ctx = static_cast<DirFetchCtx*>(dirCtx);
    DirEntryItem item;
    item.name = name;
    item.identity = identityUtf8;
    item.isDir = isDir != 0;
    item.size = size;
    item.mtimeFileTime = mtimeFileTime;
    ctx->entries.push_back(std::move(item));
    return 0;
}

__declspec(dllexport) int __stdcall chrix_cf_transfer_data(void* dataCtx, const void* buffer, LONGLONG offset, LONGLONG length) {
    if (!dataCtx) return E_INVALIDARG;
    auto* ctx = static_cast<DataFetchCtx*>(dataCtx);

    CF_OPERATION_INFO op = {};
    op.StructSize = sizeof(op);
    op.Type = CF_OPERATION_TYPE_TRANSFER_DATA;
    op.ConnectionKey = ctx->conn;
    op.TransferKey = ctx->transferKey;

    CF_OPERATION_PARAMETERS p = {};
    p.ParamSize = CF_SIZE_OF_OP_PARAM(TransferData);
    p.TransferData.CompletionStatus = (NTSTATUS)kStatusSuccess;
    p.TransferData.Buffer = buffer;
    p.TransferData.Offset.QuadPart = offset;
    p.TransferData.Length.QuadPart = length;

    HRESULT hr = CfExecute(&op, &p);
    if (FAILED(hr)) {
        ctx->failed = true;
    }
    return (int)hr;
}

__declspec(dllexport) int __stdcall chrix_cf_get_sync_state(const wchar_t* fullPath, int* isPlaceholder, int* isInSync) {
    if (!fullPath || !isPlaceholder || !isInSync) return E_INVALIDARG;
    *isPlaceholder = 0;
    *isInSync = 0;
    HANDLE h = CreateFileW(
        fullPath,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return (int)HRESULT_FROM_WIN32(GetLastError());
    }
    BYTE buf[512] = {};
    DWORD ret = 0;
    HRESULT hr = CfGetPlaceholderInfo(h, CF_PLACEHOLDER_INFO_STANDARD, buf, sizeof(buf), &ret);
    CloseHandle(h);
    if (hr == HRESULT_FROM_WIN32(ERROR_NOT_A_CLOUD_FILE)) {
        return 0;
    }
    if (FAILED(hr)) {
        return (int)hr;
    }
    auto* stdInfo = reinterpret_cast<const CF_PLACEHOLDER_STANDARD_INFO*>(buf);
    *isPlaceholder = 1;
    *isInSync = (stdInfo->InSyncState == CF_IN_SYNC_STATE_IN_SYNC && stdInfo->ModifiedDataSize.QuadPart == 0) ? 1 : 0;
    return 0;
}

__declspec(dllexport) int __stdcall chrix_cf_mark_in_sync(const wchar_t* fullPath, const char* identityUtf8, LONGLONG mtimeFileTime) {
    if (!fullPath || !identityUtf8) return E_INVALIDARG;
    HANDLE h = CreateFileW(
        fullPath,
        FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return (int)HRESULT_FROM_WIN32(GetLastError());
    }

    BYTE buf[512] = {};
    DWORD ret = 0;
    HRESULT hr = CfGetPlaceholderInfo(h, CF_PLACEHOLDER_INFO_BASIC, buf, sizeof(buf), &ret);
    if (hr == HRESULT_FROM_WIN32(ERROR_NOT_A_CLOUD_FILE)) {
        DWORD attrs = GetFileAttributesW(fullPath);
        bool isDir = (attrs != INVALID_FILE_ATTRIBUTES) && ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0);
        DWORD idLen = (DWORD)strlen(identityUtf8);
        CF_CONVERT_FLAGS convFlags = CF_CONVERT_FLAG_MARK_IN_SYNC;
        if (isDir) {
            convFlags |= CF_CONVERT_FLAG_ENABLE_ON_DEMAND_POPULATION;
        }
        hr = CfConvertToPlaceholder(h, identityUtf8, idLen, convFlags, nullptr, nullptr);
    } else if (SUCCEEDED(hr)) {
        if (mtimeFileTime > 0) {
            FILE_BASIC_INFO fbi = {};
            if (GetFileInformationByHandleEx(h, FileBasicInfo, &fbi, sizeof(fbi))) {
                fbi.LastWriteTime.QuadPart = mtimeFileTime;
                fbi.ChangeTime.QuadPart = mtimeFileTime;
                SetFileInformationByHandle(h, FileBasicInfo, &fbi, sizeof(fbi));
            }
        }
        USN usn = 0;
        hr = CfSetInSyncState(h, CF_IN_SYNC_STATE_IN_SYNC, CF_SET_IN_SYNC_FLAG_NONE, &usn);
    }
    CloseHandle(h);
    return (int)hr;
}

} // extern "C"
