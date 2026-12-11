// SPDX-License-Identifier: GPL-2.0-or-later
// Native Windows Projected File System (ProjFS / PrjFlt) bridge DLL for Chrix Tier 1A Explorer mount.
// Compiled with MSVC /W4 /WX /std:c++20 /guard:cf /CETCOMPAT and linked against ProjectedFSLib.lib.
// Works for ordinary non-elevated users once Client-ProjFS is enabled once by an administrator.
#define UNICODE
#define _UNICODE
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <projectedfslib.h>
#include <objbase.h>
#include <algorithm>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <vector>

struct GuidLess {
    bool operator()(const GUID& a, const GUID& b) const {
        return std::memcmp(&a, &b, sizeof(GUID)) < 0;
    }
};

struct DirItem {
    std::wstring name;
    bool isDir = false;
    INT64 size = 0;
    INT64 mtimeFileTime = 0;
};

struct DirListCtx {
    std::vector<DirItem> items;
};

struct DataWriterCtx {
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT ctx = nullptr;
    GUID dataStreamId = {};
    UINT32 writeAlignment = 4096;
    HRESULT lastHr = S_OK;
};

struct EnumSession {
    std::vector<DirItem> entries;
    size_t cursor = 0;
    std::wstring searchExpression;
    bool populated = false;
};

typedef int(__stdcall* PrjListDirFn)(const wchar_t* relPath, void* listCtx);
typedef int(__stdcall* PrjStatFn)(const wchar_t* relPath, int* isDir, INT64* size, INT64* mtimeFileTime);
typedef int(__stdcall* PrjReadDataFn)(const wchar_t* relPath, UINT64 offset, UINT32 length, void* writerCtx);
// Return 0 = allow/ok; non-zero = veto pre-operation (ERROR_ACCESS_DENIED).
// Event types forwarded to managed bridge:
// 1 = modified/closed (POST), 2 = new file/dir created (POST), 3 = deleted (POST cache clear),
// 4 = renamed (POST), 5 = pre-delete (SYNC VETOABLE), 6 = pre-rename (SYNC VETOABLE).
typedef int(__stdcall* PrjNotifyFn)(int eventType, const wchar_t* relPath, const wchar_t* destRelPath, int isDir);
struct ProjState {
    std::wstring rootPath;
    GUID instanceId = {};
    PRJ_NAMESPACE_VIRTUALIZATION_CONTEXT virtCtx = nullptr;
    UINT32 writeAlignment = 4096;
    PrjListDirFn onListDir = nullptr;
    PrjStatFn onStat = nullptr;
    PrjReadDataFn onReadData = nullptr;
    PrjNotifyFn onNotify = nullptr;
    std::mutex enumLock;
    std::map<GUID, EnumSession, GuidLess> enums;
};

static bool ValidComponent(const std::wstring& name) {
    if (name.empty() || name.size() > 255) return false;
    if (name == L"." || name == L"..") return false;
    for (wchar_t ch : name) {
        if (ch < 0x20 || ch == 0x7f) return false;
        switch (ch) {
            case L'\\': case L'/': case L':': case L'*': case L'?':
            case L'"': case L'<': case L'>': case L'|':
                return false;
            default: break;
        }
    }
    if (name.back() == L'.' || name.back() == L' ') return false;
    return true;
}

static bool TryNormalizeRel(PCWSTR path, std::wstring& out) {
    out.clear();
    if (!path || !*path) return true;
    std::wstring s(path);
    for (auto& ch : s) {
        if (ch == L'\\') ch = L'/';
        else if (ch < 0x20 || ch == 0x7f) return false;
    }
    while (!s.empty() && s.front() == L'/') s.erase(s.begin());
    while (!s.empty() && s.back() == L'/') s.pop_back();
    size_t pos = 0;
    while (pos <= s.size() && !s.empty()) {
        size_t next = s.find(L'/', pos);
        size_t len = (next == std::wstring::npos) ? (s.size() - pos) : (next - pos);
        std::wstring seg = s.substr(pos, len);
        if (seg.empty() || seg == L"." || seg == L"..") return false;
        if (next == std::wstring::npos) break;
        pos = next + 1;
    }
    out = std::move(s);
    return true;
}

static void FillBasic(PRJ_FILE_BASIC_INFO& bi, bool isDir, INT64 size, INT64 mtimeFt) {
    ZeroMemory(&bi, sizeof(bi));
    LARGE_INTEGER ts = {};
    if (mtimeFt > 0) {
        ts.QuadPart = mtimeFt;
    } else {
        FILETIME ft = {};
        GetSystemTimeAsFileTime(&ft);
        ts.LowPart = ft.dwLowDateTime;
        ts.HighPart = (LONG)ft.dwHighDateTime;
    }
    bi.IsDirectory = isDir ? TRUE : FALSE;
    bi.FileSize = isDir ? 0 : size;
    bi.CreationTime = ts;
    bi.LastAccessTime = ts;
    bi.LastWriteTime = ts;
    bi.ChangeTime = ts;
    // Never combine FILE_ATTRIBUTE_NORMAL with other flags (invalid in Win32/ProjFS).
    bi.FileAttributes = (isDir ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE) | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
}

static HRESULT CALLBACK CbStartEnum(const PRJ_CALLBACK_DATA* data, const GUID* enumId) {
    auto* st = static_cast<ProjState*>(data->InstanceContext);
    if (!st || !enumId) return E_INVALIDARG;
    std::lock_guard<std::mutex> lk(st->enumLock);
    st->enums[*enumId] = EnumSession{};
    return S_OK;
}

static HRESULT CALLBACK CbEndEnum(const PRJ_CALLBACK_DATA* data, const GUID* enumId) {
    auto* st = static_cast<ProjState*>(data->InstanceContext);
    if (!st || !enumId) return S_OK;
    std::lock_guard<std::mutex> lk(st->enumLock);
    st->enums.erase(*enumId);
    return S_OK;
}

static HRESULT CALLBACK CbGetEnum(
    const PRJ_CALLBACK_DATA* data,
    const GUID* enumId,
    PCWSTR searchExpression,
    PRJ_DIR_ENTRY_BUFFER_HANDLE bufferHandle
) {
    auto* st = static_cast<ProjState*>(data->InstanceContext);
    if (!st || !enumId) return E_INVALIDARG;

    std::vector<DirItem> snapshot;
    size_t startIdx = 0;
    std::wstring expr;
    bool needPopulate = false;
    bool restart = (data->Flags & PRJ_CB_DATA_FLAG_ENUM_RESTART_SCAN) != 0;
    bool single = (data->Flags & PRJ_CB_DATA_FLAG_ENUM_RETURN_SINGLE_ENTRY) != 0;

    {
        std::lock_guard<std::mutex> lk(st->enumLock);
        auto it = st->enums.find(*enumId);
        if (it == st->enums.end()) return HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE);
        if (!it->second.populated || restart) {
            needPopulate = true;
            it->second.cursor = 0;
            it->second.searchExpression = (searchExpression && *searchExpression) ? searchExpression : L"*";
        }
        expr = it->second.searchExpression;
        startIdx = it->second.cursor;
        if (!needPopulate) snapshot = it->second.entries;
    }

    if (needPopulate) {
        std::wstring rel;
        if (!TryNormalizeRel(data->FilePathName, rel)) return HRESULT_FROM_WIN32(ERROR_INVALID_NAME);
        DirListCtx listCtx;
        int rc = st->onListDir ? st->onListDir(rel.c_str(), &listCtx) : -1;
        if (rc != 0) return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
        std::sort(listCtx.items.begin(), listCtx.items.end(), [](const DirItem& a, const DirItem& b) {
            return PrjFileNameCompare(a.name.c_str(), b.name.c_str()) < 0;
        });
        snapshot = std::move(listCtx.items);
        std::lock_guard<std::mutex> lk(st->enumLock);
        auto it = st->enums.find(*enumId);
        if (it == st->enums.end()) return S_OK;
        it->second.entries = snapshot;
        it->second.populated = true;
        it->second.cursor = 0;
        startIdx = 0;
    }

    size_t idx = startIdx;
    bool addedAny = false;
    while (idx < snapshot.size()) {
        const auto& item = snapshot[idx];
        if (!expr.empty() && expr != L"*" && !PrjFileNameMatch(item.name.c_str(), expr.c_str())) {
            idx++;
            continue;
        }
        PRJ_FILE_BASIC_INFO bi = {};
        FillBasic(bi, item.isDir, item.size, item.mtimeFileTime);
        HRESULT hr = PrjFillDirEntryBuffer(item.name.c_str(), &bi, bufferHandle);
        if (hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)) {
            if (!addedAny) return hr;
            break;
        }
        if (FAILED(hr)) return hr;
        addedAny = true;
        idx++;
        if (single) break;
    }

    {
        std::lock_guard<std::mutex> lk(st->enumLock);
        auto it = st->enums.find(*enumId);
        if (it != st->enums.end()) it->second.cursor = idx;
    }
    return S_OK;
}

static HRESULT CALLBACK CbGetPlaceholderInfo(const PRJ_CALLBACK_DATA* data) {
    auto* st = static_cast<ProjState*>(data->InstanceContext);
    if (!st || !data->FilePathName) return E_INVALIDARG;
    std::wstring rel;
    if (!TryNormalizeRel(data->FilePathName, rel)) return HRESULT_FROM_WIN32(ERROR_INVALID_NAME);
    int isDir = 0;
    INT64 size = 0;
    INT64 mtimeFt = 0;
    int rc = st->onStat ? st->onStat(rel.c_str(), &isDir, &size, &mtimeFt) : -1;
    if (rc != 0) return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);

    PRJ_PLACEHOLDER_INFO info = {};
    FillBasic(info.FileBasicInfo, isDir != 0, size, mtimeFt);
    const char prov[] = "ChrixProjFS";
    std::memcpy(info.VersionInfo.ProviderID, prov, sizeof(prov) - 1);
    return PrjWritePlaceholderInfo(
        data->NamespaceVirtualizationContext,
        data->FilePathName,
        &info,
        sizeof(info));
}

static HRESULT CALLBACK CbGetFileData(const PRJ_CALLBACK_DATA* data, UINT64 byteOffset, UINT32 length) {
    auto* st = static_cast<ProjState*>(data->InstanceContext);
    if (!st || !data->FilePathName) return E_INVALIDARG;
    std::wstring rel;
    if (!TryNormalizeRel(data->FilePathName, rel)) return HRESULT_FROM_WIN32(ERROR_INVALID_NAME);

    DataWriterCtx writer;
    writer.ctx = data->NamespaceVirtualizationContext;
    writer.dataStreamId = data->DataStreamId;
    writer.writeAlignment = st->writeAlignment ? st->writeAlignment : 4096u;
    writer.lastHr = S_OK;

    int rc = st->onReadData ? st->onReadData(rel.c_str(), byteOffset, length, &writer) : -1;
    if (rc != 0) return FAILED(writer.lastHr) ? writer.lastHr : HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
    return writer.lastHr;
}

static HRESULT CALLBACK CbNotification(
    const PRJ_CALLBACK_DATA* data,
    BOOLEAN isDirectory,
    PRJ_NOTIFICATION notification,
    PCWSTR destinationFileName,
    PRJ_NOTIFICATION_PARAMETERS* params
) {
    auto* st = static_cast<ProjState*>(data->InstanceContext);
    if (!st || !st->onNotify) return S_OK;

    const PRJ_NOTIFY_TYPES keepMask =
        PRJ_NOTIFY_NEW_FILE_CREATED |
        PRJ_NOTIFY_FILE_HANDLE_CLOSED_FILE_MODIFIED |
        PRJ_NOTIFY_FILE_HANDLE_CLOSED_FILE_DELETED |
        PRJ_NOTIFY_FILE_RENAMED |
        PRJ_NOTIFY_PRE_DELETE |
        PRJ_NOTIFY_PRE_RENAME;

    std::wstring rel;
    std::wstring dst;
    if (!TryNormalizeRel(data->FilePathName, rel) || !TryNormalizeRel(destinationFileName, dst)) {
        return HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
    }

    switch (notification) {
        case PRJ_NOTIFICATION_NEW_FILE_CREATED:
            if (params) params->PostCreate.NotificationMask = keepMask;
            if (!rel.empty()) (void)st->onNotify(2, rel.c_str(), L"", isDirectory ? 1 : 0);
            break;
        case PRJ_NOTIFICATION_FILE_HANDLE_CLOSED_FILE_MODIFIED:
            if (!rel.empty()) (void)st->onNotify(1, rel.c_str(), L"", isDirectory ? 1 : 0);
            break;
        case PRJ_NOTIFICATION_FILE_HANDLE_CLOSED_FILE_DELETED:
            if (!rel.empty()) (void)st->onNotify(3, rel.c_str(), L"", isDirectory ? 1 : 0);
            break;
        case PRJ_NOTIFICATION_FILE_RENAMED:
            if (params) params->FileRenamed.NotificationMask = keepMask;
            (void)st->onNotify(4, rel.c_str(), dst.c_str(), isDirectory ? 1 : 0);
            break;
        case PRJ_NOTIFICATION_PRE_DELETE: {
            if (rel.empty()) return HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
            int rc = st->onNotify(5, rel.c_str(), L"", isDirectory ? 1 : 0);
            if (rc != 0) return HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
            break;
        }
        case PRJ_NOTIFICATION_PRE_RENAME: {
            // If rel is empty, a file is being moved INTO the virtualization root; allow and sync in FILE_RENAMED.
            // If rel is non-empty, validate guest rename (or guest delete when dst is empty / moving out).
            if (!rel.empty()) {
                int rc = st->onNotify(6, rel.c_str(), dst.c_str(), isDirectory ? 1 : 0);
                if (rc != 0) return HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
            }
            break;
        }
        default:
            break;
    }
    return S_OK;
}

extern "C" {

__declspec(dllexport) int __stdcall chrix_prj_start(
    const wchar_t* rootPath,
    PrjListDirFn onListDir,
    PrjStatFn onStat,
    PrjReadDataFn onReadData,
    PrjNotifyFn onNotify,
    void** outHandle
) {
    if (!rootPath || !outHandle) return E_INVALIDARG;
    *outHandle = nullptr;
    CreateDirectoryW(rootPath, nullptr);
    DWORD rootAttr = GetFileAttributesW(rootPath);
    if (rootAttr != INVALID_FILE_ATTRIBUTES) {
        SetFileAttributesW(rootPath, rootAttr | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
    }

    auto* st = new ProjState();
    st->rootPath = rootPath;
    st->onListDir = onListDir;
    st->onStat = onStat;
    st->onReadData = onReadData;
    st->onNotify = onNotify;
    if (FAILED(CoCreateGuid(&st->instanceId))) {
        delete st;
        return E_FAIL;
    }

    HRESULT hr = PrjMarkDirectoryAsPlaceholder(rootPath, nullptr, nullptr, &st->instanceId);
    if (FAILED(hr) && hr != HRESULT_FROM_WIN32(ERROR_REPARSE_POINT_ENCOUNTERED)) {
        delete st;
        return (int)hr;
    }

    PRJ_CALLBACKS cbs = {};
    cbs.StartDirectoryEnumerationCallback = CbStartEnum;
    cbs.EndDirectoryEnumerationCallback = CbEndEnum;
    cbs.GetDirectoryEnumerationCallback = CbGetEnum;
    cbs.GetPlaceholderInfoCallback = CbGetPlaceholderInfo;
    cbs.GetFileDataCallback = CbGetFileData;
    cbs.NotificationCallback = CbNotification;

    PRJ_NOTIFICATION_MAPPING mapping = {};
    mapping.NotificationRoot = L"";
    mapping.NotificationBitMask =
        PRJ_NOTIFY_NEW_FILE_CREATED |
        PRJ_NOTIFY_FILE_HANDLE_CLOSED_FILE_MODIFIED |
        PRJ_NOTIFY_FILE_HANDLE_CLOSED_FILE_DELETED |
        PRJ_NOTIFY_FILE_RENAMED |
        PRJ_NOTIFY_PRE_DELETE |
        PRJ_NOTIFY_PRE_RENAME;

    PRJ_STARTVIRTUALIZING_OPTIONS opts = {};
    opts.Flags = PRJ_FLAG_NONE;
    opts.PoolThreadCount = 4;
    opts.ConcurrentThreadCount = 4;
    opts.NotificationMappings = &mapping;
    opts.NotificationMappingsCount = 1;

    hr = PrjStartVirtualizing(rootPath, &cbs, st, &opts, &st->virtCtx);
    if (FAILED(hr)) {
        delete st;
        return (int)hr;
    }

    PRJ_VIRTUALIZATION_INSTANCE_INFO vinfo = {};
    if (SUCCEEDED(PrjGetVirtualizationInstanceInfo(st->virtCtx, &vinfo)) && vinfo.WriteAlignment >= 512) {
        st->writeAlignment = vinfo.WriteAlignment;
    }

    *outHandle = st;
    return 0;
}

__declspec(dllexport) int __stdcall chrix_prj_stop(void* handle) {
    if (!handle) return 0;
    auto* st = static_cast<ProjState*>(handle);
    if (st->virtCtx) {
        PrjStopVirtualizing(st->virtCtx);
        st->virtCtx = nullptr;
    }
    delete st;
    return 0;
}

__declspec(dllexport) int __stdcall chrix_prj_add_dir_entry(
    void* listCtx,
    const wchar_t* name,
    int isDir,
    INT64 size,
    INT64 mtimeFileTime
) {
    if (!listCtx || !name) return E_INVALIDARG;
    std::wstring leaf(name);
    if (!ValidComponent(leaf)) return 0; // filtered, never expose invalid Windows names
    auto* ctx = static_cast<DirListCtx*>(listCtx);
    DirItem item;
    item.name = std::move(leaf);
    item.isDir = isDir != 0;
    item.size = size;
    item.mtimeFileTime = mtimeFileTime;
    ctx->items.push_back(std::move(item));
    return 0;
}

__declspec(dllexport) int __stdcall chrix_prj_write_data(
    void* writerCtx,
    const void* data,
    UINT64 byteOffset,
    UINT32 length
) {
    if (!writerCtx) return E_INVALIDARG;
    auto* w = static_cast<DataWriterCtx*>(writerCtx);
    if (length == 0) return 0;
    if (!data) return E_INVALIDARG;

    UINT32 align = w->writeAlignment ? w->writeAlignment : 4096u;
    UINT32 chunkCap = 65536u;
    if (chunkCap < align) chunkCap = align;
    chunkCap = (chunkCap / align) * align;

    void* alignedBuf = PrjAllocateAlignedBuffer(w->ctx, chunkCap);
    if (!alignedBuf) {
        w->lastHr = E_OUTOFMEMORY;
        return (int)w->lastHr;
    }

    const auto* src = static_cast<const BYTE*>(data);
    UINT32 done = 0;
    HRESULT hr = S_OK;
    while (done < length) {
        UINT32 take = (std::min)(chunkCap, length - done);
        std::memcpy(alignedBuf, src + done, take);
        hr = PrjWriteFileData(w->ctx, &w->dataStreamId, alignedBuf, byteOffset + done, take);
        if (FAILED(hr)) {
            w->lastHr = hr;
            break;
        }
        done += take;
    }
    PrjFreeAlignedBuffer(alignedBuf);
    return (int)hr;
}

} // extern "C"
