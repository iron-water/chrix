# SPDX-License-Identifier: GPL-2.0-or-later
"""Read-only observations. Process handles opened here cannot terminate a process."""
import ctypes as C
import ctypes.wintypes as W
import socket
import struct
import winreg
from pathlib import Path


def api(dll, name, result, *args):
    f = getattr(C.WinDLL(dll, use_last_error=True), name)
    f.restype, f.argtypes = result, args
    return f


close = api('kernel32', 'CloseHandle', W.BOOL, W.HANDLE)
wait = api('kernel32', 'WaitForSingleObject', W.DWORD, W.HANDLE, W.DWORD)
open_proc = api('kernel32', 'OpenProcess', W.HANDLE, W.DWORD, W.BOOL, W.DWORD)
query_path = api('kernel32', 'QueryFullProcessImageNameW', W.BOOL, W.HANDLE, W.DWORD, W.LPWSTR, C.POINTER(W.DWORD))
exit_code = api('kernel32', 'GetExitCodeProcess', W.BOOL, W.HANDLE, C.POINTER(W.DWORD))


class ProcessRef:
    def __init__(self, pid, expect):
        self.handle = open_proc(0x100000 | 0x1000, False, pid)  # SYNCHRONIZE | QUERY_LIMITED_INFORMATION
        if not self.handle:
            raise C.WinError(C.get_last_error())
        buf, n = C.create_unicode_buffer(32768), W.DWORD(32768)
        if not query_path(self.handle, 0, buf, C.byref(n)) or Path(buf.value) != expect or wait(self.handle, 0) != 258:
            self.close()
            raise ValueError('not the expected live image: ' + str(expect.name))

    def exited(self):
        return wait(self.handle, 0) == 0

    def code(self):
        n = W.DWORD()
        if not exit_code(self.handle, C.byref(n)):
            raise C.WinError(C.get_last_error())
        return n.value

    def close(self):
        close(self.handle)


class ProcessEntry(C.Structure):
    _fields_ = [('size', W.DWORD), ('usage', W.DWORD), ('pid', W.DWORD), ('heap', C.c_size_t),
                ('module', W.DWORD), ('threads', W.DWORD), ('parent', W.DWORD), ('priority', W.LONG),
                ('flags', W.DWORD), ('name', W.WCHAR * 260)]


def children(parent):
    snapshot = api('kernel32', 'CreateToolhelp32Snapshot', W.HANDLE, W.DWORD, W.DWORD)(2, 0)
    if snapshot == C.c_void_p(-1).value:
        raise C.WinError(C.get_last_error())
    try:
        e = ProcessEntry(); e.size = C.sizeof(e)
        first, nxt = (api('kernel32', 'Process32' + k + 'W', W.BOOL, W.HANDLE, C.POINTER(ProcessEntry)) for k in ('First', 'Next'))
        rows = {}; ok = first(snapshot, C.byref(e))
        while ok:
            if e.parent == parent:
                rows[e.name.lower()] = e.pid
            ok = nxt(snapshot, C.byref(e))
        return rows
    finally:
        close(snapshot)


def listener(port):
    table = api('iphlpapi', 'GetExtendedTcpTable', W.DWORD, C.c_void_p, C.POINTER(W.DWORD), W.BOOL, W.DWORD, W.DWORD, W.DWORD)
    size = W.DWORD()
    for _ in range(4):
        data = C.create_string_buffer(size.value) if size.value else None
        rc = table(data, C.byref(size), False, 2, 3, 0)  # IPv4, OWNER_PID_LISTENER
        if rc == 122:
            continue
        if rc or not data:
            raise C.WinError(rc)
        rows = struct.unpack_from('<I', data)[0]
        return {pid for state, ip, lp, _, _, pid in struct.iter_unpack('<6I', data.raw[4:4+24*rows])
                if state == 2 and ip == 0x0100007f and socket.ntohs(lp & 0xffff) == port}
    raise RuntimeError('unstable TCP table')


def profile(session):
    sid, text, folder = (C.c_void_p() for _ in range(3))
    make = api('userenv', 'DeriveAppContainerSidFromAppContainerName', C.c_long, W.LPCWSTR, C.POINTER(C.c_void_p))
    stringify = api('advapi32', 'ConvertSidToStringSidW', W.BOOL, C.c_void_p, C.POINTER(C.c_void_p))
    lookup = api('userenv', 'GetAppContainerFolderPath', C.c_long, W.LPCWSTR, C.POINTER(C.c_void_p))
    try:
        if make('Chrix.Local.' + session, C.byref(sid)) or not stringify(sid, C.byref(text)):
            raise RuntimeError('profile SID')
        key = C.wstring_at(text)
        if lookup(key, C.byref(folder)):
            raise RuntimeError('profile folder lookup')
        return (r'Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings' + '\\' + key,
                Path(C.wstring_at(folder)))
    finally:
        if folder: api('ole32', 'CoTaskMemFree', None, C.c_void_p)(folder)
        if text: api('kernel32', 'LocalFree', C.c_void_p, C.c_void_p)(text)
        if sid: api('advapi32', 'FreeSid', C.c_void_p, C.c_void_p)(sid)


def registered(key):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key): return True
    except FileNotFoundError:
        return False
