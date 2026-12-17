"""Keep a single exclusive file handle from the last identity check to disposition."""
import ctypes as c
from ctypes import wintypes as w
import hashlib
import msvcrt
import os

from safety import inspect, regular, require, signature

kernel = c.WinDLL("kernel32", use_last_error=True)
INVALID = w.HANDLE(-1).value


def api(name, result, *args):
    fn = getattr(kernel, name)
    fn.argtypes, fn.restype = args, result
    return fn


class Process(c.Structure):
    _fields_ = [("dwSize", w.DWORD), ("usage", w.DWORD), ("pid", w.DWORD),
                ("heap", c.c_size_t), ("module", w.DWORD), ("threads", w.DWORD),
                ("parent", w.DWORD), ("priority", w.LONG), ("flags", w.DWORD),
                ("exe", w.WCHAR * 260)]


snapshot = api("CreateToolhelp32Snapshot", w.HANDLE, w.DWORD, w.DWORD)
first = api("Process32FirstW", w.BOOL, w.HANDLE, c.POINTER(Process))
next_one = api("Process32NextW", w.BOOL, w.HANDLE, c.POINTER(Process))
close = api("CloseHandle", w.BOOL, w.HANDLE)
open_handle = api("CreateFileW", w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID,
                  w.DWORD, w.DWORD, w.HANDLE)
disposition = api("SetFileInformationByHandle", w.BOOL, w.HANDLE, c.c_int, w.LPVOID, w.DWORD)


def check_idle(owners):
    if not owners:
        return
    handle = snapshot(2, 0)  # TH32CS_SNAPPROCESS
    if handle == INVALID:
        raise c.WinError(c.get_last_error())
    try:
        row = Process()
        row.dwSize = c.sizeof(row)
        ok = first(handle, c.byref(row))
        if not ok:
            raise c.WinError(c.get_last_error())
        while ok:
            require(row.exe.casefold().removesuffix(".exe") not in owners,
                    "application is running: " + row.exe)
            ok = next_one(handle, c.byref(row))
        if c.get_last_error() != 18:  # ERROR_NO_MORE_FILES
            raise c.WinError(c.get_last_error())
    finally:
        close(handle)


def exclusive(path, item, delete=False):
    """No sharing or attribute changes. Handles do not follow a leaf reparse point."""
    rights = 0x80000000 | (0x10000 if delete else 0)  # GENERIC_READ | DELETE
    h = open_handle(str(path), rights, 0, None, 3, 0x00200000, None)
    if h == INVALID:
        raise c.WinError(c.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        close(h)
        raise
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        require(regular(st) and signature(st) == item["signature"] and st.st_size == item["bytes"],
                "handle identity changed")
        require(hashlib.file_digest(f, "sha256").hexdigest() == item["sha256"], "content changed")
        require(signature(inspect(path, file=True)) == item["signature"], "path changed")
        if delete:
            flag = c.c_ubyte(1)
            if not disposition(h, 4, c.byref(flag), c.sizeof(flag)):  # FileDispositionInfo
                raise c.WinError(c.get_last_error())


def missing(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False
