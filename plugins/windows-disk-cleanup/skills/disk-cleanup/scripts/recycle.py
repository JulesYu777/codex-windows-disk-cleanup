"""Single-item Windows Shell operations. Never write $I metadata or empty a bin."""
from contextlib import contextmanager
import ctypes as c
from pathlib import Path
import hashlib
import struct
import uuid

from safety import fingerprint, inspect, local, require
from winops import exclusive, missing

PTR, UINT = c.c_void_p, c.c_uint32
ole = c.WinDLL("ole32")
shell = c.WinDLL("shell32")


def guid(value):
    return c.create_string_buffer(uuid.UUID(value).bytes_le)


SHELL_ITEM = guid("43826d1e-e718-42ee-bc55-a1e261c37bfe")
RECYCLE_FOLDER = guid("b7534046-3ecb-4c18-be4e-64cd4cb7d6ac")
ENUM_HANDLER = guid("94f60519-2850-4924-aa5a-d15e84868039")
ENUM_ITEMS = guid("70629033-e363-4a28-a567-0db78006e6d7")
OP_CLASS = guid("3ad05575-8857-4850-9277-11b85bdb8e09")
FILE_OP = guid("947aab5f-0a5c-4c13-b4d6-4bf7836fc9f8")


def ok(hr):
    if hr < 0:
        raise OSError(f"Shell HRESULT 0x{hr & 0xffffffff:08x}")
    return hr


def invoke(obj, slot, types=(), *values):
    require(bool(obj), "missing COM interface")
    address = c.cast(obj, c.POINTER(c.POINTER(PTR)))[0][slot]
    return c.WINFUNCTYPE(c.c_long, PTR, *types)(address)(obj, *values)


@contextmanager
def interface():
    obj = PTR()
    try:
        yield obj
    finally:
        if obj:
            invoke(obj, 2)  # IUnknown.Release


@contextmanager
def apartment():
    ok(ole.CoInitializeEx(None, 2))
    try:
        yield
    finally:
        ole.CoUninitialize()


def filesystem(item):
    text = PTR()
    if invoke(item, 5, (UINT, PTR), 0x80058000, c.byref(text)) < 0:  # SIGDN_FILESYSPATH
        return None
    try:
        return Path(c.wstring_at(text))
    finally:
        ole.CoTaskMemFree(text)


@contextmanager
def contents():
    """Only retain IShellItem pointers during this context."""
    result = {}
    with interface() as folder, interface() as enum:
        ok(shell.SHGetKnownFolderItem(RECYCLE_FOLDER, 0, None, SHELL_ITEM, c.byref(folder)))
        ok(invoke(folder, 3, (PTR,) * 4, None, ENUM_HANDLER, ENUM_ITEMS, c.byref(enum)))
        try:
            while True:
                item, count = PTR(), UINT()
                hr = ok(invoke(enum, 3, (UINT, PTR, PTR), 1, c.byref(item), c.byref(count)))
                if hr == 1:
                    break
                require(count.value == 1, "invalid Shell enumeration")
                p = None
                try:
                    p = filesystem(item)
                    if p:
                        require(p not in result, "ambiguous Shell item")
                        result[p] = item
                finally:
                    if not p or result.get(p) is not item:
                        invoke(item, 2)
            yield result
        finally:
            for item in result.values():
                invoke(item, 2)


def remove_one(obj, recycle):
    with interface() as op:
        ok(ole.CoCreateInstance(OP_CLASS, None, 1, FILE_OP, c.byref(op)))
        # FOF_NORECURSION | NO_CONNECTED_ELEMENTS | NOERRORUI | SILENT |
        # NOCONFIRMATION | FOFX_EARLYFAILURE. Preserve the permanent-loss warning.
        flags = 0x1000 | 0x2000 | 0x400 | 4 | 0x10 | 0x100000
        if recycle:
            flags |= 0x80000 | 0x4000  # FOFX_RECYCLEONDELETE | FOF_WANTNUKEWARNING
        ok(invoke(op, 5, (UINT,), flags))
        ok(invoke(op, 18, (PTR, PTR), obj, None))  # DeleteItem
        ok(invoke(op, 21))  # PerformOperations
        aborted = c.c_int()
        ok(invoke(op, 22, (PTR,), c.byref(aborted)))
        require(not aborted.value, "Shell operation aborted")


def index_for(path):
    require(path.name.startswith("$R") and path.parent.parent == Path(path.anchor) / "$Recycle.Bin",
            "not a recycle payload")
    return path.with_name("$I" + path.name[2:])


def receipt(payload, original, item):
    """Bind an exact Shell ID to the original path, metadata and content."""
    require(payload.drive == original.drive, "volume changed")
    index = index_for(payload)
    require(inspect(index, file=True).st_size <= 65568, "oversize recycle metadata")
    raw = index.read_bytes()
    require(len(raw) >= 28, "short recycle metadata")
    version, length, deleted = struct.unpack_from("<QQQ", raw)
    require(version in (1, 2) and deleted and length == item["bytes"], "invalid recycle metadata")
    start = 28 if version == 2 else 24
    prior = raw[start:].decode("utf-16-le").rstrip("\0")
    require(local(prior) == original, "original path mismatch")
    current = fingerprint(payload)
    require(current["sha256"] == item["sha256"] and current["bytes"] == length, "payload changed")
    return {"payload": str(payload), "index_sha256": hashlib.sha256(raw).hexdigest(), **current}


def send(path, item):
    with apartment(), interface() as obj:
        with contents() as entries:
            before = set(entries)
        ok(shell.SHCreateItemFromParsingName(c.c_wchar_p(str(path)), None, SHELL_ITEM, c.byref(obj)))
        require(filesystem(obj) == path, "Shell path mismatch")
        exclusive(path, item)
        remove_one(obj, True)
        require(missing(path), "original still exists")
        with contents() as entries:
            found = []
            for p in set(entries) - before:
                if p.drive != path.drive or not p.name.startswith("$R"):
                    continue
                try:
                    found.append(receipt(p, path, item))
                except (OSError, ValueError):
                    continue
            require(len(found) == 1, "recycling unverified; inspect the Recycle Bin")
            return found[0]


def purge(path, item):
    saved = item["recycled"]
    payload = local(saved["payload"])
    index = index_for(payload)
    with apartment():
        with contents() as entries:
            require(payload in entries, "not in this user's Recycle Bin")
            others = set(entries) - {payload}
            require(receipt(payload, path, item) == saved, "recycle identity changed")
            exclusive(payload, saved)
            remove_one(entries[payload], False)
        with contents() as remaining:
            require(payload not in remaining and missing(payload), "payload removal unverified")
            return {"index_remains": not missing(index), "unrelated_missing": len(others - set(remaining))}
