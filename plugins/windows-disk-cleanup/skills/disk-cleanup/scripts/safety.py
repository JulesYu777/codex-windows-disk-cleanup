"""Local NTFS paths, profile rules and change detection. No deletion here."""
from __future__ import annotations

import ctypes
import datetime as dt
import hashlib
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import time

# Reparse, offline and recall-on-access files may point elsewhere or trigger a download.
REMOTE = 0x400 | 0x1000 | 0x40000 | 0x400000
SYSTEM = {"windows", "windows.old", "program files", "program files (x86)",
          "programdata", "windowsapps", "system volume information", "$recycle.bin",
          "recovery", "boot", "efi", "system32", "driverstore", "winsxs", "config.msi"}
PRIVATE = {".git", ".ssh", ".aws", ".gnupg", ".venv", "node_modules", "onedrive",
           "credentials", "login data", "cookies", "local storage", "indexeddb",
           "session storage", "wallet", "passwords", "projects", "saves", "savegames",
           "models", "wsl", "vst", "vst3", "vstplugins", "presets", "samples",
           "sample libraries", "kontakt", "soundfonts", "音源", "音源库", "预设", "插件预设"}
KEEP = {".sys", ".efi", ".drv", ".dll", ".db", ".sqlite", ".sqlite3", ".kdbx",
        ".vhd", ".vhdx", ".vmdk", ".reg", ".key", ".pem", ".pfx", ".ovpn", ".bak",
        ".ini", ".cfg", ".json", ".xml", ".lnk", ".url", ".vst3", ".vstpreset",
        ".fxp", ".fxb", ".fst", ".nki", ".nkx", ".nicnt", ".sf2", ".sfz", ".flp",
        ".als", ".rpp", ".dawproject", ".wav", ".aiff", ".mid", ".midi", ".aif",
        ".nkm", ".nksf", ".nksn", ".nkr", ".ncw", ".nkc", ".sf3", ".sfpack",
        ".cpr", ".logicx", ".ptx", ".song", ".band", ".aup3", ".adg", ".adv",
        ".aupreset", ".h2p", ".fxrack", ".exs", ".gig", ".dwp", ".nmsv", ".xpf"}
DOWNLOADS = {"downloads", "baidunetdiskdownload", "下载"}
PROFILES = ("web", "temp", "diagnostics", "qqmusic", "downloads", "leftovers")
BROWSERS = {
    "Google/Chrome/User Data": ("chrome",),
    "Microsoft/Edge/User Data": ("msedge", "msedgewebview2"),
    "Quark/User Data": ("quark", "quarkbrowser"),
    "Steam/htmlcache": ("steam", "steamwebhelper", "steamservice"),
    "EpicGamesLauncher/Saved": ("epicgameslauncher", "epicwebhelper"),
}
LEFTOVERS = {
    "wegame": ("wegame", "wegamehelper", "tgp", "wegameprocservice"),
    "wegameapps": ("wegame", "wegamehelper", "tgp", "wegameprocservice"),
    "anticheatexpert": ("anticheatexpert", "ace-tray", "ace-service"),
}
CACHE_DIRS = {"code cache", "gpucache", "dawngraphitecache", "dawnwebgpucache",
              "grshadercache", "graphitedawncache", "dawncache", "shadercache"}
CACHE_FILE = re.compile(r"index|the-real-index|data_\d+|f_[a-f0-9]+|[a-f0-9]{16}_[0-9a-z]|"
                        r"[a-f0-9]{64}(?:-[a-f0-9]{64})?\.cache", re.I)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def local(path):
    """Reject device syntax, drive-relative paths, ADS, wildcards and DOS aliases."""
    raw = os.fspath(path)
    w = PureWindowsPath(raw)
    require(w.is_absolute() and re.fullmatch("[a-zA-Z]:", w.drive), "absolute drive path required")
    for part in w.parts[1:]:
        require(not re.search(r'[<>:"|?*\x00-\x1f]', part) and not part.endswith((" ", "."))
                and not re.fullmatch(r"(?i)(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", part),
                "unsafe path component")
    require(os.name == "nt", "Windows only")
    require(ctypes.windll.kernel32.GetDriveTypeW(w.anchor) == 3, "fixed local disk required")
    return Path(w)


def regular(st):
    return (stat.S_ISREG(st.st_mode) and st.st_nlink == 1
            and not st.st_file_attributes & (REMOTE | 7))


def inspect(path, *, file=False):
    """Check every ancestor. Never trust resolve() on its own."""
    path = local(path)
    for part in (*reversed(path.parents), path):
        st = part.lstat()
        require(not st.st_file_attributes & REMOTE, "reparse/offline file")
        if part != path or not file:
            require(stat.S_ISDIR(st.st_mode), "expected directory")
    if file:
        require(regular(st), "special, linked, read-only or protected file")
    require(str(path.resolve(strict=True)).casefold() == str(path).casefold(),
            "non-canonical path")
    return st


def sensitive(p):
    parts = {s.casefold() for s in p.parts[1:]}
    return bool(parts & (SYSTEM | PRIVATE) or any(
        s.startswith(("onedrive - ", "vst ", "vst2", "vst3", "音源库", "插件预设")) for s in parts))


def scope(root, profile):
    """An approved root is still required to pass an independent role check."""
    inspect(root)
    require(root.parent != root and not sensitive(root), "protected root")
    for key in ("SystemRoot", "ProgramData", "ProgramFiles", "ProgramFiles(x86)"):
        if os.getenv(key):
            require(not root.is_relative_to(Path(os.environ[key])), "system path")
    app = Path(os.environ["LOCALAPPDATA"])
    roaming = Path(os.environ["APPDATA"])
    leaf = root.name.casefold()
    if profile == "downloads" and leaf in DOWNLOADS:
        return ("baidunetdisk", "baidunetdiskhost", "baidunetdiskunite") if leaf.startswith("baidu") else ()
    if profile == "web":
        for rel, owners in BROWSERS.items():
            if root == app / rel:
                return owners
    if profile == "temp" and root == Path(os.environ["TEMP"]) and leaf in {"tmp", "temp"}:
        return ()
    if profile == "diagnostics":
        for rel, owners in (("AMD/PPC", ("amdppc", "amdppcsrv", "amdsoftware", "radeonsoftware")),
                            ("CrashDumps", ()), ("UAGame/Saved/Logs", ("uagame", "uagame-win64-shipping"))):
            if root == app / rel:
                return owners
    if profile == "qqmusic" and (leaf == "qqmusiccache" or root == roaming / "Tencent/QQMusic"):
        return ("qqmusic", "qqmusicexternal", "qqmusicup", "qqmusicservice")
    if profile == "leftovers" and leaf in LEFTOVERS and root.parent == Path(root.anchor):
        return LEFTOVERS[leaf]
    raise ValueError("root is outside the chosen profile")


def category(root, p, st, profile, protected, cutoff):
    require(p.is_relative_to(root) and p != root, "outside approved root")
    if (sensitive(p) or any(p.is_relative_to(d) for d in protected)
            or not regular(st) or (cutoff is not None and not aged(st, cutoff))):
        return None
    parts = tuple(i.casefold() for i in p.relative_to(root).parts)
    name = parts[-1]
    if profile == "qqmusic" and root.name.casefold() == "qqmusic":
        if "/".join(parts) in {"split.cache", "domaincache.ini", "wmpf/data/cache/host.mmap",
                               "wmpf/data/cache/main.mmap"}:
            return "qq-app-cache"
        return None
    if p.suffix.casefold() in KEEP or name.startswith(("cookies", "login data", "web data")):
        return None
    age = time.time() - max(st.st_mtime, st.st_birthtime)
    if profile == "web" and len(parts) >= 2 and age >= 3600 and CACHE_FILE.fullmatch(name):
        cache_path = parts[:-2] if parts[-2] == "index-dir" else parts[:-1]
        if "service worker" not in parts and cache_path and (cache_path[-1] in CACHE_DIRS
                or cache_path[-2:] == ("cache", "cache_data")
                or cache_path[-2:] in {("code cache", "js"), ("code cache", "wasm")}):
            return "web-cache"
    if profile == "temp" and len(parts) == 1 and age >= 7 * 86400:
        if re.fullmatch(r"[a-f0-9-]{8,}\.tmp", name):
            return "old-temp"
    if profile == "diagnostics" and len(parts) == 1 and age >= 30 * 86400:
        if root.name.casefold() == "ppc" and name == "sdkusage.csv":
            return "amd-history"
        if root.name.casefold() == "logs" and re.fullmatch(r"uagame(-backup-[\d.-]+)?\.log", name):
            return "game-log"
        if root.name.casefold() == "crashdumps" and re.fullmatch(r".+\.exe\.\d+\.dmp", name):
            with p.open("rb") as f:
                if f.read(4) == b"MDMP":
                    return "crash-dump"
    if profile == "qqmusic" and len(parts) > 1:
        group = {"downloadproxynew": "playback", "qqmusiclyricnew": "lyrics",
                 "qqmusicpicture": "covers", "temp": "temp", "log": "log",
                 "profresult": "log"}.get(parts[0])
        if group:
            return "qq-" + group
        if (len(parts) > 3 and parts[0] in {"webkitcache", "webkitcache2"} and parts[1].isdigit()
                and (parts[2] == "cache" or (len(parts) > 4 and parts[2:4] in
                     {("service worker", "cachestorage"), ("service worker", "scriptcache")}))):
            return "qq-web-cache"
    if profile == "downloads":
        if name.endswith((".crdownload", ".part", ".tmp", ".download", ".baiduyun.p.downloading")):
            return None
        if p.suffix.casefold() in {".exe", ".msi", ".msix", ".appx", ".cmd", ".bat"}:
            return "program-or-installer"
        return "driver-package" if p.suffix.casefold() in {".cat", ".gpd", ".ppd", ".inf"} else "download"
    if profile == "leftovers":
        if p.suffix.casefold() in {".log", ".tmp", ".cache", ".dmp"}:
            return "residual-log-or-cache"
    return None


def cutoff_for(years):
    if years is None:
        return None
    require(1 <= years <= 100, "years must be between 1 and 100")
    now = dt.datetime.now()
    try:
        return now.replace(year=now.year - years).timestamp()
    except ValueError:  # Leap day
        return now.replace(year=now.year - years, day=28).timestamp()


def aged(st, cutoff):
    return max(st.st_birthtime, st.st_mtime, st.st_atime) < cutoff


def identity(st):
    return [str(st.st_dev), str(st.st_ino), st.st_birthtime_ns]


def signature(st):
    return identity(st) + [st.st_size, st.st_mtime_ns]


def fingerprint(p):
    initial = inspect(p, file=True)
    with p.open("rb") as f:
        sha = hashlib.file_digest(f, "sha256").hexdigest()
    require(signature(inspect(p, file=True)) == signature(initial), "file changed during hash")
    return {"signature": signature(initial), "bytes": initial.st_size, "sha256": sha}
