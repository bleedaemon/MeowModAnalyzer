#!/usr/bin/env bash
#
# Meow Mod Analyzer — Linux / macOS port of MeowModAnalyzer.ps1
#
# Full port of the updated PowerShell script & embedded C# engine:
#   Pass 1: SHA-1 / SHA-512 verification (Modrinth bulk API + Megabase + whitelists)
#   Pass 2: Deep pattern / string / TextFold / fullwidth Unicode scan (incl. nested JARs & magic-byte archives)
#   Pass 3: Bypass / injection / integrity / bytecode behavior analysis
#   Pass 4: Obfuscation & known cheat obfuscator analysis
#   Pass 5: Interactive JVM flags & environment variable scan (+ referenced JARs)
#   Pass 6: Interactive process file handle scan (+ loaded JARs)
#   Pass 7: Download source tracing (xattr / launcher metadata / browser history)
#
# Dependencies: bash, python3 (3.8+, stdlib only). Optional: 7z / unrar / bsdtar / unar for .rar/.7z archives.

set -u

# ---------------------------------------------------------------------------
# Locale & environment
# ---------------------------------------------------------------------------
if locale -a 2>/dev/null | grep -qiE '^en_US\.utf-?8$'; then
    export LC_ALL=en_US.UTF-8
elif locale -a 2>/dev/null | grep -qiE '^C\.utf-?8$'; then
    export LC_ALL=C.UTF-8
fi
export PYTHONUTF8=1

if ! command -v python3 >/dev/null 2>&1; then
    printf '\033[91m❌ Missing required dependency: python3\033[0m\n'
    exit 1
fi

TMPROOT=$(mktemp -d "${TMPDIR:-/tmp}/meowmodanalyzer.XXXXXX") || {
    printf '\033[91m❌ Could not create temporary directory\033[0m\n'
    exit 1
}

cleanup() {
    if [ -t 1 ]; then printf '\033[?25h' 2>/dev/null || true; fi
    [ -n "${TMPROOT:-}" ] && rm -rf "$TMPROOT" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ENGINE_PY="$TMPROOT/analyzer.py"

cat > "$ENGINE_PY" <<'MEOW_PYTHON_ENGINE'
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import concurrent.futures
import datetime
import fnmatch
import glob
import hashlib
import io
import json
import os
import platform
import plistlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import termios
import threading
import time
import tty
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

# ===========================================================================
# ANSI Colors (PowerShell ConsoleColor -> ANSI)
# ===========================================================================
ESC = "\033"
C_RESET = f"{ESC}[0m"
COLORS = {
    "Black": f"{ESC}[30m",
    "DarkRed": f"{ESC}[31m",
    "DarkGreen": f"{ESC}[32m",
    "DarkYellow": f"{ESC}[33m",
    "DarkBlue": f"{ESC}[34m",
    "DarkMagenta": f"{ESC}[35m",
    "DarkCyan": f"{ESC}[36m",
    "Gray": f"{ESC}[37m",
    "DarkGray": f"{ESC}[90m",
    "Red": f"{ESC}[91m",
    "Green": f"{ESC}[92m",
    "Yellow": f"{ESC}[93m",
    "Blue": f"{ESC}[94m",
    "Magenta": f"{ESC}[95m",
    "Cyan": f"{ESC}[96m",
    "White": f"{ESC}[97m",
}


def _term_size() -> Tuple[int, int]:
    try:
        sz = shutil.get_terminal_size((120, 24))
        return max(40, sz.columns), max(10, sz.lines)
    except Exception:
        return 120, 24


def _trunc_line(text: str, max_len: int) -> str:
    if max_len < 4:
        return text[:max_len]
    if len(text) <= max_len:
        return text
    return text[:max_len - 3] + "..."


def write_status_line(text: str, color: str = "Yellow") -> None:
    cols, _ = _term_size()
    line = _trunc_line(text, cols - 2)
    prefix = COLORS.get(color, "")
    suffix = C_RESET if prefix else ""
    sys.stdout.write(f"\r{prefix}{line}{suffix}\033[K")
    sys.stdout.flush()


def clear_status_line() -> None:
    sys.stdout.write("\r\033[K")
    sys.stdout.flush()


def write_host(text: str = "", color: Optional[str] = None, no_newline: bool = False) -> None:
    prefix = COLORS.get(color, "") if color else ""
    suffix = C_RESET if prefix else ""
    end = "" if no_newline else "\n"
    sys.stdout.write(f"{prefix}{text}{suffix}{end}")
    sys.stdout.flush()


def clear_screen() -> None:
    if sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


def wait_any_key() -> None:
    if not sys.stdin.isatty():
        return
    fd = sys.stdin.fileno()
    try:
        old = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            sys.stdin.read(1)
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
    except Exception:
        try:
            input()
        except EOFError:
            pass


# ===========================================================================
# Configuration & Constants
# ===========================================================================
MODRINTH_METHOD_THRESHOLD = 2000
# JARs whose SHA-1 AND SHA-256 both match are treated as trusted (SHA-1 => SHA-256)
WHITELISTED_JARS = {
    "096b185fa8c11ec9d3cd177c06a36de02acd5275": "0b4ed33ee20440042c772ffb37f1a815c2cd7d0ec3e8287dd07209b170f48f42"
}
AUTO_TRUST_DOWNLOADS = 100000
SCAN_TIMEOUT_SEC = 900
HANDLE_SKIP_LIBRARIES = True

MODRINTH_WHITELISTED_SLUGS = {"viafabricplus", "viafabricversion", "flashback", "visiblebarriers"}
TRUSTED_AUTHORS = ["thexaero"]
TRUSTED_FALLBACK_SLUGS = {"xaeros-minimap", "xaeros-world-map"}
TRUSTED_SOURCE_DOMAINS = ["baulooprac.xyz"]

SKIP_DIR_NAMES = {
    ".git", ".svn", ".hg", "node_modules", "__pycache__", ".cache", ".gradle", ".m2", "loom-cache",
    "proc", "sys", "dev", "run", "usr", "lib", "lib32", "lib64", "bin", "sbin", "etc", "boot", "var", "nix", "snap",
    "libraries", "versions", "runtime", "jre", "jdk", "processedMods", "assets", "natives",
    "crash_assistant", ".connector", "MODPACK_AUTO_BACKUP", "remapped_mods", "remappedJars",
    ".jdks", ".sdkman", ".android", ".coursier", ".ivy2", ".sbt", ".p2",
    ".vscode", ".idea", ".rustup", ".cargo", ".npm", ".pnpm-store", ".yarn", ".nvm", ".pyenv", ".rbenv",
    "JetBrains", "AndroidStudio",
    "System Volume Information", "Windows", "Program Files", "Program Files (x86)",
    "ProgramData", "Windows.old", "Recovery", "PerfLogs",
}
SKIP_DIR_NAMES_LOWER = {d.lower() for d in SKIP_DIR_NAMES}

SPINNER_FRAMES = ["⣾", "⣽", "⣻", "⢿", "⡿", "⣟", "⣯", "⣷"]

MC_MARKERS_RE = re.compile(
    r"--gameDir|--assetsDir|--accessToken|--username|net\.minecraft\.client|net\.minecraft\.launchwrapper|"
    r"net\.minecraftforge|net\.fabricmc|KnotClient|bootstraplauncher|cpw\.mods|org\.quiltmc|"
    r"com\.moonsworth|lunarclient|\.lunarclient|dawn",
    re.IGNORECASE,
)

# ===========================================================================
# ZipTree — opens a JAR and every nested archive (by name or magic bytes)
# ===========================================================================
TEXT_EXT_RE = re.compile(
    r"\.(json|mf|sf|txt|properties|toml|cfg|conf|ya?ml|xml|js|mcmeta|lang|csv|ini|bat|cmd|ps1|vbs|sh|md|html?|mixins\.json)$",
    re.IGNORECASE,
)


def is_jar_name(name: str) -> bool:
    if not name:
        return False
    lower = name.lower()
    idx = 0
    while True:
        idx = lower.find(".jar", idx)
        if idx < 0:
            return False
        end = idx + 4
        if end == len(lower) or lower[end] == ".":
            return True
        idx = end


class ZipTree:
    K_DIR = 0
    K_CLASS = 1
    K_TEXT = 2
    K_OTHER = 3
    K_ARCHIVE = 4

    def __init__(self, max_entry: int = 64 * 1024 * 1024, budget: int = 1500 * 1024 * 1024):
        self.paths: List[str] = []
        self.kinds: List[int] = []
        self.sizes: List[int] = []
        self.depths: List[int] = []
        self.read_error_names: List[str] = []
        self.oversized: List[str] = []
        self.nested_failed: List[str] = []
        self.nested_names: List[str] = []
        self.duplicate_names: List[str] = []
        self.root_entry_count: int = 0
        self.stored_headers: int = 0
        self.read_errors: int = 0
        self.budget_exceeded: bool = False
        self.max_entry: int = max_entry if max_entry > 0 else 64 * 1024 * 1024
        self.budget: int = budget if budget > 0 else 1500 * 1024 * 1024
        self._entries: List[Tuple[zipfile.ZipFile, zipfile.ZipInfo]] = []
        self._keep: List[Any] = []
        self._used: int = 0

    @property
    def count(self) -> int:
        return len(self.paths)

    @classmethod
    def open(cls, path: str, max_entry: int, max_depth: int, budget: int) -> "ZipTree":
        t = cls(max_entry=max_entry, budget=budget)
        z = zipfile.ZipFile(path, "r")  # raises if unreadable -> SCAN FAILED
        t._keep.append(z)
        infos = z.infolist()
        t.root_entry_count = len(infos)
        seen: Set[str] = set()
        for info in infos:
            if info.filename in seen:
                t.duplicate_names.append(info.filename)
            else:
                seen.add(info.filename)
        t._add_archive(z, "", 0, max_depth)
        return t

    def _add_archive(self, z: zipfile.ZipFile, prefix: str, depth: int, max_depth: int) -> None:
        for info in z.infolist():
            full = info.filename
            path = prefix + full
            if full.endswith("/") or full.endswith("\\"):
                self._add(path, self.K_DIR, 0, depth, z, info)
                continue
            length = info.file_size or 0
            kind = self.K_OTHER
            is_class_ext = full.lower().endswith(".class")
            if is_class_ext:
                kind = self.K_CLASS
            elif TEXT_EXT_RE.search(full):
                kind = self.K_TEXT

            nested = is_jar_name(full) or full.lower().endswith(".zip")
            if not is_class_ext and 4 <= length <= self.max_entry:
                try:
                    with z.open(info, "r") as s:
                        h = s.read(4)
                        if len(h) == 4:
                            if h == b"\xCA\xFE\xBA\xBE":
                                kind = self.K_CLASS
                            elif h == b"\x50\x4B\x03\x04":
                                nested = True
                except Exception:
                    self.read_errors += 1
                    self.read_error_names.append(path)

            if length > self.max_entry:
                self.oversized.append(path)
                self._add(path, kind, length, depth, z, info)
                continue

            if nested and depth < max_depth:
                if self._used + length > self.budget:
                    self.budget_exceeded = True
                    self._add(path, kind, length, depth, z, info)
                    continue
                try:
                    data = z.read(info)
                    self._used += len(data)
                    ms = io.BytesIO(data)
                    inner = zipfile.ZipFile(ms, "r")
                    self._keep.append(inner)
                    self._keep.append(ms)
                    self.nested_names.append(path)
                    if info.compress_size == length:
                        self.stored_headers += len(inner.infolist())
                    self._add(path, self.K_ARCHIVE, length, depth, z, info)
                    self._add_archive(inner, path + "!/", depth + 1, max_depth)
                    continue
                except Exception:
                    self.nested_failed.append(path)
            elif nested:
                self.nested_failed.append(f"{path} (nesting deeper than {max_depth})")

            self._add(path, kind, length, depth, z, info)

    def _add(self, path: str, kind: int, size: int, depth: int, z: zipfile.ZipFile, info: zipfile.ZipInfo) -> None:
        self.paths.append(path)
        self.kinds.append(kind)
        self.sizes.append(size)
        self.depths.append(depth)
        self._entries.append((z, info))

    def all_paths(self) -> str:
        return "\n".join(self.paths)

    def read(self, i: int, max_bytes: int) -> Optional[bytes]:
        try:
            z, info = self._entries[i]
            if (info.file_size or 0) > max_bytes:
                return None
            with z.open(info, "r") as s:
                chunks = []
                total = 0
                while True:
                    chunk = s.read(81920)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        return None
                    chunks.append(chunk)
                return b"".join(chunks)
        except Exception:
            self.read_errors += 1
            self.read_error_names.append(self.paths[i])
            return None

    def close(self) -> None:
        for obj in reversed(self._keep):
            try:
                obj.close()
            except Exception:
                pass
        self._keep.clear()

    @staticmethod
    def count_local_headers(path: str) -> int:
        count = 0
        carry = b""
        with open(path, "rb") as fs:
            while True:
                buf = fs.read(1 << 20)
                if not buf:
                    break
                data = carry + buf
                pos = 0
                while True:
                    idx = data.find(b"PK\x03\x04", pos)
                    if idx < 0:
                        break
                    count += 1
                    pos = idx + 1
                carry = data[-3:] if len(data) >= 3 else data
        return count


# ===========================================================================
# ClassFile — Java .class constant pool UTF-8 parser
# ===========================================================================
class ClassFile:
    @staticmethod
    def utf8(b: Optional[bytes]) -> Optional[List[str]]:
        if b is None or len(b) < 10:
            return None
        if b[0] != 0xCA or b[1] != 0xFE or b[2] != 0xBA or b[3] != 0xBE:
            return None
        count = (b[8] << 8) | b[9]
        res: List[str] = []
        p = 10
        n = len(b)
        i = 1
        while i < count:
            if p >= n:
                return res
            tag = b[p]
            p += 1
            if tag == 1:
                if p + 2 > n:
                    return res
                length = (b[p] << 8) | b[p + 1]
                p += 2
                if p + length > n:
                    return res
                res.append(ClassFile.mutf8(b, p, length))
                p += length
            elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
                p += 4
            elif tag in (5, 6):
                p += 8
                i += 1
            elif tag in (7, 8, 16, 19, 20):
                p += 2
            elif tag == 15:
                p += 3
            else:
                return res
            i += 1
        return res

    @staticmethod
    def strings(b: Optional[bytes]) -> Optional[str]:
        lst = ClassFile.utf8(b)
        if lst is None:
            return None
        return "\n".join(lst)

    @staticmethod
    def mutf8(b: bytes, off: int, length: int) -> str:
        raw = b[off:off + length]
        # Fast path for pure ASCII (99%+ of constant pool strings)
        if raw.isascii():
            return raw.decode("ascii")
        out: List[str] = []
        end = off + length
        i = off
        while i < end:
            c = b[i]
            if c < 0x80:
                out.append(chr(c))
                i += 1
            elif (c & 0xE0) == 0xC0 and i + 1 < end:
                out.append(chr(((c & 0x1F) << 6) | (b[i + 1] & 0x3F)))
                i += 2
            elif (c & 0xF0) == 0xE0 and i + 2 < end:
                out.append(chr(((c & 0x0F) << 12) | ((b[i + 1] & 0x3F) << 6) | (b[i + 2] & 0x3F)))
                i += 3
            else:
                out.append("\u0001")
                i += 1
        return "".join(out)


# ===========================================================================
# TextFold — normalizes look-alike Unicode, zero-width, bidi, homoglyphs
# ===========================================================================
_CONF_PAIRS = (
    "0430a 0435e 043Eo 0440p 0441c 0445x 0443y 0456i 0458j 0455s 0501d 051Bq 051Dw 04BBh 04CFl 0261g 0131i "
    "0410A 0412B 0415E 041AK 041CM 041DH 041EO 0420P 0421C 0422T 0425X 0406I 0408J 0405S 0423Y "
    "0391A 0392B 0395E 0396Z 0397H 0399I 039AK 039CM 039DN 039FO 03A1P 03A4T 03A5Y 03A7X 03BFo 03BDv 03B9i 03B1a 03C1p 03C5u"
)
_CONF_MAP: Dict[int, str] = {
    int(p[:4], 16): p[4] for p in _CONF_PAIRS.split(" ") if len(p) == 5
}
_PLAIN_ASCII_RE = re.compile(r"^[\t\n\r\x20-\x7E]*$")


def _is_invisible(cp: int) -> bool:
    return (
        cp in (0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFEFF, 0xFFA0)
        or (0x180B <= cp <= 0x180E)
        or (0x200B <= cp <= 0x200F)
        or (0x202A <= cp <= 0x202E)
        or (0x2060 <= cp <= 0x206F)
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xFFF9 <= cp <= 0xFFFB)
        or (0xE0000 <= cp <= 0xE007F)
    )


def text_fold(s: Optional[str]) -> Optional[str]:
    if not s:
        return s
    if _PLAIN_ASCII_RE.match(s):
        return s
    n = unicodedata.normalize("NFKD", s)
    out: List[str] = []
    for ch in n:
        cp = ord(ch)
        if cp < 0x80:
            if cp < 0x20 and ch not in ("\n", "\r", "\t"):
                continue
            if cp == 0x7F:
                continue
            out.append(ch)
            continue
        if _is_invisible(cp):
            continue
        cat = unicodedata.category(ch)
        if cat in ("Mn", "Me"):
            continue
        mapped = _CONF_MAP.get(cp)
        out.append(mapped if mapped is not None else ch)
    return "".join(out)


# ===========================================================================
# Patterns & Cheat Strings (mirrored 1:1 from MeowModAnalyzer.ps1)
# ===========================================================================
SUSPICIOUS_PATTERNS = [
    "AimAssist", "AnchorTweaks", "AutoAnchor", "AutoCrystal", "AutoDoubleHand", "JDWP.VirtualMachine.AllModules",
    "AutoHitCrystal", "AutoPot", "AutoTotem", "AutoArmor", "InventoryTotem",
    "LegitTotem", "PingSpoof", "SelfDestruct",
    "ShieldBreaker", "TriggerBot", "AxeSpam", "WebMacro",
    "FastPlace", "WalskyOptimizer", "WalksyOptimizer", "walsky.optimizer",
    "WalksyCrystalOptimizerMod", "Donut", "Replace Mod",
    "ShieldDisabler", "SilentAim", "Totem Hit", "Wtap", "FakeLag", "dev.virel",
    "BlockESP", "dev.krypton", "dev/krypton", "skid.krypton", "skid/krypton", "AntiMissClick",
    "LagReach", "PopSwitch", "SprintReset", "ChestSteal", "AntiBot",
    "ElytraSwap", "FastXP", "FastExp", "Refill", "AirAnchor",
    "jnativehook", "FakeInv", "HoverTotem", "AutoClicker", "AutoFirework",
    "PackSpoof", "Antiknockback", "catlean",
    "AuthBypass", "Asteria", "Prestige", "AutoEat", "AutoMine",
    "MaceSwap", "Macro198", "StunSlam", "SafeAnchor", "DoubleAnchor", "AutoTPA", "BaseFinder", "Xenon", "gypsy",
    "AutoPotRefill", "WalksyOptimizer", "KeyPearl", "AimAssist", "AutoNethPot", "AutoDtap",
    "TriggerBot", "AutoWeb", "AnchorAction",
    "org.chainlibs.module.impl.modules.Crystal.Y",
    "org.chainlibs.module.impl.modules.Crystal.bF",
    "org.chainlibs.module.impl.modules.Crystal.bM",
    "org.chainlibs.module.impl.modules.Crystal.bY",
    "org.chainlibs.module.impl.modules.Crystal.bq",
    "org.chainlibs.module.impl.modules.Crystal.cv",
    "org.chainlibs.module.impl.modules.Crystal.o",
    "org.chainlibs.module.impl.modules.Blatant.I",
    "org.chainlibs.module.impl.modules.Blatant.bR",
    "org.chainlibs.module.impl.modules.Blatant.bx",
    "org.chainlibs.module.impl.modules.Blatant.cj",
    "org.chainlibs.module.impl.modules.Blatant.dk",
    "imgui.gl3", "imgui.glfw",
    "BowAim", "Criticals", "Fakenick", "FakeItem",
    "invsee", "ItemExploit", "Hellion", "hellion",
    "LicenseCheckMixin", "ClientPlayerInteractionManagerAccessor",
    "ClientPlayerEntityMixim", "dev.gambleclient", "obfuscatedAuth",
    "phantom-refmap.json", "xyz.greaj",
    "じ.class", "ふ.class", "ぶ.class", "ぷ.class", "た.class",
    "ね.class", "そ.class", "な.class", "ど.class", "ぐ.class",
    "ず.class", "で.class", "つ.class", "べ.class", "せ.class",
    "と.class", "み.class", "び.class", "す.class", "の.class",
]

CHEAT_STRINGS = [
    "AutoCrystal", "autocrystal", "auto crystal", "cw crystal", "JDWP.VirtualMachine.AllModules",
    "dontPlaceCrystal", "dontBreakCrystal", "dev.virel",
    "AutoHitCrystal", "autohitcrystal", "canPlaceCrystalServer", "healPotSlot",
    "ＡｕｔｏＣｒｙｓｔａｌ", "Ａｕｔｏ Ｃｒｙｓｔａｌ",
    "ＡｕｔｏＨｉｔＣｒｙｓｔａｌ",
    "AutoAnchor", "autoanchor", "auto anchor", "DoubleAnchor",
    "HasAnchor", "anchortweaks", "anchor macro", "safe anchor", "safeanchor",
    "SafeAnchor", "AirAnchor",
    "ＡｕｔｏＡｎｃｈｏｒ", "Ａｕｔｏ Ａｎｃｈｏｒ",
    "ＤｏｕｂｌｅＡｎｃｈｏｒ", "Ｄｏｕｂｌｅ Ａｎｃｈｏｒ",
    "ＳａｆｅＡｎｃｈｏｒ", "Ｓａｆｅ Ａｎｃｈｏｒ",
    "Ａｎｃｈｏｒ Ｍａｃｒｏ", "anchorMacro",
    "AutoTotem", "autototem", "auto totem", "InventoryTotem",
    "inventorytotem", "HoverTotem", "hover totem", "legittotem",
    "ＡｕｔｏＴｏｔｅｍ", "Ａｕｔｏ Ｔｏｔｅｍ",
    "ＨｏｖｅｒＴｏｔｅｍ", "Ｈｏｖｅｒ Ｔｏｔｅｍ",
    "ＩｎｖｅｎｔｏｒｙＴｏｔｅｍ", "Ａｕｔｏ Ｉｎｖｅｎｔｏｒｙ Ｔｏｔｅｍ",
    "Ａｕｔｏ Ｔｏｔｅｍ Ｈｉｔ",
    "AutoPot", "autopot", "auto pot", "speedPotSlot", "strengthPotSlot",
    "AutoArmor", "autoarmor", "auto armor",
    "ＡｕｔｏＰｏｔ", "Ａｕｔｏ Ｐｏｔ",
    "Ａｕｔｏ Ｐｏｔ Ｒｅｆｉｌｌ", "AutoPotRefill",
    "ＡｕｔｏＡｒｍｏｒ", "Ａｕｔｏ Ａｒｍｏｒ",
    "preventSwordBlockBreaking", "preventSwordBlockAttack",
    "ShieldDisabler", "ShieldBreaker",
    "ＳｈｉｅｌｄＤｉｓａｂｌｅｒ", "Ｓｈｉｅｌｄ Ｄｉｓａｂｌｅｒ",
    "Breaking shield with axe...",
    "AutoDoubleHand", "autodoublehand", "auto double hand",
    "ＡｕｔｏＤｏｕｂｌｅＨａｎｄ", "Ａｕｔｏ Ｄｏｕｂｌｅ Ｈａｎｄ",
    "AutoClicker",
    "ＡｕｔｏＣｌｉｃｋｅｒ",
    "Failed to switch to mace after axe!",
    "AutoMace", "MaceSwap", "SpearSwap",
    "ＡｕｔｏＭａｃｅ", "Ａｕｔｏ Ｍａｃｅ",
    "ＭａｃｅＳｗａｐ", "Ｍａｃｅ Ｓｗａｐ",
    "Ｓｐｅａｒ Ｓｗａｐ", "Ａｕｔｏｍａｔｉｃａｌｌｙ ａｘｅ ａｎｄ ｍａｃｅ ｓｈｉｅｌｄｅｄ ｐｌａｙｅｒｓ",
    "Ｓｔｕｎ Ｓｌａｍ", "StunSlam",
    "Donut", "JumpReset", "axespam", "axe spam",
    "findKnockbackSword", "attackRegisteredThisClick",
    "AimAssist", "aimassist", "aim assist",
    "triggerbot", "trigger bot",
    "ＡｉｍＡｓｓｉｓｔ", "Ａｉｍ Ａｓｓｉｓｔ",
    "ＴｒｉｇｇｅｒＢｏｔ", "Ｔｒｉｇｇｅｒ Ｂｏｔ",
    "Silent Rotations", "SilentRotations",
    "Ｓｉｌｅｎｔ Ｒｏｔａｔｉｏｎｓ",
    "FakeInv", "swapBackToOriginalSlot",
    "FakeLag", "pingspoof", "ping spoof",
    "ＦａｋｅＬａｇ", "Ｆａｋｅ Ｌａｇ",
    "fakePunch", "Fake Punch",
    "Ｆａｋｅ Ｐｕｎｃｈ",
    "mace_swap", "quick_strike", "macro_198", "stun_slam",
    "safe_anchor", "double_anchor", "auto_pot_refill",
    "walksy_optimizer", "key_pearl", "aim_assist",
    "auto_neth_pot", "auto_dtap", "trigger_bot", "auto_web",
    "DOUBLE_ESCAPE", "DOUBLE_RIGHTCLICK_FIRST", "DOUBLE_RIGHTCLICK_SECOND",
    "POST_CYCLE_DELAY", "PLACE_OBI", "WAIT_OBI", "PLACE_CRYSTAL", "BREAK_CRYSTAL",
    "ROTATING_DOWN", "ROTATING_BACK", "REFILLING", "PLANTING", "BONEMEALING",
    "AnchorAction", "Places two anchors for massive damage",
    "REOFFHAND_TOTEM",
    "webmacro", "web macro",
    "AntiWeb", "AutoWeb",
    "Ａｎｔｉ Ｗｅｂ", "ＡｕｔｏＷｅｂ",
    "Ｐｌａｃｅｓ Ｗｅｂｓ Ｏｎ Ｅｎｅｍｉｅｓ",
    "lvstrng", "dqrkis", "selfdestruct", "self destruct",
    "WalksyCrystalOptimizerMod", "WalksyOptimizer", "WalskyOptimizer",
    "Ｗａｌｋｓｙ Ｏｐｔｉｍｉｚｅｒ",
    "autoCrystalPlaceClock",
    "AutoFirework", "ElytraSwap", "FastXP", "FastExp", "NoJumpDelay",
    "ＥｌｙｔｒａＳｗａｐ", "Ｅｌｙｔｒａ Ｓｗａｐ",
    "PackSpoof", "Antiknockback", "catlean",
    "AuthBypass", "obfuscatedAuth", "LicenseCheckMixin",
    "BaseFinder", "invsee", "ItemExploit",
    "FreezePlayer",
    "Ｆｒｅｅｃａｍ", "Ｍｏｖｅ ｆｒｅｅｌｙ ｔｈｒｏｕｇｈ ｗａｌｌｓ",
    "Ｎｏ Ｃｌｉｐ", "Ｆｒｅｅｚｅ Ｐｌａｙｅｒ",
    "LWFH Crystal", "JDWP.VirtualMachine.AllModules",
    "ＬＷＦＨ Ｃｒｙｓｔａｌ",
    "KeyPearl", "LootYeeter",
    "ＫｅｙＰｅａｒｌ", "Ｋｅｙ Ｐｅａｒｌ",
    "Ｌｏｏｔ Ｙｅｅｔｅｒ",
    "FastPlace",
    "Ｆａｓｔ Ｐｌａｃｅ", "Ｐｌａｃｅ ｂｌｏｃｋｓ ｆａｓｔｅｒ",
    "AutoBreach",
    "Ａｕｔｏ Ｂｒｅａｃｈ",
    "setBlockBreakingCooldown", "getBlockBreakingCooldown", "blockBreakingCooldown",
    "onBlockBreaking", "setItemUseCooldown",
    "invokeDoAttack", "invokeDoItemUse", "invokeOnMouseButton",
    "onPushOutOfBlocks", "onIsGlowing",
    "Automatically switches to sword when hitting with totem",
    "arrayOfString", "POT_CHEATS",
    "Dqrkis Client", "Entity.isGlowing",
    "Activate Key", "Ａｃｔｉｖａｔｅ Ｋｅｙ",
    "Click Simulation", "Ｃｌｉｃｋ Ｓｉｍｕｌａｔｉｏｎ",
    "On RMB", "Ｏｎ ＲＭＢ",
    "No Count Glitch", "Ｎｏ Ｃｏｕｎｔ Ｇｌｉｔｃｈ",
    "No Bounce", "NoBounce", "Ｎｏ Ｂｏｕｎｃｅ", "ＮｏＢｏｕｎｃｅ",
    "Ｒｅｍｏｖｅｓ ｔｈｅ ｃｒｙｓｔａｌ ｂｏｕｎｃｅ ａｎｉｍａｔｉｏｎ",
    "Place Delay", "Ｐｌａｃｅ Ｄｅｌａｙ",
    "Break Delay", "Ｂｒｅａｋ Ｄｅｌａｙ",
    "Ｆａｓｔ Ｍｏｄｅ",
    "Place Chance", "Ｐｌａｃｅ Ｃｈａｎｃｅ",
    "Break Chance", "Ｂｒｅａｋ Ｃｈａｎｃｅ",
    "Stop On Kill", "Ｓｔｏｐ Ｏｎ Ｋｉｌｌ",
    "Ｄａｍａｇｅ Ｔｉｃｋ", "damagetick",
    "Anti Weakness", "Ａｎｔｉ Ｗｅａｋｎｅｓｓ",
    "Particle Chance", "Ｐａｒｔｉｃｌｅ Ｃｈａｎｃｅ",
    "Trigger Key", "Ｔｒｉｇｇｅｒ Ｋｅｙ",
    "Switch Delay", "Ｓｗｉｔｃｈ Ｄｅｌａｙ",
    "Totem Slot", "Ｔｏｔｅｍ Ｓｌｏｔ",
    "Silent Rotations", "Ｓｉｌｅｎｔ Ｒｏｔａｔｉｏｎｓ",
    "Smooth Rotations", "Ｓｍｏｏｔｈ Ｒｏｔａｔｉｏｎｓ",
    "Rotation Speed", "Ｒｏｔａｔｉｏｎ Ｓｐｅｅｄ",
    "Use Easing", "Ｕｓｅ Ｅａｓｉｎｇ",
    "Easing Strength", "Ｅａｓｉｎｇ Ｓｔｒｅｎｇｔｈ",
    "While Use", "Ｗｈｉｌｅ Ｕｓｅ",
    "Stop on Kill", "Ｓｔｏｐ ｏｎ Ｋｉｌｌ",
    "Click Simulation", "Ｃｌｉｃｋ Ｓｉｍｕｌａｔｉｏｎ",
    "Glowstone Delay", "Ｇｌｏｗｓｔｏｎｅ Ｄｅｌａｙ",
    "Glowstone Chance", "Ｇｌｏｗｓｔｏｎｅ Ｃｈａｎｃｅ",
    "Explode Delay", "Ｅｘｐｌｏｄｅ Ｄｅｌａｙ",
    "Explode Chance", "Ｅｘｐｌｏｄｅ Ｃｈａｎｃｅ",
    "Explode Slot", "Ｅｘｐｌｏｄｅ Ｓｌｏｔ",
    "Only Charge", "Ｏｎｌｙ Ｃｈａｒｇｅ",
    "Anchor Macro", "Ａｎｃｈｏｒ Ｍａｃｒｏ",
    "Reach Distance", "Ｒｅａｃｈ Ｄｉｓｔａｎｃｅ",
    "Min Height", "Ｍｉｎ Ｈｅｉｇｈｔ",
    "Min Fall Speed", "Ｍｉｎ Ｆａｌｌ Ｓｐｅｅｄ",
    "Attack Delay", "Ａｔｔａｃｋ Ｄｅｌａｙ",
    "Breach Delay", "Ｂｒｅａｃｈ Ｄｅｌａｙ",
    "Require Elytra", "Ｒｅｑｕｉｒｅ Ｅｌｙｔｒａ",
    "Auto Switch Back", "Ａｕｔｏ Ｓｗｉｔｃｈ Ｂａｃｋ",
    "Check Line of Sight", "Ｃｈｅｃｋ Ｌｉｎｅ ｏｆ Ｓｉｇｈｔ",
    "Only When Falling", "Ｏｎｌｙ Ｗｈｅｎ Ｆａｌｌｉｎｇ",
    "Require Crit", "Ｒｅｑｕｉｒｅ Ｃｒｉｔ",
    "Show Status Display", "Ｓｈｏｗ Ｓｔａｔｕｓ Ｄｉｓｐｌａｙ",
    "Stop On Crystal", "Ｓｔｏｐ Ｏｎ Ｃｒｙｓｔａｌ",
    "Check Shield", "Ｃｈｅｃｋ Ｓｈｉｅｌｄ",
    "On Pop", "Ｏｎ Ｐｏｐ",
    "Predict Damage", "Ｐｒｅｄｉｃｔ Ｄａｍａｇｅ",
    "On Ground", "Ｏｎ Ｇｒｏｕｎｄ",
    "Check Players", "Ｃｈｅｃｋ Ｐｌａｙｅｒｓ",
    "Predict Crystals", "Ｐｒｅｄｉｃｔ Ｃｒｙｓｔａｌｓ",
    "Check Aim", "Ｃｈｅｃｋ Ａｉｍ",
    "Check Items", "Ｃｈｅｃｋ Ｉｔｅｍｓ",
    "Activates Above", "Ａｃｔｉｖａｔｅｓ Ａｂｏｖｅ",
    "Blatant", "Ｂｌａｔａｎｔ",
    "Force Totem", "Ｆｏｒｃｅ Ｔｏｔｅｍ",
    "Stay Open For", "Ｓｔａｙ Ｏｐｅｎ Ｆｏｒ",
    "Auto Inventory Totem", "Ａｕｔｏ Ｉｎｖｅｎｔｏｒｙ Ｔｏｔｅｍ",
    "Only On Pop", "Ｏｎｌｙ Ｏｎ Ｐｏｐ",
    "Vertical Speed", "Ｖｅｒｔｉｃａｌ Ｓｐｅｅｄ",
    "Hover Totem", "Ｈｏｖｅｒ Ｔｏｔｅｍ",
    "Swap Speed", "Ｓｗａｐ Ｓｐｅｅｄ",
    "Strict One-Tick", "Ｓｔｒｉｃｔ Ｏｎｅ－Ｔｉｃｋ",
    "Mace Priority", "Ｍａｃｅ Ｐｒｉｏｒｉｔｙ",
    "Min Totems", "Ｍｉｎ Ｔｏｔｅｍｓ",
    "Min Pearls", "Ｍｉｎ Ｐｅａｒｌｓ",
    "Totem First", "Ｔｏｔｅｍ Ｆｉｒｓｔ",
    "Drop Interval", "Ｄｒｏｐ Ｉｎｔｅｒｖａｌ",
    "Random Pattern", "Ｒａｎｄｏｍ Ｐａｔｔｅｒｎ",
    "Loot Yeeter", "Ｌｏｏｔ Ｙｅｅｔｅｒ",
    "Horizontal Aim Speed", "Ｈｏｒｉｚｏｎｔａｌ Ａｉｍ Ｓｐｅｅｄ",
    "Vertical Aim Speed", "Ｖｅｒｔｉｃａｌ Ａｉｍ Ｓｐｅｅｄ",
    "Include Head", "Ｉｎｃｌｕｄｅ Ｈｅａｄ",
    "Web Delay", "Ｗｅｂ Ｄｅｌａｙ",
    "Holding Web", "Ｈｏｌｄｉｎｇ Ｗｅｂ",
    "Not When Affects Player", "Ｎｏｔ Ｗｈｅｎ Ａｆｆｅｃｔｓ Ｐｌａｙｅｒ",
    "Hit Delay", "Ｈｉｔ Ｄｅｌａｙ",
    "Ｓｗｉｔｃｈ Ｂａｃｋ",
    "Require Hold Axe", "Ｒｅｑｕｉｒｅ Ｈｏｌｄ Ａｘｅ",
    "Fake Punch", "Ｆａｋｅ Ｐｕｎｃｈ",
    "placeInterval", "breakInterval", "stopOnKill",
    "activateOnRightClick", "holdCrystal",
    "ｐｌａｃｅＩｎｔｅｒｖａｌ", "ｂｒｅａｋＩｎｔｅｒｖａｌ",
    "ｓｔｏｐＯｎＫｉｌｌ", "ａｃｔｉｖａｔｅＯｎＲｉｇｈｔＣｌｉｃｋ",
    "ｄａｍａｇｅｔｉｃｋ", "ｈｏｌｄＣｒｙｓｔａｌ",
    "ｆａｋｅＰｕｎｃｈ",
    "Ｒｅｆｉｌｌｓ ｙｏｕｒ ｈｏｔｂａｒ ｗｉｔｈ ｐｏｔｉｏｎｓ",
    "Ｋｅｐｓ ｙｏｕ ｓｐｒｉｎｔｉｎｇ ａｔ ａｌｌ ｔｉｍｅｓ",
    "Ｐｌａｃｅｓ ａｎｃｈｏｒ， ｃｈａｒｇｅｓ ｉｔ， ｐｒｏｔｅｃｔｓ ｙｏｕ， ａｎｄ ｅｘｐｌｏｄｅｓ",
    "Ａｕｔｏ ｓｗａｐ ｔｏ ｓｐｅａｒ ｏｎ ａｔｔａｃｋ",
    "Macro Key", "Ａｕｔｏ Ｐｏｔ", "Ｍａｃｒｏ Ｋｅｙ",
    "KillAura", "ClickAura", "MultiAura", "ForceField", "LegitAura",
    "AimBot", "AutoAim", "SilentAim", "AimLock", "HeadSnap",
    "CrystalAura",
    "AnchorAura", "AnchorFill", "AnchorPlace",
    "BedAura", "AutoBed", "BedBomb", "BedPlace",
    "BowAimbot", "BowSpam", "AutoBow",
    "AutoCrit", "CritBypass", "AlwaysCrit", "CriticalHit",
    "ReachHack", "ExtendReach", "LongReach", "HitboxExpand",
    "AntiKB", "NoKnockback", "GrimVelocity", "GrimDisabler", "VelocitySpoof", "KBReduce",
    "OffhandTotem", "TotemSwitch",
    "AutoWeapon", "AutoSword", "AutoCity", "Burrow", "SelfTrap",
    "HoleFiller", "AntiSurround", "AntiBurrow",
    "WTap", "TargetStrafe", "AutoGap", "AutoPearl",
    "FlyHack", "CreativeFlight", "BoatFly", "PacketFly", "AirJump",
    "SpeedHack", "BHop", "BunnyHop",
    "AntiFall", "NoFallDamage", "SafeFall",
    "StepHack", "FastClimb", "AutoStep", "HighStep",
    "WaterWalk", "LiquidWalk", "LavaWalk",
    "NoSlow", "NoSlowdown", "NoWeb", "NoSoulSand",
    "WallHack",
    "ElytraSpeed", "InstantElytra",
    "ScaffoldWalk", "FastBridge", "BuildHelper", "AutoBridge",
    "Nuker", "NukerLegit", "InstantBreak",
    "GhostHand", "NoSwing",
    "PlaceAssist", "AirPlace", "AutoPlace", "InstantPlace",
    "PlayerESP", "MobESP", "ItemESP", "StorageESP", "ChestESP",
    "NameTagsHack",
    "XRayHack", "OreFinder", "CaveFinder", "OreESP",
    "NewChunks", "TunnelFinder",
    "TargetHUD", "ReachDisplay",
    "DoubleClicker", "JitterClick", "ButterflyClick", "CPSBoost",
    "ChestStealer", "InvManager", "InvMovebypass",
    "AutoSprint", "AntiAFK", "AutoRespawn",
    "PopSwitch",
    "FakeLatency", "FakePing", "SpoofRotation", "PositionSpoof",
    "GameSpeed", "SpeedTimer",
    "GrimBypass", "VulcanBypass", "MatrixBypass",
    "AACBypass", "VerusDisabler", "IntaveBypass", "WatchdogBypass",
    "PacketMine", "PacketWalk", "PacketSneak", "PacketCancel", "PacketDupe", "PacketSpam",
    "SelfDestruct", "HideClient",
    "SessionStealer", "TokenLogger", "TokenGrabber", "DiscordToken",
    "RemoteAccess", "ReverseShell", "C2Server", "KeyLogger",
    "StashFinder", "TrailFinder",
    "imgui.binding",
    "JNativeHook", "GlobalScreen", "NativeKeyListener",
    "client-refmap.json", "cheat-refmap.json",
    "aHR0cDovL2FwaS5ub3ZhY2xpZW50LmxvbC93ZWJob29rLnR4dA==",
    "meteordevelopment", "cc/novoline",
    "com/alan/clients", "club/maxstats", "wtf/moonlight",
    "me/zeroeightsix/kami", "net/ccbluex", "today/opai",
    "net/minecraft/injection", "org/chainlibs/module/impl/modules",
    "xyz/greaj", "com/cheatbreaker", "com/moonsworth",
    "doomsdayclient", "DoomsdayClient", "doomsday.jar",
    "novaclient", "api.novaclient.lol",
    "WalksyOptimizer", "LWFH Crystal",
    "vape.gg", "vapeclient", "VapeClient", "VapeLite",
    "intent.store", "IntentClient",
    "rise.today", "riseclient.com",
    "meteor-client", "meteorclient", "meteordevelopment.meteorclient",
    "liquidbounce", "fdp-client", "net.ccbluex",
    "novoware", "novoclient",
    "aristois", "impactclient", "azura",
    "pandaware", "skilled", "moonClient", "astolfo",
    "futureClient", "konas", "rusherhack", "exhibition",
    "dev.krypton", "dev/krypton", "skid.krypton", "skid/krypton",
    "VirginClient", "virgin client",
    "catlean", "CatleanClient", "catlean client",
    "ArgonClient", "argon client",
    "Asteria", "AsteriaClient", "asteria client",
    "Prestige", "PrestigeClient", "prestige client", "prestigeclient.vip",
    "gypsy", "GypsyClient", "gypsy client",
    "Xenon", "XenonClient", "xenon client",
    "GrimClient", "grim client",
    "phantom-refmap.json",
    "dqrkis.xyz", "Dqrkis Client",
]

# Precompiled regexes & lookup tables
_UNIQUE_PATTERNS = list(dict.fromkeys(SUSPICIOUS_PATTERNS))
PATTERN_REGEX = re.compile(r"(?<![A-Za-z])(" + "|".join(_UNIQUE_PATTERNS) + r")(?![A-Za-z])")

_CI_WORDS = [
    p for p in _UNIQUE_PATTERNS
    if len(p) >= 9 and re.match(r"^[A-Za-z]+$", p) and re.search(r"[a-z][A-Z]", p)
]
PATTERN_REGEX_CI = (
    re.compile(r"(?<![A-Za-z])(" + "|".join(_CI_WORDS) + r")(?![A-Za-z])", re.IGNORECASE)
    if _CI_WORDS else None
)

FULLWIDTH_REGEX = re.compile(r"[\uFF21-\uFF3A\uFF41-\uFF5A\uFF10-\uFF19]{2,}")
_FW_SINGLE_RE = re.compile(r"[\uFF21-\uFF3A\uFF41-\uFF5A\uFF10-\uFF19]")

_CHEAT_STRING_SET = list(dict.fromkeys(CHEAT_STRINGS))
CHEAT_ASCII = [s for s in _CHEAT_STRING_SET if s.isascii()]
CHEAT_WIDE = [s for s in _CHEAT_STRING_SET if not s.isascii()]
FW_CHEAT_POOL = [s for s in CHEAT_STRINGS if _FW_SINGLE_RE.search(s)]

_FOLD_NEEDLE_MAP: "OrderedDict[str, str]" = OrderedDict()
for _s in CHEAT_ASCII + CHEAT_WIDE:
    _f = text_fold(_s)
    if _f and len(_f) >= 3 and _f not in _FOLD_NEEDLE_MAP:
        _FOLD_NEEDLE_MAP[_f] = _s
FOLD_NEEDLES = list(_FOLD_NEEDLE_MAP.keys())
FOLD_ORIGINALS = list(_FOLD_NEEDLE_MAP.values())


# ===========================================================================
# ModScan & JarAnalysis
# ===========================================================================
@dataclass
class JarStats:
    total_class: int = 0
    numeric: int = 0
    unicode: int = 0
    fullwidth: int = 0
    japanese: int = 0
    single_letter: int = 0
    two_letter: int = 0
    gibberish: int = 0
    no_vowel: int = 0
    confusion: int = 0
    single_char_pkg: int = 0
    obf_classes: int = 0
    fw_strings: int = 0
    fw_examples: List[str] = field(default_factory=list)
    obfuscators: List[str] = field(default_factory=list)
    behaviors: int = 0
    behavior_notes: List[str] = field(default_factory=list)
    executables: List[str] = field(default_factory=list)
    mod_ids: List[str] = field(default_factory=list)
    jdk_squat: List[str] = field(default_factory=list)
    outer_classes: int = 0
    malformed: int = 0
    undeclared_nested: List[str] = field(default_factory=list)
    declared_nested: List[str] = field(default_factory=list)


B_EXEC = 1
B_PROCESS = 2
B_DOWNLOAD = 4
B_EXFIL = 8
B_WEBHOOK = 16
B_SHELL = 32
B_DEFINE = 64
B_ATTACH = 128

_RE_SINGLE = re.compile(r"^[a-zA-Z]$")
_RE_TWO = re.compile(r"^[a-zA-Z]{2}$")
_RE_ALPHA = re.compile(r"^[a-zA-Z]+$")
_RE_DIGITS = re.compile(r"^[0-9]+$")
_RE_CONF = re.compile(r"^[Il1O0]+$|^_+$")
_RE_CLUSTER = re.compile(r"[bcdfghjklmnpqrstvwxyzBCDFGHJKLMNPQRSTVWXYZ]{3,}")
_RE_FW = re.compile(r"[\uFF21-\uFF3A\uFF41-\uFF5A\uFF10-\uFF19]")
_RE_FW_RUN = re.compile(r"[\uFF21-\uFF3A\uFF41-\uFF5A\uFF10-\uFF19]{2,}")
_RE_JP = re.compile(r"[\u3040-\u309F\u30A0-\u30FF]")
_RE_EXE_EXT = re.compile(r"\.(exe|bat|cmd|ps1|vbs|vbe|scr|msi|hta|lnk|com|pif|jse|wsf)$", re.IGNORECASE)
_RE_MOD_ID_JSON = re.compile(r'"id"\s*:\s*"([^"]+)"')
_RE_MOD_ID_TOML = re.compile(r'modId\s*=\s*"([^"]+)"')
_RE_MOD_ID_MCMOD = re.compile(r'"modid"\s*:\s*"([^"]+)"')
_RE_QUILT_ID = re.compile(r'"quilt_loader"[\s\S]*?"id"\s*:\s*"([^"]+)"')
_RE_DECLARED_JAR = re.compile(r'"([^"]+?\.jar)"', re.IGNORECASE)

_SHELL_NEEDLES = [
    "cmd.exe", "powershell", "-encodedcommand", "mshta", "certutil", "bitsadmin",
    "regsvr32", "wscript.shell", "cscript", "rundll32", "invoke-webrequest",
    "downloadstring", "downloadfile", "start-process", "/bin/sh", "bash -c",
]
_HOOK_NEEDLES = [
    "discord.com/api/webhooks", "discordapp.com/api/webhooks",
    "api.telegram.org/bot", "hooks.slack.com/services",
]
_REAL_SUN = (
    "com/sun/jna/", "com/sun/mail/", "com/sun/jdi/", "com/sun/istack/", "com/sun/xml/",
    "com/sun/activation/", "com/sun/crypto/", "com/sun/org/", "com/sun/net/",
    "com/sun/management/", "com/sun/security/", "com/sun/jndi/", "com/sun/tools/",
    "com/sun/nio/", "com/sun/image/", "com/sun/media/", "com/sun/awt/", "com/sun/swing/",
    "com/sun/accessibility/", "com/sun/beans/", "com/sun/java/", "com/sun/rowset/",
    "com/sun/script/", "com/sun/naming/", "com/sun/jarsigner/", "com/sun/glass/",
    "com/sun/javafx/", "com/sun/prism/", "com/sun/scenario/", "com/sun/openpisces/",
    "com/sun/marlin/", "com/sun/pisces/", "com/sun/webkit/", "com/sun/jmx/",
    "com/sun/imageio/", "com/sun/corba/", "com/sun/codemodel/",
)
_OBF_SIGNATURES = [
    ("Skidfuscator", ["dev/skidfuscator", "Skidfuscator", "skidfuscator.dev"]),
    ("Paramorphism", ["Paramorphism", "paramorphism-", "dev/paramorphism"]),
    ("Radon", ["ItzSomebody/Radon", "me/itzsomebody/radon", "Radon Obfuscator"]),
    ("Caesium", ["sim0n/Caesium", "Caesium Obfuscator", "dev/sim0n/caesium"]),
    ("Bozar", ["vimasig/Bozar", "Bozar Obfuscator", "com/bozar"]),
    ("Branchlock", ["Branchlock", "branchlock.dev"]),
    ("Binscure", ["Binscure", "com/binscure"]),
    ("SuperBlaubeere", ["superblaubeere", "superblaubeere27"]),
    ("Qprotect", ["Qprotect", "QProtect", "mdma.dev/qprotect"]),
    ("Zelix", ["ZKMFLOW", "ZKM", "ZelixKlassMaster", "com/zelix"]),
    ("Stringer", ["StringerJavaObfuscator", "com/licel/stringer"]),
    ("JNIC", ["JNIC", "jnic.obf", "jnic-obfuscator"]),
    ("Scuti", ["ScutiObf", "scuti.obf"]),
    ("Smoke", ["SmokeObf", "smoke.obf"]),
]

_KNOWN_LEGIT_MOD_IDS = {
    "vmp-fabric", "vmp", "lithium", "sodium", "iris", "fabric-api",
    "modmenu", "ferrite-core", "lazydfu", "starlight", "entityculling",
    "memoryleakfix", "krypton", "c2me-fabric", "smoothboot-fabric",
    "immediatelyfast", "noisium", "threadtweak",
}
_DANGER_FLAG_RE = re.compile(
    r"Runtime\.exec|HTTP file download|HTTP POST|Heavy obfuscation|"
    r"Undeclared nested|Suspicious nested|Shell command|Webhook URL|Attach API"
)


def _class_leaf(path: str) -> str:
    bang = path.rfind("!/")
    return path[bang + 2:] if bang >= 0 else path


def _add_hit(hit_map: Dict[str, List[str]], key: str, loc: str) -> None:
    lst = hit_map.get(key)
    if lst is None:
        lst = []
        hit_map[key] = lst
    if loc and len(lst) < 50 and loc not in lst:
        lst.append(loc)


def run_mod_scan(tree: ZipTree) -> Dict[str, Any]:
    pats: Dict[str, List[str]] = {}
    strs: Dict[str, List[str]] = {}
    fws: Dict[str, List[str]] = {}

    for i in range(tree.count):
        ep = tree.paths[i]
        for m in PATTERN_REGEX.finditer(ep):
            _add_hit(pats, m.group(0), ep)
        folded_ep = text_fold(ep) or ""
        if folded_ep != ep:
            for m in PATTERN_REGEX.finditer(folded_ep):
                _add_hit(pats, m.group(0), ep)
        if PATTERN_REGEX_CI is not None:
            for m in PATTERN_REGEX_CI.finditer(folded_ep):
                _add_hit(pats, m.group(0), ep)

    for i in range(tree.count):
        k = tree.kinds[i]
        if k == ZipTree.K_DIR or k == ZipTree.K_ARCHIVE:
            continue
        if k == ZipTree.K_OTHER and tree.sizes[i] > 2 * 1024 * 1024:
            continue
        b = tree.read(i, tree.max_entry)
        if b is None:
            continue
        ep = tree.paths[i]

        asc = b.decode("ascii", errors="replace")
        for m in PATTERN_REGEX.finditer(asc):
            _add_hit(pats, m.group(0), ep)
        for a in CHEAT_ASCII:
            if a in asc:
                _add_hit(strs, a, ep)

        utf8_str: Optional[str] = None
        if not b.isascii():
            utf8_str = b.decode("utf-8", errors="replace")
            for w in CHEAT_WIDE:
                if w in utf8_str:
                    _add_hit(strs, w, ep)
            for m in FULLWIDTH_REGEX.finditer(utf8_str):
                _add_hit(fws, m.group(0), ep)

        cp: Optional[str] = None
        if k == ZipTree.K_CLASS:
            cp = ClassFile.strings(b)
        if cp is None:
            cp = utf8_str if utf8_str is not None else b.decode("utf-8", errors="replace")
        if not cp:
            continue
        fc = text_fold(cp) or ""
        for m in PATTERN_REGEX.finditer(fc):
            _add_hit(pats, m.group(0), ep)
        if PATTERN_REGEX_CI is not None:
            for m in PATTERN_REGEX_CI.finditer(fc):
                _add_hit(pats, m.group(0), ep)
        for idx_n, needle in enumerate(FOLD_NEEDLES):
            if needle in fc:
                _add_hit(strs, FOLD_ORIGINALS[idx_n], ep)
        if fc != cp:
            for m in FULLWIDTH_REGEX.finditer(cp):
                _add_hit(fws, m.group(0), ep)

    # Resolve fullwidth matches and preserve their .class / entry locations
    resolved_fw: Dict[str, List[str]] = {}
    for fw, locs in fws.items():
        if len(fw) < 3:
            continue
        best: Optional[str] = None
        for cs in FW_CHEAT_POOL:
            if fw in cs:
                if best is None or len(cs) < len(best):
                    best = cs
        target = best if best is not None else (fw if len(fw) >= 6 else None)
        if target is not None:
            for loc in locs:
                _add_hit(resolved_fw, target, loc)

    resolved_list = list(resolved_fw.keys())
    final_fw: List[str] = []
    final_fw_locs: Dict[str, List[str]] = {}
    for fw in resolved_list:
        redundant = any(len(fw) < len(other) and fw in other for other in resolved_list)
        if not redundant:
            final_fw.append(fw)
            final_fw_locs[fw] = resolved_fw[fw]

    return {
        "Patterns": sorted(pats.keys()),
        "Strings": sorted(strs.keys()),
        "Fullwidth": sorted(final_fw),
        "PatternLocations": pats,
        "StringLocations": strs,
        "FullwidthLocations": final_fw_locs,
    }


def run_jar_analysis(tree: ZipTree, max_class_bytes: int) -> JarStats:
    s = JarStats()
    obf_found: Set[str] = set()
    fw_sample_len = 0
    squat_count: Dict[str, int] = {}
    declared: Set[str] = set()
    nested_classes: Dict[str, int] = {}

    for i in range(tree.count):
        path = tree.paths[i]
        kind = tree.kinds[i]
        inner = _class_leaf(path)

        if kind != ZipTree.K_DIR and _RE_EXE_EXT.search(inner):
            s.executables.append(path)

        if tree.depths[i] == 0:
            if inner in (
                "fabric.mod.json", "quilt.mod.json", "META-INF/jarjar/metadata.json",
                "META-INF/mods.toml", "META-INF/neoforge.mods.toml",
            ):
                db = tree.read(i, 2 * 1024 * 1024)
                if db is not None:
                    dtxt = db.decode("utf-8", errors="replace")
                    for dm in _RE_DECLARED_JAR.finditer(dtxt):
                        declared.add(dm.group(1).replace("\\", "/").lstrip("/"))
            if inner in (
                "fabric.mod.json", "quilt.mod.json", "META-INF/mods.toml",
                "META-INF/neoforge.mods.toml", "mcmod.info",
            ):
                mb = tree.read(i, 2 * 1024 * 1024)
                if mb is not None:
                    txt = mb.decode("utf-8", errors="replace")
                    rx = _RE_MOD_ID_TOML if inner.endswith(".toml") else (
                        _RE_MOD_ID_MCMOD if inner == "mcmod.info" else _RE_MOD_ID_JSON
                    )
                    mm = rx.search(txt)
                    if mm:
                        s.mod_ids.append(mm.group(1))
                    if inner == "quilt.mod.json":
                        q = _RE_QUILT_ID.search(txt)
                        if q:
                            s.mod_ids.append(q.group(1))

        if kind != ZipTree.K_CLASS:
            continue
        s.total_class += 1
        if tree.depths[i] == 0:
            s.outer_classes += 1
        else:
            nb = path.find("!/")
            if nb > 0:
                np = path[:nb]
                nested_classes[np] = nested_classes.get(np, 0) + 1

        # Class-name statistics
        no_ext = inner[:-6] if inner.lower().endswith(".class") else inner
        segs = no_ext.split("/")
        cn = segs[-1]
        if _RE_DIGITS.match(cn):
            s.numeric += 1
        if any(ord(ch) > 0x7F for ch in cn):
            s.unicode += 1
        if _RE_FW.search(cn):
            s.fullwidth += 1
        if _RE_JP.search(cn):
            s.japanese += 1
        if _RE_SINGLE.match(cn):
            s.single_letter += 1
        if _RE_TWO.match(cn):
            s.two_letter += 1
        if _RE_CONF.match(cn):
            s.confusion += 1
        if 3 <= len(cn) <= 8 and _RE_ALPHA.match(cn):
            vowels = sum(1 for ch in cn if ch in "aeiouAEIOU")
            if vowels == 0:
                s.no_vowel += 1
            if _RE_CLUSTER.search(cn) and (vowels / len(cn)) < 0.3:
                s.gibberish += 1

        run = 0
        max_run = 0
        last_seg_idx = len(segs) - 1
        for idx_seg, seg in enumerate(segs):
            if len(seg) == 1:
                run += 1
                if run > max_run:
                    max_run = run
                if idx_seg < last_seg_idx:
                    s.single_char_pkg += 1
            else:
                run = 0
        if max_run >= 3:
            s.obf_classes += 1

        if inner.startswith("com/sun/") and len(segs) > 3:
            if not inner.startswith(_REAL_SUN):
                key = ".".join(segs[:min(3, len(segs) - 1)])
                squat_count[key] = squat_count.get(key, 0) + 1

        # Class content
        b = tree.read(i, max_class_bytes)
        if b is None:
            continue
        u = ClassFile.utf8(b)
        if u is None:
            s.malformed += 1
            continue
        uset = set(u)

        if "java/lang/Runtime" in uset and "getRuntime" in uset and "exec" in uset:
            s.behaviors |= B_EXEC
        if "java/lang/ProcessBuilder" in uset and "start" in uset:
            s.behaviors |= B_PROCESS
        http_lit = any(x.startswith("http://") or x.startswith("https://") for x in u)
        net = (
            ("openConnection" in uset and "java/net/HttpURLConnection" in uset)
            or ("openStream" in uset and http_lit)
            or ("java/net/http/HttpClient" in uset)
        )
        write = (
            "java/io/FileOutputStream" in uset
            or "transferFrom" in uset
            or (
                "java/nio/file/Files" in uset
                and any(m in uset for m in ("copy", "write", "newOutputStream", "writeString"))
            )
        )
        if net and write:
            s.behaviors |= B_DOWNLOAD
        post = (
            ("openConnection" in uset and "setDoOutput" in uset and "getOutputStream" in uset)
            or (
                "java/net/http/HttpClient" in uset
                and any(m in uset for m in ("POST", "ofString", "ofByteArray"))
            )
        )
        if post and ("getProperty" in uset or "getenv" in uset):
            s.behaviors |= B_EXFIL
        if "defineClass" in uset or "defineHiddenClass" in uset:
            s.behaviors |= B_DEFINE
        if (
            "com/sun/tools/attach/VirtualMachine" in uset
            or "sun/tools/attach/HotSpotVirtualMachine" in uset
            or ("loadAgent" in uset and "attach" in uset)
        ):
            s.behaviors |= B_ATTACH

        for st in u:
            if len(st) < 8:
                continue
            low = st.lower()
            if (s.behaviors & B_WEBHOOK) == 0:
                for hk in _HOOK_NEEDLES:
                    if hk in low:
                        s.behaviors |= B_WEBHOOK
                        s.behavior_notes.append(f"webhook: {hk}")
                        break
            if (s.behaviors & B_SHELL) == 0:
                for sh in _SHELL_NEEDLES:
                    if sh in low:
                        s.behaviors |= B_SHELL
                        s.behavior_notes.append(f"shell: {sh}")
                        break
            if fw_sample_len < 4000000:
                for m in _RE_FW_RUN.finditer(st):
                    s.fw_strings += 1
                    val = m.group(0)
                    if len(s.fw_examples) < 3 and val not in s.fw_examples:
                        s.fw_examples.append(val)
                fw_sample_len += len(str(len(st)))
            for obf_name, needles in _OBF_SIGNATURES:
                if obf_name in obf_found:
                    continue
                for ndl in needles:
                    if ndl in st:
                        obf_found.add(obf_name)
                        s.obfuscators.append(f"{obf_name} (matched: {ndl})")
                        break

    for i in range(tree.count):
        if tree.kinds[i] != ZipTree.K_ARCHIVE or tree.depths[i] != 0:
            continue
        p = tree.paths[i]
        if nested_classes.get(p, 0) == 0:
            continue
        if p in declared:
            s.declared_nested.append(p)
        else:
            s.undeclared_nested.append(p)

    for k, v in squat_count.items():
        if v >= 3:
            s.jdk_squat.append(f"{v} classes under {k.replace('/', '.')}")

    return s


def format_pct(count: int, total: int) -> int:
    if total <= 0:
        return 0
    return int(round((count / total) * 100))


def join_first(items: List[str], n: int = 3) -> str:
    s = ", ".join(items[:n])
    if len(items) > n:
        s += f" (+{len(items) - n} more)"
    return s


_NON_JAR_SIDECAR_RE = re.compile(
    r"\.jar(?:\.[^./\\]+)*\.(?:json|trashinfo|log|meta|metadata|input|sha1|sha256|sha512|md5|asc|sig|index|lock|lck|toml|xml|cfg|properties|ini|ya?ml)$",
    re.IGNORECASE,
)


def test_jar_candidate(name: str) -> bool:
    if not name or not name.strip():
        return False
    # Accept .jar as an extension segment (e.g. example.jar.disabled), not plain .zip archives
    # or non-JAR sidecar/metadata/log/checksum files (e.g. .jar.mod_data.json, .jar.trashinfo, .jar.input).
    if _NON_JAR_SIDECAR_RE.search(name):
        return False
    return bool(re.search(r"\.jar(?:\.[^./\\]+)*$", name, re.IGNORECASE))


def test_suspicious_jar_name(jar_name: str) -> bool:
    maven_prefixes = ("com_", "org_", "net_", "io_", "dev_", "gs_", "xyz_", "app_", "me_", "tv_", "uk_", "be_", "fr_", "de_")
    base = os.path.splitext(jar_name)[0]
    if re.search(r"\d", base):
        return False
    low = base.lower()
    if any(low.startswith(p) for p in maven_prefixes):
        return False
    if len(base) > 20:
        return False
    return True


def get_bypass_flags(tree: ZipTree, stats: JarStats, file_path: str) -> List[str]:
    flags: List[str] = []
    b = stats.behaviors
    total = stats.total_class
    obf_pct = format_pct(stats.obf_classes, total) if total >= 10 else 0
    num_pct = format_pct(stats.numeric, total) if total >= 5 else 0
    uni_pct = format_pct(stats.unicode, total) if total >= 5 else 0
    execish = (b & (B_EXEC | B_PROCESS)) != 0

    # Integrity checks
    if tree.read_errors > 0:
        flags.append(
            f"Unreadable entries — {tree.read_errors} zip entries could not be read, "
            f"their content was NOT analyzed (can hide code): {join_first(tree.read_error_names)}"
        )
    if tree.nested_failed:
        flags.append(f"Unreadable nested archive — could not be opened, NOT analyzed: {join_first(tree.nested_failed)}")
    if tree.oversized:
        flags.append(f"Oversized entry — larger than 64 MB, NOT analyzed (can hide a payload): {join_first(tree.oversized)}")
    if tree.budget_exceeded:
        flags.append("Nested archives too large — analysis budget exceeded, part of the jar was NOT analyzed")
    if tree.duplicate_names:
        flags.append(
            f"Duplicate zip entries — the same path exists twice (scanner and JVM may read different copies): "
            f"{join_first(tree.duplicate_names)}"
        )
    try:
        hdr = ZipTree.count_local_headers(file_path)
        expected = tree.root_entry_count + tree.stored_headers
        if hdr >= expected + 2:
            flags.append(f"Hidden zip data — the file physically holds {hdr - expected} more entries than its directory lists")
    except Exception:
        pass
    if stats.malformed > 0:
        flags.append(f"Malformed class files — {stats.malformed} class(es) have a broken constant pool (anti-analysis trick)")

    # Nested archives
    if stats.undeclared_nested:
        flags.append(
            f"Undeclared nested JAR — contains classes but the mod metadata does not declare it (hidden payload): "
            f"{join_first(stats.undeclared_nested)}"
        )
    top_nested = [nn for nn in tree.nested_names if "!/" not in nn]
    for nn in top_nested:
        leaf = os.path.basename(nn)
        if test_jar_candidate(leaf) and test_suspicious_jar_name(leaf):
            flags.append(f"Suspicious nested JAR — no version, unknown dependency: {leaf}")
    if len(top_nested) == 1 and stats.outer_classes < 3:
        flags.append(f"Hollow shell — only {stats.outer_classes} own class(es), wraps: {os.path.basename(top_nested[0])}")

    # Behavior
    if execish and obf_pct >= 25:
        flags.append("Runtime.exec() in obfuscated code — can run arbitrary OS commands")
    if (b & B_SHELL) and execish:
        sn = [n for n in stats.behavior_notes if n.startswith("shell:")]
        flags.append(f"Shell command execution — spawns system shells/downloaders ({join_first(sn, 2)})")
    if b & B_DOWNLOAD:
        flags.append("HTTP file download — fetches and writes files from a remote server at runtime")
    if b & B_EXFIL:
        flags.append("HTTP POST exfiltration — sends system data to an external server")
    if b & B_WEBHOOK:
        wn = [n for n in stats.behavior_notes if n.startswith("webhook:")]
        flags.append(f"Webhook URL embedded — can report data to Discord/Telegram/Slack ({join_first(wn, 2)})")
    if b & B_ATTACH:
        flags.append("Attach API / agent loading — can inject code into a running JVM")
    if (b & B_DEFINE) and obf_pct >= 25:
        flags.append("Dynamic class definition in obfuscated code — loads hidden classes at runtime")
    if stats.executables:
        flags.append(f"Embedded executable — {join_first(stats.executables)}")
    if stats.jdk_squat:
        flags.append(f"JDK namespace squatting — classes hidden under com.sun.* ({join_first(stats.jdk_squat, 2)})")

    # Structure
    if total >= 10 and obf_pct >= 25:
        flags.append(f"Heavy obfuscation — {obf_pct}% of classes use single-letter path segments (a/b/c style)")
    if num_pct >= 20:
        flags.append(f"Numeric class names — {num_pct}% of classes have numeric-only names (e.g. 1234.class)")
    if uni_pct >= 10:
        flags.append(f"Unicode class names — {uni_pct}% of classes use non-ASCII characters")

    danger_count = sum(1 for fl in flags if _DANGER_FLAG_RE.search(fl))
    outer_mod_id = stats.mod_ids[0] if stats.mod_ids else ""
    if outer_mod_id and outer_mod_id in _KNOWN_LEGIT_MOD_IDS and danger_count > 0:
        flags.append(f"Fake mod identity — claims to be '{outer_mod_id}' but contains dangerous code")

    return flags


def get_obf_flags(stats: JarStats) -> List[str]:
    flags: List[str] = []
    t = stats.total_class
    if t < 5:
        return flags

    num_pct = format_pct(stats.numeric, t)
    uni_pct = format_pct(stats.unicode, t)
    fw_pct = format_pct(stats.fullwidth, t)
    jp_pct = format_pct(stats.japanese, t)
    s1_pct = format_pct(stats.single_letter, t)
    s2_pct = format_pct(stats.two_letter, t)
    gib_pct = format_pct(stats.gibberish, t)
    nov_pct = format_pct(stats.no_vowel, t)
    conf_pct = format_pct(stats.confusion, t)

    if num_pct >= 20:
        flags.append(f"Numeric class names — {num_pct}% of classes have numeric-only names")
    if uni_pct >= 10:
        flags.append(f"Unicode class names — {uni_pct}% of classes use non-ASCII characters")
    if fw_pct > 0:
        flags.append(f"Fullwidth Unicode class names — {fw_pct}% use ａｂｃ/ＡＢＣ/０１２ chars ({stats.fullwidth} classes)")
    if jp_pct > 0:
        flags.append(f"Japanese obfuscation — {jp_pct}% use hiragana/katakana class names ({stats.japanese} classes)")
    if s1_pct >= 15:
        flags.append(f"Single-letter class names — {s1_pct}% ({stats.single_letter} classes)")
    if s2_pct >= 20:
        flags.append(f"Two-letter class names — {s2_pct}% ({stats.two_letter} classes)")
    if gib_pct >= 5 and stats.gibberish >= 4:
        flags.append(f"Gibberish class names — {gib_pct}% have no vowels / consonant clusters ({stats.gibberish} classes)")
    if nov_pct >= 8:
        flags.append(f"No-vowel class names — {nov_pct}% ({stats.no_vowel} classes)")
    if conf_pct >= 3:
        flags.append(f"Confusion-char names (Il1O0/_) — {conf_pct}% ({stats.confusion} classes)")
    if stats.single_char_pkg >= 6:
        flags.append(f"Single-char package paths — {stats.single_char_pkg} path segments like a/b/c")
    if stats.fw_strings > 0:
        flags.append(f"Fullwidth strings in class content — {stats.fw_strings} occurrences (e.g. {', '.join(stats.fw_examples)})")
    for o in stats.obfuscators:
        flags.append(f"Known cheat obfuscator detected — {o}")
    return flags


def invoke_full_scan_worker(item: Dict[str, Any]) -> Dict[str, Any]:
    file_path = item["Path"]
    skip_deep = bool(item.get("SkipDeep", False))
    skip_obf = bool(item.get("SkipObf", False))
    try:
        tree = ZipTree.open(file_path, 67108864, 4, 536870912)
        try:
            stats = run_jar_analysis(tree, 67108864)
            mod = None
            bypass: List[str] = []
            obf: List[str] = []
            if not skip_deep:
                mod = run_mod_scan(tree)
                bypass = get_bypass_flags(tree, stats, file_path)
            if not skip_obf:
                obf = get_obf_flags(stats)
            return {
                "Name": item["Name"], "Mod": mod, "Bypass": bypass, "Obf": obf,
                "ModIds": list(stats.mod_ids), "EntryPaths": list(tree.paths[:2000]), "Failed": False,
            }
        finally:
            tree.close()
    except Exception as exc:
        return {"Name": item["Name"], "Failed": True, "Error": str(exc)}


# ===========================================================================
# Process, JVM, and Handle Inspection (Linux & macOS)
# ===========================================================================
IS_MACOS = platform.system() == "Darwin"
IS_LINUX = platform.system() == "Linux"


def _linux_btime() -> Optional[float]:
    try:
        with open("/proc/stat", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("btime "):
                    return float(line.split()[1])
    except Exception:
        pass
    return None


def _linux_proc_start_time(pid: int) -> Optional[datetime.datetime]:
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
            data = f.read()
        rparen = data.rfind(")")
        if rparen < 0:
            return None
        rest = data[rparen + 2:].split()
        # Field 22 in /proc/pid/stat is index 19 after comm
        start_ticks = int(rest[19])
        hz = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        btime = _linux_btime()
        if btime is not None and hz > 0:
            ts = btime + (start_ticks / hz)
            return datetime.datetime.fromtimestamp(ts)
    except Exception:
        pass
    return None


def get_process_cmdline(pid: int, known: Optional[str] = None) -> Optional[str]:
    if known and known.strip():
        return known
    if IS_LINUX:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                raw = f.read()
            if raw:
                parts = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
                # Quote args containing spaces so downstream splitter preserves them
                quoted = [f'"{p}"' if (" " in p and not (p.startswith('"') and p.endswith('"'))) else p for p in parts]
                return " ".join(quoted)
        except Exception:
            pass
    try:
        out = subprocess.check_output(["ps", "-p", str(pid), "-o", "args="], stderr=subprocess.DEVNULL, text=True)
        out = out.strip()
        if out:
            return out
    except Exception:
        pass
    return None


def get_process_cwd(pid: int) -> Optional[str]:
    if IS_LINUX:
        try:
            return os.readlink(f"/proc/{pid}/cwd")
        except Exception:
            return None
    if IS_MACOS:
        try:
            out = subprocess.check_output(
                ["lsof", "-a", "-p", str(pid), "-d", "cwd", "-Fn"],
                stderr=subprocess.DEVNULL, text=True, timeout=5
            )
            for line in out.splitlines():
                if line.startswith("n/"):
                    return line[1:]
        except Exception:
            pass
    return None


def get_process_environ(pid: int) -> Dict[str, str]:
    env: Dict[str, str] = {}
    if IS_LINUX:
        try:
            with open(f"/proc/{pid}/environ", "rb") as f:
                raw = f.read()
            for item in raw.split(b"\x00"):
                if b"=" in item:
                    k, v = item.split(b"=", 1)
                    env[k.decode("utf-8", errors="replace")] = v.decode("utf-8", errors="replace")
        except Exception:
            pass
    return env


def get_java_processes() -> List[Dict[str, Any]]:
    procs: List[Dict[str, Any]] = []
    my_pid = os.getpid()
    if IS_LINUX and os.path.isdir("/proc"):
        try:
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                pid = int(entry)
                if pid == my_pid:
                    continue
                try:
                    with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as f:
                        name = f.read().strip()
                except Exception:
                    continue
                cmd = get_process_cmdline(pid)
                is_java = name.lower().startswith("java")
                is_mc_cmd = bool(cmd and ("--gameDir" in cmd or "net.minecraft" in cmd))
                if is_java or is_mc_cmd:
                    procs.append({
                        "Pid": pid,
                        "Name": name,
                        "CommandLine": cmd,
                        "CreationDate": _linux_proc_start_time(pid),
                    })
            return procs
        except Exception as exc:
            write_host(f"  Could not query running processes: {exc}", "DarkYellow")
            return []

    # macOS / BSD fallback via ps
    try:
        out = subprocess.check_output(
            ["ps", "-eo", "pid=,comm=,args="], stderr=subprocess.DEVNULL, text=True
        )
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 2)
            if len(parts) < 2 or not parts[0].isdigit():
                continue
            pid = int(parts[0])
            if pid == my_pid:
                continue
            name = os.path.basename(parts[1])
            cmd = parts[2] if len(parts) > 2 else ""
            if name.lower().startswith("java") or "--gameDir" in cmd or "net.minecraft" in cmd:
                start_dt = None
                try:
                    lstart = subprocess.check_output(
                        ["ps", "-p", str(pid), "-o", "lstart="], stderr=subprocess.DEVNULL, text=True
                    ).strip()
                    if lstart:
                        start_dt = datetime.datetime.strptime(lstart, "%a %b %d %H:%M:%S %Y")
                except Exception:
                    pass
                procs.append({"Pid": pid, "Name": name, "CommandLine": cmd, "CreationDate": start_dt})
    except Exception as exc:
        write_host(f"  Could not query running processes: {exc}", "DarkYellow")
    return procs


def get_process_open_files(pid: int) -> Tuple[List[str], str]:
    seen: Set[str] = set()
    results: List[str] = []
    diag = ""
    if IS_LINUX:
        fd_dir = f"/proc/{pid}/fd"
        try:
            for fd in os.listdir(fd_dir):
                try:
                    target = os.readlink(os.path.join(fd_dir, fd))
                    if target.startswith("/"):
                        clean = target[:-10] if target.endswith(" (deleted)") else target
                        if clean not in seen and os.path.isfile(clean):
                            seen.add(clean)
                            results.append(clean)
                except Exception:
                    pass
        except PermissionError:
            diag += "permission denied reading /proc/<pid>/fd; "
        except Exception as exc:
            diag += f"fd scan error: {exc}; "

        # Also check memory-mapped files (Java ZipFile often mmaps JARs)
        maps_path = f"/proc/{pid}/maps"
        try:
            with open(maps_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    idx = line.find("/")
                    if idx < 0:
                        continue
                    target = line[idx:].strip()
                    clean = target[:-10] if target.endswith(" (deleted)") else target
                    if clean not in seen and os.path.isfile(clean):
                        seen.add(clean)
                        results.append(clean)
        except Exception:
            pass
        return results, diag

    # macOS / Unix fallback via lsof
    if shutil.which("lsof"):
        try:
            out = subprocess.check_output(
                ["lsof", "-p", str(pid), "-Fn"],
                stderr=subprocess.DEVNULL, text=True, timeout=30
            )
            for line in out.splitlines():
                if line.startswith("n/"):
                    p = line[1:].strip()
                    if p not in seen and os.path.isfile(p):
                        seen.add(p)
                        results.append(p)
        except subprocess.TimeoutExpired:
            diag += "timed out, results may be partial; "
        except Exception as exc:
            diag += f"lsof error: {exc}; "
    else:
        diag += "lsof not installed; "
    return results, diag


def get_arg_value(cmd: str, name: str) -> Optional[str]:
    pat = re.escape(name) + r'[\s=]+(?:"([^"]+)"|(.+?))(?=\s+-{1,2}[A-Za-z]|\s*$)'
    m = re.search(pat, cmd)
    if not m:
        return None
    v = m.group(1) if m.group(1) is not None else m.group(2)
    return v.strip().strip('"').rstrip("\\/")


def expand_arg_files(cmd: str) -> str:
    extra: List[str] = []
    for m in re.finditer(r'(?:^|\s)@(?:"([^"]+)"|(\S+))', cmd):
        f = m.group(1) or m.group(2)
        if f and os.path.isabs(f) and os.path.isfile(f):
            try:
                with open(f, "r", encoding="utf-8", errors="replace") as fp:
                    txt = fp.read()
                txt = txt.replace("\\\\", "\\")
                txt = re.sub(r"\r?\n", " ", txt)
                extra.append(txt)
            except Exception:
                pass
    return f"{cmd} {' '.join(extra)}" if extra else cmd


def get_natives_bases(cmd: str) -> List[str]:
    lib = get_arg_value(cmd, "-Djava.library.path")
    if not lib:
        return []
    first = lib.split(os.pathsep)[0].strip().strip('"').rstrip("\\/")
    bases: List[str] = []
    if first and os.path.isabs(first):
        p1 = os.path.dirname(first)
        if p1:
            bases.append(p1)
            p2 = os.path.dirname(p1)
            if p2 and p2 != p1:
                bases.append(p2)
    return bases


def get_game_dir_hints(cmd: str, bases: List[str], cwd: Optional[str]) -> List[Dict[str, Any]]:
    h: List[Dict[str, Any]] = []

    gd = get_arg_value(cmd, "--gameDir")
    if gd:
        h.append({"Dir": gd, "Source": "--gameDir", "Rank": 1})

    td = get_arg_value(cmd, "-Dminecraft.applet.TargetDirectory")
    if td:
        h.append({"Dir": td, "Source": "applet target dir", "Rank": 2})

    lib = get_arg_value(cmd, "-Djava.library.path")
    if lib:
        first = lib.split(os.pathsep)[0].strip().strip('"').rstrip("\\/")
        m = re.match(r"^(.+?)[\\/]bin[\\/][^\\/]+$", first)
        if m:
            h.append({"Dir": m.group(1), "Source": "natives path", "Rank": 3})

    for b in bases:
        for sub in ("", ".minecraft", "game", "minecraft"):
            h.append({"Dir": os.path.join(b, sub) if sub else b, "Source": "instance layout", "Rank": 3})

    if cwd and os.path.isabs(cwd):
        for sub in ("", ".minecraft", "game", "minecraft"):
            h.append({"Dir": os.path.join(cwd, sub) if sub else cwd, "Source": "process CWD", "Rank": 3})

    for an in ("-Dfabric.addMods", "-Dloader.addMods"):
        v = get_arg_value(cmd, an)
        if not v:
            continue
        for part in v.split(os.pathsep):
            pp = part.strip().strip('"').rstrip("\\/")
            if not pp or not os.path.isabs(pp):
                continue
            if pp.lower().endswith(".jar"):
                pp = os.path.dirname(pp)
            if os.path.basename(pp).lower() == "mods":
                pp = os.path.dirname(pp)
            h.append({"Dir": pp, "Source": an, "Rank": 2})

    home = os.path.expanduser("~")
    known_globs = [
        f"{home}/.lunarclient/profiles/*/*",
        f"{home}/.lunarclient/offline/*",
        f"{home}/.lunarclient/*",
        f"{home}/Library/Application Support/lunarclient/*",
        f"{home}/.minecraft",
        f"{home}/Library/Application Support/minecraft",
        f"{home}/.config/ModrinthApp/profiles/*",
        f"{home}/.local/share/ModrinthApp/profiles/*",
        f"{home}/.var/app/com.modrinth.ModrinthApp/data/ModrinthApp/profiles/*",
        f"{home}/Library/Application Support/ModrinthApp/profiles/*",
        f"{home}/.local/share/PrismLauncher/instances/*/minecraft",
        f"{home}/.local/share/PrismLauncher/instances/*/.minecraft",
        f"{home}/.var/app/org.prismlauncher.PrismLauncher/data/PrismLauncher/instances/*/minecraft",
        f"{home}/.var/app/org.prismlauncher.PrismLauncher/data/PrismLauncher/instances/*/.minecraft",
        f"{home}/Library/Application Support/PrismLauncher/instances/*/minecraft",
        f"{home}/Library/Application Support/PrismLauncher/instances/*/.minecraft",
        f"{home}/.local/share/multimc/instances/*/.minecraft",
        f"{home}/Library/Application Support/MultiMC/instances/*/.minecraft",
        f"{home}/curseforge/minecraft/Instances/*",
        f"{home}/.local/share/gdlauncher_next/instances/*",
        f"{home}/.tlauncher/*",
        f"{home}/.dawn*",
    ]
    for g in known_globs:
        for d in glob.glob(g):
            if os.path.isdir(d):
                h.append({"Dir": d, "Source": "known launcher folder", "Rank": 4})
    return h


def get_full_dirs(d: str, bases: List[str]) -> List[str]:
    out: List[str] = []
    if os.path.isabs(d):
        out.append(os.path.abspath(d).rstrip("/"))
    else:
        for b in bases:
            out.append(os.path.abspath(os.path.join(b, d)).rstrip("/"))
    return list(dict.fromkeys(out))


def get_instance_evidence(game_dir: str, start: Optional[datetime.datetime], open_files: Set[str]) -> Dict[str, Any]:
    r = {"LogFresh": False, "JarCount": 0, "Locked": 0}
    try:
        log = os.path.join(game_dir, "logs", "latest.log")
        if start and os.path.isfile(log):
            mtime = datetime.datetime.fromtimestamp(os.path.getmtime(log))
            r["LogFresh"] = mtime >= (start - datetime.timedelta(minutes=1))
        mods_dir = os.path.join(game_dir, "mods")
        if os.path.isdir(mods_dir):
            jars = [
                os.path.join(mods_dir, f) for f in os.listdir(mods_dir)
                if os.path.isfile(os.path.join(mods_dir, f)) and test_jar_candidate(f)
            ]
            r["JarCount"] = len(jars)
            for j in jars[:60]:
                if os.path.realpath(j) in open_files or j in open_files:
                    r["Locked"] = 1
                    break
    except Exception:
        pass
    return r


def resolve_mods_folder() -> Optional[str]:
    procs = get_java_processes()
    cands: List[Dict[str, Any]] = []
    unreadable = 0
    seen_mc = 0

    if not procs:
        write_host("  No java process running.", "DarkYellow")
        return None

    for p in procs:
        pid = p["Pid"]
        raw_cmd = get_process_cmdline(pid, p.get("CommandLine"))
        cwd = get_process_cwd(pid)

        if raw_cmd:
            cmd = expand_arg_files(raw_cmd)
            if not MC_MARKERS_RE.search(cmd):
                continue
        else:
            cmd = ""
            if not cwd:
                unreadable += 1
                continue
        if cmd:
            seen_mc += 1
        added = False

        open_list, _ = get_process_open_files(pid)
        open_set = set(open_list) | {os.path.realpath(x) for x in open_list}

        bases = get_natives_bases(cmd) if cmd else []
        hints = sorted(get_game_dir_hints(cmd, bases, cwd), key=lambda x: x["Rank"])

        for h in hints:
            dirs = [d for d in get_full_dirs(h["Dir"], bases) if os.path.isdir(os.path.join(d, "mods"))]
            if len(dirs) != 1:
                continue
            gd = dirs[0]
            ev = get_instance_evidence(gd, p.get("CreationDate"), open_set)
            derived = (h["Rank"] >= 3) or (not os.path.isabs(h["Dir"]))
            if h["Rank"] >= 4:
                if ev["Locked"] == 0:
                    continue
            elif derived and not (ev["LogFresh"] or ev["Locked"] > 0):
                continue

            cands.append({
                "Pid": pid,
                "Start": p.get("CreationDate") or datetime.datetime.min,
                "GameDir": gd,
                "ModsDir": os.path.join(gd, "mods"),
                "Version": get_arg_value(cmd, "--version") if cmd else None,
                "Source": h["Source"],
                "LogFresh": ev["LogFresh"],
                "Locked": ev["Locked"],
            })
            added = True
            break
        if not cmd and not added:
            unreadable += 1

    if not cands:
        if unreadable > 0:
            write_host("  CommandLine not readable — try running with sudo.", "DarkYellow")
        elif seen_mc > 0:
            write_host("  Minecraft is running but its game folder could not be confirmed, so nothing was guessed.", "DarkYellow")
        else:
            write_host("  No Minecraft instance with a valid mods folder found.", "DarkYellow")
        return None

    if unreadable > 0:
        write_host(f"  {unreadable} Java process(es) could not be read — run with sudo to include them.", "DarkYellow")

    by_mods: Dict[str, Dict[str, Any]] = {}
    for c in sorted(cands, key=lambda x: x["Start"], reverse=True):
        if c["ModsDir"] not in by_mods:
            by_mods[c["ModsDir"]] = c
    unique = list(by_mods.values())

    if len(unique) == 1:
        u = unique[0]
        proof = (
            "latest.log active since launch" if u["LogFresh"]
            else "mod jars in use by the process" if u["Locked"]
            else f"from {u['Source']}"
        )
        write_host(f"  Auto-detected from PID {u['Pid']} ({proof})", "Green")
        return u["ModsDir"]

    write_host("  Multiple Minecraft instances found:", "Yellow")
    for idx, u in enumerate(unique, 1):
        ver = f", version {u['Version']}" if u["Version"] else ""
        st = u["Start"].strftime("%Y-%m-%d %H:%M:%S") if u["Start"] != datetime.datetime.min else "?"
        write_host(f"    [{idx}] {u['ModsDir']}", "White", no_newline=True)
        write_host(f"  (PID {u['Pid']}, started {st}{ver})", "DarkGray")
    sel = input(f"  Select [1-{len(unique)}] (Enter = most recent): ").strip()
    if sel.isdigit() and 1 <= int(sel) <= len(unique):
        return unique[int(sel) - 1]["ModsDir"]
    return unique[0]["ModsDir"]


# ===========================================================================
# Scan-scope helpers (fork features)
# ===========================================================================
class ScanState:
    def __init__(self, archive_temp: Optional[str] = None):
        self.archive_temp: Optional[str] = archive_temp
        self.jar_origin: Dict[str, str] = {}
        self.hash_primary: Dict[str, str] = {}
        self.path_dupes: Dict[str, List[str]] = {}
        self.duplicate_jars: Set[str] = set()
        self.duplicate_count: int = 0
        self.jar_seen: Set[str] = set()
        self.jar_files: List[Dict[str, str]] = []
        self.scan_mode: str = "custom"
        self.thread_count: int = 4

    def get_full_display(self, path: Optional[str], name: str) -> str:
        if path and path in self.jar_origin:
            return f"{self.jar_origin[path]} → {name}"
        if path:
            return path
        return name

    def get_extra_paths(self, path: Optional[str]) -> List[str]:
        if not path:
            return []
        return self.path_dupes.get(path, [])

    def get_full_display_for_path(self, path: str) -> str:
        if not path:
            return ""
        return self.get_full_display(path, os.path.basename(path))

    def add_jar_file(self, path: str, origin: Optional[str] = None) -> None:
        if not os.path.isfile(path):
            return
        fname = os.path.basename(path)
        if not test_jar_candidate(fname):
            return
        if test_skip_jar_path(path):
            return
        try:
            full = os.path.realpath(path)
        except Exception:
            full = os.path.abspath(path)
        if full in self.jar_seen:
            return
        self.jar_seen.add(full)
        if origin:
            self.jar_origin[full] = origin
        self.jar_files.append({"FullName": full, "Name": os.path.basename(full)})


def norm_path(p: Optional[str]) -> str:
    if not p or not p.strip():
        return ""
    try:
        return os.path.abspath(p).rstrip("/") or "/"
    except Exception:
        return p.rstrip("/") or "/"


def test_is_system_dir(path: str) -> bool:
    if not path or not path.strip():
        return False
    p = norm_path(path)
    home = norm_path(os.path.expanduser("~"))
    if p == home or p == "/":
        return True
    roots = (
        "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/usr/local", "/usr/lib",
        "/lib", "/lib64", "/lib32", "/etc", "/var", "/opt", "/boot", "/run",
        "/proc", "/sys", "/dev", "/snap", "/nix", "/System", "/Library",
        "/Applications", "/private",
    )
    for r in roots:
        if p == r or p.startswith(r + "/"):
            return True
    return False


def get_default_minecraft_mods() -> str:
    home = os.path.expanduser("~")
    if IS_MACOS:
        return os.path.join(home, "Library", "Application Support", "minecraft", "mods")
    return os.path.join(home, ".minecraft", "mods")


def get_default_custom_path() -> str:
    cwd = os.getcwd()
    if cwd and not test_is_system_dir(cwd):
        return cwd
    return get_default_minecraft_mods()


_SKIP_JAR_PATTERNS = (
    "minecraft*.jar*", "forge-*.jar*", "neoforge-*.jar*", "fabric-loader*.jar*", "quilt-loader*.jar*",
    "authlib*.jar*", "brigadier*.jar*", "datafixerupper*.jar*", "log4j*.jar*", "netty*.jar*", "guava*.jar*",
    "gson*.jar*", "asm-*.jar*", "jopt-simple*.jar*", "commons-*.jar*", "slf4j*.jar*", "lwjgl*.jar*",
    "jna*.jar*", "joml*.jar*", "oshi*.jar*", "text2speech*.jar*",
    "gradle-wrapper*.jar*", "remapped.*.jar*", "remapped-*.jar*",
)
_SKIP_PATH_RE1 = re.compile(r"(^|[/\\])\.fabric[/\\](processedmods|remappedjars)([/\\]|$)", re.IGNORECASE)
_SKIP_PATH_RE2 = re.compile(
    r"[/\\](libraries|versions|runtime|jre|jdk|\.gradle|\.m2|loom-cache|"
    r"crash_assistant|\.connector|modpack_auto_backup|remapped_mods|remappedjars|"
    r"\.jdks|\.sdkman|\.android|\.coursier|\.ivy2|\.sbt|\.p2|"
    r"jetbrains|androidstudio)[/\\]|"
    r"[/\\](trash[/\\]info|\.tlauncher[/\\]starter[/\\](dependencies|cache)|zed[/\\]extensions[/\\]work)[/\\]",
    re.IGNORECASE,
)


CUSTOM_VISUALS_PATH_RE = re.compile(
    r"(pulse[\s._-]?visuals?|fly[\s._-]?visuals?|fly[\s._-]?launcher|nova[\s._-]?visuals?|"
    r"topka[\s._-]?visuals?|soup[\s._-]?visuals?|enough[\s._-]?visuals?)",
    re.IGNORECASE,
)


def test_skip_jar_path(path: str) -> bool:
    if CUSTOM_VISUALS_PATH_RE.search(path):
        return False
    if _SKIP_PATH_RE1.search(path) or _SKIP_PATH_RE2.search(path):
        return True
    name = os.path.basename(path).lower()
    for pat in _SKIP_JAR_PATTERNS:
        if fnmatch.fnmatch(name, pat):
            return True
    return False


def test_skip_archive_entry(entry: str) -> bool:
    e = entry.replace("\\", "/").lower()
    if re.search(r"(^|/)(libraries|versions|runtime|jre|jdk|loom-cache|crash_assistant|\.connector|modpack_auto_backup|remapped_mods|remappedjars)(/|$)", e):
        return True
    if re.search(r"(^|/)\.fabric/(processedmods|remappedjars)(/|$)", e):
        return True
    return False


def collect_mods_dir_jars(state: ScanState, directory: str, recurse: bool = False) -> None:
    if not os.path.isdir(directory):
        return
    if recurse:
        for root, dirs, files in os.walk(directory, followlinks=False):
            in_visuals_dir = bool(CUSTOM_VISUALS_PATH_RE.search(root))
            dirs[:] = [
                d for d in dirs
                if (d.lower() not in SKIP_DIR_NAMES_LOWER or in_visuals_dir)
                and not os.path.islink(os.path.join(root, d))
            ]
            for f in files:
                if test_jar_candidate(f):
                    state.add_jar_file(os.path.join(root, f))
    else:
        try:
            for f in os.listdir(directory):
                full = os.path.join(directory, f)
                if os.path.isfile(full) and test_jar_candidate(f):
                    state.add_jar_file(full)
        except Exception:
            pass


def get_launcher_mod_dirs() -> List[str]:
    dirs: List[str] = [get_default_minecraft_mods()]
    home = os.path.expanduser("~")
    bases = [
        os.path.join(home, ".local", "share", "PrismLauncher", "instances"),
        os.path.join(home, ".var", "app", "org.prismlauncher.PrismLauncher", "data", "PrismLauncher", "instances"),
        os.path.join(home, "Library", "Application Support", "PrismLauncher", "instances"),
    ]
    for base in bases:
        if not os.path.isdir(base):
            continue
        try:
            for inst in os.listdir(base):
                ip = os.path.join(base, inst)
                if os.path.isdir(ip):
                    dirs.append(os.path.join(ip, "minecraft", "mods"))
                    dirs.append(os.path.join(ip, ".minecraft", "mods"))
        except Exception:
            pass

    lunar_roots = [
        os.path.join(home, ".lunarclient"),
        os.path.join(home, "Library", "Application Support", "lunarclient"),
    ]
    for root in lunar_roots:
        if not os.path.isdir(root):
            continue
        for r, ds, _ in os.walk(root, followlinks=False):
            for d in ds:
                if d.lower() == "mods":
                    dirs.append(os.path.join(r, d))

    return list(dict.fromkeys(dirs))


def format_bytes(n: int) -> str:
    if n >= 1 << 30:
        return f"{n / (1 << 30):.2f} GB"
    if n >= 1 << 20:
        return f"{n / (1 << 20):.2f} MB"
    if n >= 1 << 10:
        return f"{n / (1 << 10):.2f} KB"
    return f"{n} B"


def estimate_archive_jars(archive: str) -> Tuple[int, int]:
    """Return (jar_count, estimated_uncompressed_bytes) without creating any temp directory."""
    count = 0
    total_bytes = 0
    fname = os.path.basename(archive).lower()
    ext = os.path.splitext(fname)[1]

    if ext in (".zip", ".mcpack"):
        try:
            with zipfile.ZipFile(archive, "r") as z:
                for info in z.infolist():
                    if info.is_dir() or not test_jar_candidate(info.filename):
                        continue
                    if test_skip_archive_entry(info.filename):
                        continue
                    if not os.path.basename(info.filename):
                        continue
                    count += 1
                    total_bytes += info.file_size or 0
        except Exception:
            pass
    elif fname.endswith(".tar.gz") or fname.endswith(".tgz") or ext == ".tar":
        try:
            with tarfile.open(archive, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile() or not test_jar_candidate(member.name):
                        continue
                    if test_skip_archive_entry(member.name):
                        continue
                    if not os.path.basename(member.name):
                        continue
                    count += 1
                    total_bytes += member.size or 0
        except Exception:
            pass
    elif ext in (".rar", ".7z"):
        seven = shutil.which("7z") or shutil.which("7za")
        if seven:
            try:
                out = subprocess.check_output(
                    [seven, "l", "-slt", archive], stderr=subprocess.DEVNULL, text=True
                )
                cur_path: Optional[str] = None
                cur_size = 0
                for line in out.splitlines():
                    if line.startswith("Path = "):
                        if cur_path and test_jar_candidate(cur_path) and not test_skip_archive_entry(cur_path):
                            count += 1
                            total_bytes += cur_size
                        cur_path = line[7:].strip()
                        cur_size = 0
                    elif line.startswith("Size = "):
                        val = line[7:].strip()
                        if val.isdigit():
                            cur_size = int(val)
                if cur_path and test_jar_candidate(cur_path) and not test_skip_archive_entry(cur_path):
                    count += 1
                    total_bytes += cur_size
            except Exception:
                pass
        elif ext == ".rar":
            unrar = shutil.which("unrar")
            bsdtar = shutil.which("bsdtar")
            lsar = shutil.which("lsar")
            if unrar:
                try:
                    out = subprocess.check_output(
                        [unrar, "lb", archive], stderr=subprocess.DEVNULL, text=True
                    )
                    for line in out.splitlines():
                        ep = line.strip()
                        if ep and test_jar_candidate(ep) and not test_skip_archive_entry(ep):
                            count += 1
                    if count > 0:
                        total_bytes = os.path.getsize(archive)
                except Exception:
                    pass
            elif bsdtar:
                try:
                    out = subprocess.check_output(
                        [bsdtar, "-tvf", archive], stderr=subprocess.DEVNULL, text=True
                    )
                    for line in out.splitlines():
                        parts = line.strip().split()
                        if len(parts) < 2:
                            continue
                        ep = parts[-1]
                        if not test_jar_candidate(ep) or test_skip_archive_entry(ep):
                            continue
                        count += 1
                        for tok in parts:
                            if tok.isdigit() and int(tok) > 0:
                                total_bytes += int(tok)
                                break
                except Exception:
                    pass
            elif lsar:
                try:
                    out = subprocess.check_output(
                        [lsar, archive], stderr=subprocess.DEVNULL, text=True
                    )
                    for line in out.splitlines():
                        ep = line.strip()
                        if ep and test_jar_candidate(ep) and not test_skip_archive_entry(ep):
                            count += 1
                    if count > 0:
                        total_bytes = os.path.getsize(archive)
                except Exception:
                    pass
    return count, total_bytes


def expand_archive_jars(state: ScanState, archive: str, index: int) -> None:
    if not state.archive_temp:
        return
    dest = os.path.join(state.archive_temp, f"a{index}")
    dest_created = False
    fname = os.path.basename(archive).lower()
    ext = os.path.splitext(fname)[1]

    if ext in (".zip", ".mcpack"):
        try:
            with zipfile.ZipFile(archive, "r") as z:
                for info in z.infolist():
                    if info.is_dir() or not test_jar_candidate(info.filename):
                        continue
                    if test_skip_archive_entry(info.filename):
                        continue
                    base = os.path.basename(info.filename)
                    if not base:
                        continue
                    if not dest_created:
                        os.makedirs(dest, exist_ok=True)
                        dest_created = True
                    try:
                        with z.open(info, "r") as src, open(os.path.join(dest, base), "wb") as dst:
                            shutil.copyfileobj(src, dst)
                    except Exception:
                        pass
        except Exception:
            pass
    elif fname.endswith(".tar.gz") or fname.endswith(".tgz") or ext == ".tar":
        try:
            with tarfile.open(archive, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile() or not test_jar_candidate(member.name):
                        continue
                    if test_skip_archive_entry(member.name):
                        continue
                    base = os.path.basename(member.name)
                    if not base:
                        continue
                    if not dest_created:
                        os.makedirs(dest, exist_ok=True)
                        dest_created = True
                    try:
                        src = tf.extractfile(member)
                        if src is not None:
                            with src, open(os.path.join(dest, base), "wb") as dst:
                                shutil.copyfileobj(src, dst)
                    except Exception:
                        pass
        except Exception:
            pass
    elif ext in (".rar", ".7z"):
        seven = shutil.which("7z") or shutil.which("7za")
        if seven:
            os.makedirs(dest, exist_ok=True)
            dest_created = True
            subprocess.run(
                [seven, "x", "-y", f"-o{dest}", archive, "*.jar", "*.jar.*"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
        elif ext == ".rar":
            unrar = shutil.which("unrar")
            bsdtar = shutil.which("bsdtar")
            unar = shutil.which("unar")
            if unrar:
                os.makedirs(dest, exist_ok=True)
                dest_created = True
                subprocess.run(
                    [unrar, "x", "-o+", "-inul", archive, "*.jar", "*.jar.*", dest + os.sep],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
            elif bsdtar:
                os.makedirs(dest, exist_ok=True)
                dest_created = True
                subprocess.run(
                    [bsdtar, "-xf", archive, "-C", dest, "*.jar", "*.jar.*"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
            elif unar:
                os.makedirs(dest, exist_ok=True)
                dest_created = True
                subprocess.run(
                    [unar, "-q", "-o", dest, archive],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )

    if dest_created:
        found_any = False
        for root, _, files in os.walk(dest):
            for f in files:
                if test_jar_candidate(f):
                    found_any = True
                    state.add_jar_file(os.path.join(root, f), origin=archive)
        if not found_any:
            shutil.rmtree(dest, ignore_errors=True)


def add_system_jars(state: ScanState) -> None:
    archives: List[str] = []
    system_paths = {"/System", "/private", "/Applications", "/cores", "/tmp"}
    roots = ["/"]

    for root in roots:
        write_host(f"   searching: {root}", "Gray")
        for cur, dirs, files in os.walk(root, followlinks=False):
            in_visuals_dir = bool(CUSTOM_VISUALS_PATH_RE.search(cur))
            dirs[:] = [
                d for d in dirs
                if (d.lower() not in SKIP_DIR_NAMES_LOWER or in_visuals_dir)
                and os.path.join(cur, d) not in system_paths
                and (not state.archive_temp or os.path.join(cur, d) != state.archive_temp)
                and not os.path.islink(os.path.join(cur, d))
            ]
            for f in files:
                full = os.path.join(cur, f)
                low = f.lower()
                ext = os.path.splitext(low)[1]
                if test_jar_candidate(low):
                    state.add_jar_file(full)
                elif ext in (".zip", ".mcpack", ".rar", ".7z", ".tar", ".tgz") or low.endswith(".tar.gz"):
                    archives.append(full)

    if not archives:
        write_host("   archives found: 0", "Gray")
        return

    write_host(f"   checking {len(archives)} archive(s) for embedded jars...", "Gray")
    with_jars: List[str] = []
    total_archive_jars = 0
    total_est_bytes = 0
    for archive in archives:
        cnt, est_b = estimate_archive_jars(archive)
        if cnt > 0:
            with_jars.append(archive)
            total_archive_jars += cnt
            total_est_bytes += est_b

    if not with_jars:
        write_host(f"   archives with jars: 0/{len(archives)} (no temp space needed)", "Gray")
        return

    write_host(
        f"   archives with jars: {len(with_jars)}/{len(archives)} "
        f"({total_archive_jars} jar(s), estimated temp space: {format_bytes(total_est_bytes)})",
        "Cyan",
    )
    try:
        free_bytes = shutil.disk_usage(tempfile.gettempdir()).free
        if free_bytes < total_est_bytes:
            write_host(
                f"   ⚠️  Low space in {tempfile.gettempdir()}: {format_bytes(free_bytes)} free",
                "Yellow",
            )
    except Exception:
        pass

    state.archive_temp = tempfile.mkdtemp(prefix="meowmodanalyzer-archives-")
    for idx, archive in enumerate(with_jars, 1):
        expand_archive_jars(state, archive, idx)


# ===========================================================================
# Hashing, HTTP, Modrinth & Megabase
# ===========================================================================
def get_file_hash(path: str, algo: str = "sha1") -> Optional[str]:
    try:
        h = hashlib.new(algo)
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest().lower()
    except Exception:
        return None


def get_file_hashes(path: str) -> Optional[Dict[str, Any]]:
    """Compute SHA-1, SHA-512, and exact byte size in a single file read pass."""
    try:
        h1 = hashlib.sha1()
        h512 = hashlib.sha512()
        total = 0
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                h1.update(chunk)
                h512.update(chunk)
        return {
            "sha1": h1.hexdigest().lower(),
            "sha512": h512.hexdigest().lower(),
            "size": total,
        }
    except Exception:
        return None


def _http_json(url: str, method: str = "GET", body: Optional[bytes] = None,
               headers: Optional[Dict[str, str]] = None, timeout: int = 20) -> Any:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _expand_members(node: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if isinstance(node, list):
        for e in node:
            out.extend(_expand_members(e))
    elif isinstance(node, dict) and "team_id" in node:
        out.append(node)
    return out


def get_modrinth_bulk(hashes: List[str]) -> Dict[str, Dict[str, Any]]:
    result: Dict[str, Dict[str, Any]] = {}
    unique_hashes = list(dict.fromkeys(h for h in hashes if h))
    if not unique_hashes:
        return result
    headers = {"User-Agent": "MeowModAnalyzer/3.0", "Content-Type": "application/json"}

    try:
        payload = json.dumps({"hashes": unique_hashes, "algorithm": "sha1"}).encode("utf-8")
        versions = _http_json("https://api.modrinth.com/v2/version_files", method="POST", body=payload, headers=headers, timeout=30)
    except Exception:
        write_host("   ⚠️  Modrinth unreachable — no database info, every jar is scanned in full", "DarkYellow")
        return result

    if not isinstance(versions, dict):
        return result

    hash_to_ver: Dict[str, Dict[str, Any]] = {}
    for k, v in versions.items():
        if isinstance(v, dict) and v.get("project_id"):
            hash_to_ver[k.lower()] = v
    if not hash_to_ver:
        return result

    project_ids = list(dict.fromkeys(v["project_id"] for v in hash_to_ver.values()))
    projects: Dict[str, Dict[str, Any]] = {}
    for i in range(0, len(project_ids), 100):
        chunk = project_ids[i:i + 100]
        ids_q = urllib.parse.quote(json.dumps(chunk))
        try:
            resp = _http_json(
                f"https://api.modrinth.com/v2/projects?ids={ids_q}",
                headers={"User-Agent": "MeowModAnalyzer/3.0"}, timeout=30
            )
            if isinstance(resp, list):
                for pr in resp:
                    if isinstance(pr, dict) and pr.get("id"):
                        projects[pr["id"]] = pr
        except Exception:
            pass

    team_text: Dict[str, str] = {}
    try:
        team_ids = list(dict.fromkeys(pr["team"] for pr in projects.values() if pr.get("team")))
        for i in range(0, len(team_ids), 50):
            chunk = team_ids[i:i + 50]
            ids_q = urllib.parse.quote(json.dumps(chunk))
            resp = _http_json(
                f"https://api.modrinth.com/v2/teams?ids={ids_q}",
                headers={"User-Agent": "MeowModAnalyzer/3.0"}, timeout=20
            )
            members = _expand_members(resp)
            by_team: Dict[str, List[Dict[str, Any]]] = {}
            for m in members:
                by_team.setdefault(m["team_id"], []).append(m)
            for tid, grp in by_team.items():
                owner = next((m for m in grp if m.get("role") == "Owner"), grp[0])
                uname = (owner.get("user") or {}).get("username") or ""
                if uname:
                    if len(grp) > 1:
                        uname += f" (+{len(grp) - 1})"
                    team_text[tid] = uname
    except Exception:
        pass

    for h, ver in hash_to_ver.items():
        pid2 = ver["project_id"]
        pr = projects.get(pid2)
        if not pr:
            continue
        sha512s = [
            f["hashes"]["sha512"].lower()
            for f in (ver.get("files") or [])
            if isinstance(f, dict) and isinstance(f.get("hashes"), dict) and f["hashes"].get("sha512")
        ]
        authors = team_text.get(str(pr.get("team") or ""))
        info = {
            "Source": "Modrinth",
            "Downloads": pr.get("downloads"),
            "Followers": pr.get("followers"),
            "Published": pr.get("published"),
            "Updated": pr.get("updated"),
            "Version": ver.get("version_number"),
            "VersionDate": ver.get("date_published"),
            "Authors": authors,
            "Url": f"https://modrinth.com/project/{pr.get('slug')}",
        }
        result[h] = {
            "Id": pr.get("id"),
            "Name": pr.get("title"),
            "Slug": pr.get("slug"),
            "Downloads": pr.get("downloads"),
            "Sha512": sha512s,
            "Info": info,
        }
    return result


def get_modrinth_user_project_ids(user: str) -> Set[str]:
    ids: Set[str] = set()
    try:
        resp = _http_json(
            f"https://api.modrinth.com/v2/user/{user}/projects",
            headers={"User-Agent": "MeowModAnalyzer/2.0"}, timeout=20
        )
        if isinstance(resp, list):
            for pr in resp:
                if isinstance(pr, dict) and pr.get("id"):
                    ids.add(str(pr["id"]))
    except Exception:
        pass
    return ids


_MEGABASE_DISABLED: bool = False
_MEGABASE_SKIP_REASON: str = ""
_MEGABASE_FAIL_THRESHOLD: int = 3


def _megabase_classify_error(exc: Exception) -> Tuple[bool, str]:
    """Return (counts_as_outage, short_reason) for a Megabase lookup exception."""
    if isinstance(exc, urllib.error.HTTPError):
        code = exc.code
        if code == 404:
            return False, ""
        if code == 403:
            return True, "HTTP 403 blocked"
        if code == 429:
            return True, "HTTP 429 rate limited"
        if code == 451:
            return True, "HTTP 451 blocked"
        if code == 408:
            return True, "HTTP 408 timed out"
        if code in (401, 407):
            return True, f"HTTP {code} blocked"
        if code >= 500:
            return True, f"HTTP {code} server error"
        return False, ""
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True, "timed out"
    if isinstance(exc, ssl.SSLError):
        return True, "TLS/SSL error"
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, (TimeoutError, socket.timeout)) or "timed out" in str(reason).lower():
            return True, "timed out"
        if isinstance(reason, ssl.SSLError):
            return True, "TLS/SSL error"
        if isinstance(reason, socket.gaierror):
            return True, "DNS lookup failed"
        return True, "connection failed"
    if isinstance(exc, (json.JSONDecodeError, ValueError)):
        return True, "invalid/non-JSON response"
    if isinstance(exc, OSError):
        if "timed out" in str(exc).lower():
            return True, "timed out"
        return True, "network error"
    return True, type(exc).__name__


def _megabase_lookup_one(item: Dict[str, str]) -> Tuple[str, Optional[Dict[str, Any]], str]:
    """Return (status, data, reason) where status is 'ok', 'fail', or 'ignored'."""
    try:
        r = _http_json(
            f"https://megabase.vercel.app/api/query?hash={item['Hash']}",
            headers={"User-Agent": "MeowModAnalyzer/3.0"}, timeout=10
        )
        if not isinstance(r, dict):
            return "fail", None, "invalid/non-JSON response"
        if not r.get("error"):
            return "ok", r.get("data"), ""
        return "ok", None, ""
    except Exception as exc:
        is_outage, reason = _megabase_classify_error(exc)
        if is_outage:
            return "fail", None, reason
        return "ok", None, ""


def run_megabase_parallel(items: List[Dict[str, str]], threads: int) -> List[Optional[Dict[str, Any]]]:
    global _MEGABASE_DISABLED, _MEGABASE_SKIP_REASON
    n = len(items)
    if n == 0:
        return []
    results: List[Optional[Dict[str, Any]]] = [None] * n

    if _MEGABASE_DISABLED:
        why = f" ({_MEGABASE_SKIP_REASON})" if _MEGABASE_SKIP_REASON else ""
        write_host(f"   ⏭️  Skipping Megabase lookup{why}", "DarkYellow")
        return results

    max_workers = max(1, min(64, threads))
    consecutive_failures = 0
    tripped = False
    skip_reason = ""
    skipped = 0

    if max_workers <= 1 or n <= 1:
        for i, it in enumerate(items):
            sp = SPINNER_FRAMES[i % len(SPINNER_FRAMES)]
            name = os.path.basename(it["Path"])
            write_status_line(f"[{sp}] Megabase lookup: {i + 1}/{n} {name}", "Yellow")
            status, data, reason = _megabase_lookup_one(it)
            if status == "ok":
                results[i] = data
                consecutive_failures = 0
            else:
                consecutive_failures += 1
                skip_reason = reason or skip_reason or "unreachable"
                if consecutive_failures >= _MEGABASE_FAIL_THRESHOLD:
                    tripped = True
                    skipped = n - (i + 1)
                    break
        clear_status_line()
        if tripped:
            _MEGABASE_DISABLED = True
            _MEGABASE_SKIP_REASON = skip_reason
            if skipped > 0:
                write_host(f"   ⏭️  Megabase unavailable ({skip_reason}) — skipped {skipped} remaining lookup(s)", "DarkYellow")
            else:
                write_host(f"   ⏭️  Megabase unavailable ({skip_reason}) — disabled for remaining passes", "DarkYellow")
        return results

    done_count = 0
    cur_item = ""
    lock = threading.Lock()
    abort_event = threading.Event()
    next_idx = 0

    def _task(idx: int, it: Dict[str, str]) -> Tuple[int, str, Optional[Dict[str, Any]], str]:
        nonlocal cur_item
        if abort_event.is_set():
            return idx, "aborted", None, ""
        with lock:
            cur_item = os.path.basename(it["Path"])
        status, data, reason = _megabase_lookup_one(it)
        return idx, status, data, reason

    ex = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)
    pending: Set[concurrent.futures.Future] = set()
    try:
        while next_idx < n and len(pending) < max_workers:
            pending.add(ex.submit(_task, next_idx, items[next_idx]))
            next_idx += 1

        tick = 0
        while pending:
            done_now, pending = concurrent.futures.wait(pending, timeout=0.06)
            for f in done_now:
                try:
                    idx, status, val, reason = f.result()
                    if status == "ok":
                        results[idx] = val
                        consecutive_failures = 0
                    elif status == "fail":
                        consecutive_failures += 1
                        skip_reason = reason or skip_reason or "unreachable"
                        if consecutive_failures >= _MEGABASE_FAIL_THRESHOLD and not tripped:
                            tripped = True
                            abort_event.set()
                except Exception:
                    pass
                done_count += 1

            if tripped:
                skipped = n - next_idx
                for f in list(pending):
                    if f.cancel():
                        pending.discard(f)
                        skipped += 1
                break

            while next_idx < n and len(pending) < max_workers and not tripped:
                pending.add(ex.submit(_task, next_idx, items[next_idx]))
                next_idx += 1

            sp = SPINNER_FRAMES[tick % len(SPINNER_FRAMES)]
            with lock:
                suf = f"  {cur_item}" if cur_item else ""
            write_status_line(f"[{sp}] Megabase lookup: {done_count}/{n}{suf}", "Yellow")
            tick += 1
    finally:
        if tripped:
            if sys.version_info >= (3, 9):
                ex.shutdown(wait=False, cancel_futures=True)
            else:
                ex.shutdown(wait=False)
        else:
            ex.shutdown(wait=True)

    clear_status_line()
    if tripped:
        _MEGABASE_DISABLED = True
        _MEGABASE_SKIP_REASON = skip_reason
        if skipped > 0:
            write_host(f"   ⏭️  Megabase unavailable ({skip_reason}) — skipped {skipped} remaining lookup(s)", "DarkYellow")
        else:
            write_host(f"   ⏭️  Megabase unavailable ({skip_reason}) — disabled for remaining passes", "DarkYellow")
    return results


def invoke_scan_parallel(items: List[Dict[str, Any]], threads: int, label: str = "Scanning (parallel)") -> List[Dict[str, Any]]:
    n = len(items)
    if n == 0:
        return []

    # Sort biggest files first for better load balancing
    order = []
    for i, it in enumerate(items):
        try:
            sz = os.path.getsize(it["Path"])
        except Exception:
            sz = 0
        order.append((i, sz))
    order.sort(key=lambda x: x[1], reverse=True)

    results: List[Dict[str, Any]] = [{"Name": it["Name"], "Failed": True, "Error": "no result returned"} for it in items]
    max_workers = max(1, min(64, threads))

    if max_workers <= 1 or n <= 1:
        for k, (orig_idx, _) in enumerate(order):
            it = items[orig_idx]
            sp = SPINNER_FRAMES[k % len(SPINNER_FRAMES)]
            bname = os.path.basename(it["Name"])
            write_status_line(f"[{sp}] {label}: {k + 1}/{n} {bname}", "Yellow")
            results[orig_idx] = invoke_full_scan_worker(it)
        clear_status_line()
        return results

    start_ts = time.monotonic()
    done_count = 0
    tick = 0
    is_tty = sys.stdout.isatty()
    cols, rows = _term_size()
    display_workers = min(max_workers, max(1, rows - 4))
    drawn_lines = 0

    # Slot-based dispatch so we always know the exact file each worker is scanning in real time
    slots: List[Optional[Tuple[concurrent.futures.Future, int, str]]] = [None] * max_workers
    fut_to_slot: Dict[concurrent.futures.Future, int] = {}
    queue_pos = 0

    def _render_dashboard() -> None:
        nonlocal drawn_lines, cols, rows
        cols, rows = _term_size()
        active_cnt = sum(1 for s in slots if s is not None)
        sp = SPINNER_FRAMES[tick % len(SPINNER_FRAMES)]
        header = _trunc_line(f"[{sp}] {label}: {done_count}/{n} ({active_cnt} active)", cols - 2)
        if not is_tty:
            write_status_line(header, "Yellow")
            return
        lines_out: List[str] = [f"{COLORS['Yellow']}{header}{C_RESET}"]
        shown = min(display_workers, max_workers)
        for w in range(shown):
            s = slots[w]
            if s is not None:
                txt = _trunc_line(f"  T{w + 1}: {s[2]}", cols - 2)
                lines_out.append(f"{COLORS['DarkGray']}  T{w + 1}:{C_RESET} {COLORS['Gray']}{txt[len(f'  T{w + 1}: '):]}{C_RESET}")
            else:
                lines_out.append(f"{COLORS['DarkGray']}  T{w + 1}: idle{C_RESET}")
        if max_workers > shown:
            extra_active = sum(1 for w in range(shown, max_workers) if slots[w] is not None)
            lines_out.append(f"{COLORS['DarkGray']}  ... +{max_workers - shown} more workers ({extra_active} active){C_RESET}")

        if drawn_lines > 0:
            sys.stdout.write(f"\033[{drawn_lines}A")
        for ln in lines_out:
            sys.stdout.write(f"\r{ln}\033[K\n")
        sys.stdout.flush()
        drawn_lines = len(lines_out)

    def _clear_dashboard() -> None:
        nonlocal drawn_lines
        if is_tty and drawn_lines > 0:
            sys.stdout.write(f"\033[{drawn_lines}A")
            for _ in range(drawn_lines):
                sys.stdout.write("\r\033[K\n")
            sys.stdout.write(f"\033[{drawn_lines}A")
            sys.stdout.flush()
            drawn_lines = 0
        else:
            clear_status_line()

    if is_tty:
        sys.stdout.write("\033[?25l")
        sys.stdout.flush()
    try:
        with concurrent.futures.ProcessPoolExecutor(max_workers=max_workers) as ex:
            def _fill_slots() -> None:
                nonlocal queue_pos
                for w in range(max_workers):
                    if slots[w] is None and queue_pos < n:
                        orig_idx, _ = order[queue_pos]
                        queue_pos += 1
                        it = items[orig_idx]
                        fut = ex.submit(invoke_full_scan_worker, it)
                        slots[w] = (fut, orig_idx, os.path.basename(it["Name"]))
                        fut_to_slot[fut] = w

            _fill_slots()
            _render_dashboard()

            while fut_to_slot:
                done_now, _ = concurrent.futures.wait(list(fut_to_slot.keys()), timeout=0.06)
                for fut in done_now:
                    w = fut_to_slot.pop(fut)
                    entry = slots[w]
                    slots[w] = None
                    if entry is not None:
                        _, oi, _ = entry
                        try:
                            results[oi] = fut.result()
                        except Exception as exc:
                            results[oi] = {"Name": items[oi]["Name"], "Failed": True, "Error": str(exc)}
                        done_count += 1
                _fill_slots()
                tick += 1
                _render_dashboard()
                if time.monotonic() - start_ts > SCAN_TIMEOUT_SEC:
                    for fut, w in list(fut_to_slot.items()):
                        fut.cancel()
                        entry = slots[w]
                        if entry is not None:
                            _, oi, _ = entry
                            results[oi] = {
                                "Name": items[oi]["Name"],
                                "Failed": True,
                                "Error": f"analysis timed out after {SCAN_TIMEOUT_SEC} s (zip bomb or oversized jar?)",
                            }
                        slots[w] = None
                    fut_to_slot.clear()
                    # Also mark unstarted items as timed out
                    while queue_pos < n:
                        oi, _ = order[queue_pos]
                        queue_pos += 1
                        results[oi] = {
                            "Name": items[oi]["Name"],
                            "Failed": True,
                            "Error": f"analysis timed out after {SCAN_TIMEOUT_SEC} s (zip bomb or oversized jar?)",
                        }
                    break
    finally:
        _clear_dashboard()
        if is_tty:
            sys.stdout.write("\033[?25h")
            sys.stdout.flush()

    return results


# ===========================================================================
# Download Source Tracing (xattr + launcher metadata + browser history)
# ===========================================================================
SOURCE_SITES = {
    "mediafire.com": "MediaFire",
    "discord.com": "Discord",
    "discordapp.com": "Discord",
    "discordapp.net": "Discord",
    "discord.gg": "Discord",
    "dropbox.com": "Dropbox",
    "dropboxusercontent.com": "Dropbox",
    "drive.google.com": "Google Drive",
    "drive.usercontent.google.com": "Google Drive",
    "docs.google.com": "Google Drive",
    "mega.nz": "MEGA",
    "mega.co.nz": "MEGA",
    "mega.io": "MEGA",
    "github.com": "GitHub",
    "githubusercontent.com": "GitHub",
    "gitlab.com": "GitLab",
    "modrinth.com": "Modrinth",
    "curseforge.com": "CurseForge",
    "forgecdn.net": "CurseForge",
    "planetminecraft.com": "Planet Minecraft",
    "sourceforge.net": "SourceForge",
    "gofile.io": "GoFile",
    "pixeldrain.com": "Pixeldrain",
    "catbox.moe": "Catbox",
    "workupload.com": "Workupload",
    "sendspace.com": "Sendspace",
    "transfer.sh": "transfer.sh",
    "file.io": "file.io",
    "1drv.ms": "OneDrive",
    "onedrive.live.com": "OneDrive",
    "sharepoint.com": "OneDrive",
    "telegram.org": "Telegram",
    "telegram.me": "Telegram",
    "t.me": "Telegram",
    "telesco.pe": "Telegram",
    "youtube.com": "YouTube",
    "youtu.be": "YouTube",
    "vk.com": "VK",
    "reddit.com": "Reddit",
    "archive.org": "Internet Archive",
    "anydesk.com": "AnyDesk",
    "doomsdayclient.com": "DoomsdayClient",
    "prestigeclient.vip": "PrestigeClient",
    "198macros.com": "198Macros",
    "dqrkis.xyz": "Dqrkis",
    "baulooprac.xyz": "BauloopRac",
    "pulsevisuals.pro": "PulseVisuals",
    "flyvisuals.net": "FlyVisuals",
    "flylauncher.net": "FlyLauncher",
    "novavisuals.pro": "NovaVisuals",
}


def get_host_from_url(url: Optional[str]) -> Optional[str]:
    if not url or not url.strip():
        return None
    u = url.strip()
    try:
        parsed = urllib.parse.urlparse(u)
        if parsed.hostname:
            return re.sub(r"^www\.", "", parsed.hostname, flags=re.IGNORECASE)
    except Exception:
        pass
    m = re.match(r"^(?:[a-zA-Z][a-zA-Z0-9+.\-]*://)?(?:www\.)?([^/:?#\s]+\.[^/:?#\s]+)", u)
    return m.group(1) if m else None


def get_site_label(host_name: Optional[str]) -> Optional[str]:
    if not host_name or not host_name.strip():
        return None
    h = host_name.lower()
    for k, v in SOURCE_SITES.items():
        if h == k or h.endswith("." + k):
            return v
    return None


def get_download_info(path: str) -> Optional[Dict[str, Any]]:
    host_url: Optional[str] = None
    ref_url: Optional[str] = None
    method = "xattr"

    # Linux extended attributes (Chromium / Firefox / curl / browsers)
    if hasattr(os, "getxattr"):
        try:
            raw = os.getxattr(path, "user.xdg.origin.url")
            host_url = raw.decode("utf-8", errors="replace").strip("\r\n\x00 ")
        except Exception:
            pass
        try:
            raw = os.getxattr(path, "user.xdg.referrer.url")
            ref_url = raw.decode("utf-8", errors="replace").strip("\r\n\x00 ")
        except Exception:
            pass

    # macOS quarantine / WhereFroms plist
    if not host_url and IS_MACOS and shutil.which("xattr"):
        try:
            raw_hex = subprocess.check_output(
                ["xattr", "-px", "com.apple.metadata:kMDItemWhereFroms", path],
                stderr=subprocess.DEVNULL, text=True
            )
            data = bytes.fromhex("".join(raw_hex.split()))
            urls = plistlib.loads(data)
            if isinstance(urls, list):
                valid = [u for u in urls if isinstance(u, str) and u.strip()]
                if valid:
                    host_url = valid[0].strip()
                    method = "kMDItemWhereFroms"
                if len(valid) > 1:
                    ref_url = valid[1].strip()
        except Exception:
            pass

    if not host_url and not ref_url:
        return None

    host_name = get_host_from_url(host_url)
    ref_name = get_host_from_url(ref_url)
    label = get_site_label(host_name) or get_site_label(ref_name) or host_name or ref_name or "Unknown origin"

    via = None
    if ref_name and ref_name != host_name:
        ref_label = get_site_label(ref_name) or ref_name
        if ref_label != label:
            via = ref_label
    display = f"{label} (via {via})" if via else label

    return {
        "Display": display,
        "Label": label,
        "HostUrl": host_url,
        "ReferrerUrl": ref_url,
        "Method": method,
        "MoreUrls": [],
    }


def test_trusted_source(path: str) -> bool:
    info = get_download_info(path)
    if not info:
        return False
    for u in (info.get("HostUrl"), info.get("ReferrerUrl")):
        hn = get_host_from_url(u)
        if not hn:
            continue
        hn = hn.lower()
        for d in TRUSTED_SOURCE_DOMAINS:
            if hn == d or hn.endswith("." + d):
                return True
    return False


def new_source_info(urls: List[str], method: str) -> Dict[str, Any]:
    labels: List[str] = []
    clean = [u for u in urls if u]
    for u in clean:
        h = get_host_from_url(u)
        lbl = get_site_label(h) or h
        if lbl and lbl not in labels:
            labels.append(lbl)
    display = ", ".join(labels[:3]) if labels else "Unknown origin"
    return {
        "Display": display,
        "Label": labels[0] if labels else "Unknown origin",
        "Method": method,
        "HostUrl": clean[0] if clean else None,
        "ReferrerUrl": None,
        "MoreUrls": clean[1:3],
    }


def get_browser_history_files() -> List[Dict[str, str]]:
    home = os.path.expanduser("~")
    files: List[Dict[str, str]] = []

    if IS_MACOS:
        app_sup = os.path.join(home, "Library", "Application Support")
        roots = [
            ("Chrome", os.path.join(app_sup, "Google", "Chrome")),
            ("Edge", os.path.join(app_sup, "Microsoft Edge")),
            ("Brave", os.path.join(app_sup, "BraveSoftware", "Brave-Browser")),
            ("Vivaldi", os.path.join(app_sup, "Vivaldi")),
            ("Opera", os.path.join(app_sup, "com.operasoftware.Opera")),
            ("Opera GX", os.path.join(app_sup, "com.operasoftware.OperaGX")),
        ]
        ff_roots = [os.path.join(app_sup, "Firefox", "Profiles")]
        safari = os.path.join(home, "Library", "Safari", "History.db")
        if os.path.isfile(safari):
            files.append({"Browser": "Safari", "Path": safari})
    else:
        cfg = os.path.join(home, ".config")
        roots = [
            ("Chrome", os.path.join(cfg, "google-chrome")),
            ("Chromium", os.path.join(cfg, "chromium")),
            ("Edge", os.path.join(cfg, "microsoft-edge")),
            ("Brave", os.path.join(cfg, "BraveSoftware", "Brave-Browser")),
            ("Vivaldi", os.path.join(cfg, "vivaldi")),
            ("Opera", os.path.join(cfg, "opera")),
            ("Opera GX", os.path.join(cfg, "opera-gx")),
            ("Chrome (Flatpak)", os.path.join(home, ".var", "app", "com.google.Chrome", "config", "google-chrome")),
            ("Brave (Flatpak)", os.path.join(home, ".var", "app", "com.brave.Browser", "config", "BraveSoftware", "Brave-Browser")),
        ]
        ff_roots = [
            os.path.join(home, ".mozilla", "firefox"),
            os.path.join(home, ".var", "app", "org.mozilla.firefox", ".mozilla", "firefox"),
            os.path.join(home, "snap", "firefox", "common", ".mozilla", "firefox"),
        ]

    for bname, rpath in roots:
        if not os.path.isdir(rpath):
            continue
        direct = os.path.join(rpath, "History")
        if os.path.isfile(direct):
            files.append({"Browser": bname, "Path": direct})
        try:
            for d in os.listdir(rpath):
                if d == "Default" or d.startswith("Profile "):
                    h = os.path.join(rpath, d, "History")
                    if os.path.isfile(h):
                        files.append({"Browser": bname, "Path": h})
        except Exception:
            pass

    for ff_root in ff_roots:
        if not os.path.isdir(ff_root):
            continue
        try:
            for d in os.listdir(ff_root):
                pl = os.path.join(ff_root, d, "places.sqlite")
                if os.path.isfile(pl):
                    files.append({"Browser": "Firefox", "Path": pl})
        except Exception:
            pass

    return files


def find_urls_for_file(text: str, file_name: str, max_urls: int = 5) -> List[str]:
    urls: List[str] = []
    needles = [file_name]
    esc = urllib.parse.quote(file_name, safe="")
    if esc != file_name:
        needles.append(esc)

    lower_text = text.lower()
    tlen = len(text)
    for needle in needles:
        nlow = needle.lower()
        nlen = len(needle)
        pos = 0
        while len(urls) < max_urls:
            i = lower_text.find(nlow, pos)
            if i < 1:
                break
            pos = i + nlen
            if text[i - 1] != "/":
                continue
            end_pos = i + nlen
            if end_pos < tlen:
                nx = ord(text[end_pos])
                if 33 <= nx <= 126 and nx not in (63, 35, 38):
                    continue
            start_limit = max(0, i - 600)
            seg = text[start_limit:i]
            hs = max(seg.rfind("https://"), seg.rfind("http://"))
            if hs < 0:
                continue
            url_start = start_limit + hs
            mid = text[url_start:i]
            if re.search(r"[^\x21-\x7E]", mid):
                continue
            j = end_pos
            limit = min(tlen, end_pos + 300)
            while j < limit:
                c = ord(text[j])
                if c < 33 or c > 126:
                    break
                j += 1
            url = text[url_start:j]
            if url not in urls:
                urls.append(url)
    return urls


def find_browser_history_urls(names: List[str]) -> Dict[str, List[Dict[str, str]]]:
    found: Dict[str, List[Dict[str, str]]] = {n: [] for n in names}
    if not names:
        return found
    for h in get_browser_history_files():
        paths = [h["Path"]]
        if h["Path"].endswith("places.sqlite"):
            paths.append(h["Path"] + "-wal")
        for pth in paths:
            if not os.path.isfile(pth):
                continue
            try:
                with open(pth, "rb") as f:
                    raw = f.read()
            except Exception:
                continue
            text = raw.decode("latin-1")
            for n in names:
                for u in find_urls_for_file(text, n):
                    found[n].append({"Browser": h["Browser"], "Url": u})
    return found


def get_launcher_sources(mods_path: str) -> Dict[str, Dict[str, str]]:
    result: Dict[str, Dict[str, str]] = {}
    parent = os.path.dirname(mods_path.rstrip("/\\")) if mods_path else ""

    if parent:
        cf = os.path.join(parent, "minecraftinstance.json")
        if os.path.isfile(cf):
            try:
                with open(cf, "r", encoding="utf-8", errors="replace") as fp:
                    j = json.load(fp)
                for a in (j.get("installedAddons") or []):
                    fn = a.get("fileNameOnDisk")
                    url = None
                    fobj = a.get("installedFile")
                    if isinstance(fobj, dict):
                        if not fn:
                            fn = fobj.get("fileName")
                        url = fobj.get("downloadUrl")
                    aid = a.get("addonID")
                    if not url and aid:
                        url = f"https://www.curseforge.com/projects/{aid}"
                    if fn and url:
                        result[str(fn).lower()] = {"Url": str(url), "Method": "CurseForge instance data"}
            except Exception:
                pass

    dirs = [os.path.join(mods_path, ".index")] if mods_path else []
    if parent:
        dirs.append(os.path.join(parent, ".index"))
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for fpath in glob.glob(os.path.join(d, "*.pw.toml")):
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as fp:
                    t = fp.read()
                m_fn = re.search(r'(?m)^\s*filename\s*=\s*"([^"]+)"', t)
                if not m_fn:
                    continue
                fn = m_fn.group(1)
                url = None
                m_dl = re.search(r'(?s)\[download\].*?\burl\s*=\s*"([^"]+)"', t)
                m_mr = re.search(r'(?m)^\s*mod-id\s*=\s*"([^"]+)"', t)
                m_cf = re.search(r'(?m)^\s*project-id\s*=\s*(\d+)', t)
                if m_dl:
                    url = m_dl.group(1)
                elif m_mr:
                    url = f"https://modrinth.com/mod/{m_mr.group(1)}"
                elif m_cf:
                    url = f"https://www.curseforge.com/projects/{m_cf.group(1)}"
                if url:
                    result[fn.lower()] = {"Url": url, "Method": "Launcher index (.pw.toml)"}
            except Exception:
                pass
    return result


def resolve_unknown_sources(unknown: List[Dict[str, Any]], mods_path: str) -> Dict[str, Dict[str, Any]]:
    result: Dict[str, Dict[str, Any]] = {}
    pending: List[Dict[str, Any]] = []

    for mod in unknown:
        info = get_download_info(mod["FilePath"])
        if info:
            result[mod["FileName"]] = info
        else:
            pending.append(mod)

    if pending:
        lm = get_launcher_sources(mods_path)
        still: List[Dict[str, Any]] = []
        for mod in pending:
            k = os.path.basename(mod["FilePath"]).lower()
            if k in lm:
                result[mod["FileName"]] = new_source_info([lm[k]["Url"]], lm[k]["Method"])
            else:
                still.append(mod)
        pending = still

    if pending:
        bnames = list(dict.fromkeys(os.path.basename(m["FilePath"]) for m in pending))
        hist = find_browser_history_urls(bnames)
        for mod in pending:
            bn = os.path.basename(mod["FilePath"])
            hits = hist.get(bn) or []
            if hits:
                urls = list(dict.fromkeys(h["Url"] for h in hits))
                browsers = ", ".join(list(dict.fromkeys(h["Browser"] for h in hits)))
                result[mod["FileName"]] = new_source_info(urls, f"Browser history ({browsers})")
    return result


# ===========================================================================
# Trust Resolution & Pipeline
# ===========================================================================
def test_whitelisted_hash(path: str, sha1: Optional[str]) -> bool:
    if not sha1 or sha1.lower() not in WHITELISTED_JARS:
        return False
    h256 = get_file_hash(path, "sha256")
    return h256 == WHITELISTED_JARS[sha1.lower()]


def test_published_file(path: str, mr: Optional[Dict[str, Any]],
                        sha512: Optional[str] = None) -> Optional[bool]:
    if not mr or not mr.get("Sha512"):
        return None
    h512 = sha512 if sha512 else get_file_hash(path, "sha512")
    if h512 is None:
        return None
    return h512 in mr["Sha512"]


def convert_to_int64_safe(val: Any) -> Optional[int]:
    if val is None:
        return None
    try:
        return int(re.sub(r"[,\s]", "", str(val)))
    except Exception:
        return None


def find_info_prop(props: Dict[str, Any], regex_str: str) -> Any:
    rx = re.compile(regex_str)
    for k, v in props.items():
        if rx.search(k) and v is not None:
            if isinstance(v, list):
                j = ", ".join(str(x) for x in v if isinstance(x, (str, int, float)))
                if j:
                    return j
            elif isinstance(v, (str, int, float, bool)) and str(v) != "":
                return v
    return None


def new_megabase_info(mb: Dict[str, Any]) -> Dict[str, Any]:
    props = {k.lower(): v for k, v in mb.items()}
    return {
        "Source": "Megabase",
        "Downloads": convert_to_int64_safe(find_info_prop(props, r"download")),
        "Followers": convert_to_int64_safe(find_info_prop(props, r"follow|likes?$")),
        "Published": find_info_prop(props, r"publish|created|release"),
        "Updated": find_info_prop(props, r"updated|modified"),
        "Version": find_info_prop(props, r"^(version|version_number)$"),
        "VersionDate": None,
        "Authors": find_info_prop(props, r"^(authors?|owner|creator|user|username)$"),
        "Url": None,
    }


def resolve_jar_trust(path: str, sha1: Optional[str], mr: Optional[Dict[str, Any]],
                      mb: Optional[Dict[str, Any]], trusted_project_ids: Set[str],
                      sha512: Optional[str] = None) -> Dict[str, Any]:
    leaf = os.path.splitext(os.path.basename(path))[0]
    res: Dict[str, Any] = {
        "Class": "Unknown",
        "ModName": leaf,
        "Slug": None,
        "Downloads": None,
        "Info": None,
        "Auto": False,
        "SkipDeep": False,
        "SkipObf": False,
        "Note": None,
        "ExtraFlags": None,
    }

    if test_trusted_source(path):
        res["Note"] = "download origin claims a trusted domain (forgeable metadata — file was still scanned)"

    if test_whitelisted_hash(path, sha1):
        res["Class"] = "Trusted"
        res["Note"] = "hash whitelist (SHA-1 + SHA-256)"
        return res

    if mr:
        res["ModName"] = mr["Name"]
        res["Slug"] = mr["Slug"]
        res["Info"] = mr["Info"]
        if mr.get("Downloads") is not None:
            res["Downloads"] = int(mr["Downloads"])

        pub = test_published_file(path, mr, sha512=sha512)
        if pub is False:
            res["Class"] = "Unknown"
            res["Info"] = None
            res["ModName"] = leaf
            res["ExtraFlags"] = [
                f"Hash mismatch — SHA-1 matches Modrinth project '{mr['Name']}' but SHA-512 does not (forged / collision file)"
            ]
            return res

        slug_low = str(mr.get("Slug") or "").lower()
        is_trusted = (str(mr.get("Id") or "") in trusted_project_ids) or (slug_low in TRUSTED_FALLBACK_SLUGS)
        if is_trusted:
            res["Class"] = "Trusted"
            return res

        if res["Downloads"] is not None and res["Downloads"] >= AUTO_TRUST_DOWNLOADS:
            res["Class"] = "Trusted"
            res["Auto"] = True
            return res

        is_wl = slug_low in MODRINTH_WHITELISTED_SLUGS
        if is_wl:
            res["SkipDeep"] = True
        if not is_wl and res["Downloads"] is not None and res["Downloads"] < MODRINTH_METHOD_THRESHOLD:
            res["Class"] = "Chance"
            return res
        res["Class"] = "Verified"
        return res

    if isinstance(mb, dict) and mb.get("name"):
        res["ModName"] = str(mb["name"])
        res["Info"] = new_megabase_info(mb)
        if res["Info"]["Downloads"] is not None and res["Info"]["Downloads"] >= AUTO_TRUST_DOWNLOADS:
            res["Class"] = "Trusted"
            res["Auto"] = True
            res["Downloads"] = res["Info"]["Downloads"]
            return res
        res["Class"] = "Verified"
        return res

    if re.search(r"[/\\]versions[/\\]([^/\\]+)[/\\]\1\.jar$", path):
        res["Class"] = "Verified"
        res["ModName"] = "Minecraft version jar"
        res["SkipObf"] = True
        res["Note"] = "recognised by path only, not hash-verified"
        return res

    return res


# ===========================================================================
# JVM & Handle Analysis
# ===========================================================================
def split_jvm_args(cmd: str) -> List[str]:
    out: List[str] = []
    cur: Optional[str] = None
    for tm in re.finditer(r'(?:[^\s"]+|"[^"]*")+?', cmd):
        t = tm.group(0)
        if t.startswith("-"):
            if cur is not None:
                out.append(cur)
            cur = t
        elif cur is not None and re.match(r"^(--[A-Za-z][\w.\-]*|-cp|-classpath|-jar|-p)$", cur):
            out.append(f"{cur} {t}")
            cur = None
        else:
            if cur is not None:
                out.append(cur)
                cur = None
            out.append(t)
    if cur is not None:
        out.append(cur)
    return out


def get_text_hits(text: str) -> List[str]:
    hits: Set[str] = set()
    folded = text_fold(text) or ""
    for src in (text, folded):
        for m in PATTERN_REGEX.finditer(src):
            hits.add(m.group(0))
        if PATTERN_REGEX_CI is not None:
            for m in PATTERN_REGEX_CI.finditer(src):
                hits.add(m.group(0))
    for s in CHEAT_ASCII:
        if s in text:
            hits.add(s)
    for s in CHEAT_WIDE:
        if s in text:
            hits.add(s)
    for i, ndl in enumerate(FOLD_NEEDLES):
        if ndl in folded:
            hits.add(FOLD_ORIGINALS[i])
    m_vis = CUSTOM_VISUALS_PATH_RE.search(text)
    if m_vis:
        hits.add(f"Visuals client: {m_vis.group(1)}")
    return sorted(hits)


def get_minecraft_java_targets() -> List[Dict[str, Any]]:
    targets: List[Dict[str, Any]] = []
    for p in get_java_processes():
        raw = get_process_cmdline(p["Pid"], p.get("CommandLine"))
        cmd = None
        if raw:
            cmd = expand_arg_files(raw)
            if not MC_MARKERS_RE.search(cmd):
                continue
        targets.append({
            "Pid": p["Pid"],
            "Name": p["Name"],
            "Start": p.get("CreationDate") or datetime.datetime.min,
            "Cmd": cmd,
            "Version": get_arg_value(cmd, "--version") if cmd else None,
            "GameDir": get_arg_value(cmd, "--gameDir") if cmd else None,
        })
    targets.sort(key=lambda x: x["Start"], reverse=True)
    return targets


def select_java_targets() -> List[Dict[str, Any]]:
    t = get_minecraft_java_targets()
    if not t:
        write_host("  No running Minecraft/Java process found.", "DarkYellow")
        return []
    if len(t) == 1:
        write_host(f"  Using {t[0]['Name']} PID {t[0]['Pid']}", "Green")
        return t
    write_host("  Multiple Minecraft instances found:", "Yellow")
    for idx, x in enumerate(t, 1):
        ver = f", version {x['Version']}" if x["Version"] else ""
        st = x["Start"].strftime("%Y-%m-%d %H:%M:%S") if x["Start"] != datetime.datetime.min else "?"
        write_host(f"    [{idx}] PID {x['Pid']}", "White", no_newline=True)
        write_host(f"  (started {st}{ver})", "DarkGray")
        if x["GameDir"]:
            write_host(f"        {x['GameDir']}", "DarkGray")
    sel = input(f"  Select [1-{len(t)}] (comma separated), A = all (Enter = all): ").strip()
    if not sel or re.match(r"^(a|all)$", sel, re.IGNORECASE):
        return t
    picked: List[Dict[str, Any]] = []
    for part in re.split(r"[,\s]+", sel):
        if part.isdigit():
            n = int(part)
            if 1 <= n <= len(t) and t[n - 1] not in picked:
                picked.append(t[n - 1])
    if not picked:
        write_host("  Invalid selection, using all instances.", "DarkYellow")
        return t
    return picked


def invoke_jvm_scan(targets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    relevant_globs = (
        "-javaagent*", "-agentpath*", "-agentlib*", "-Xbootclasspath*",
        "-Dfabric.addMods*", "-Dloader.addMods*",
        "-Dfabric.gameJarPath*", "-Dloader.gameJarPath*",
        "-Djava.library.path*", "-Djna.boot.library.path*",
        "-Djdk.attach.allowAttachSelf*", "--tweakClass*", "--launchTarget*",
    )
    env_vars = ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "JAVA_OPTIONS")
    seen_env: Set[str] = set()

    # Check current environment + target process environments
    env_sources: List[Tuple[str, Dict[str, str]]] = [("Process", dict(os.environ))]
    for proc in targets:
        penv = get_process_environ(proc["Pid"])
        if penv:
            env_sources.append((f"PID {proc['Pid']}", penv))

    for scope, env_dict in env_sources:
        for vn in env_vars:
            val = env_dict.get(vn)
            if not val or f"{vn}={val}" in seen_env:
                continue
            seen_env.add(f"{vn}={val}")
            evil = bool(re.search(r"-javaagent|-agentpath|-agentlib|-Xbootclasspath|allowAttachSelf", val))
            eh = get_text_hits(val)
            col = "Red" if (evil or eh) else "Yellow"
            dsc = f"JVM options injected through the {scope} environment variable {vn} (applies to every Java process)"
            if eh:
                dsc += f"; matches known cheat patterns: {', '.join(eh)}"
            results.append({"Pid": "env", "Name": "Environment variables", "Arg": f"{vn}={val}", "Color": col, "Issue": True, "Desc": dsc})

    for proc in targets:
        if not proc["Cmd"]:
            results.append({
                "Pid": proc["Pid"], "Name": proc["Name"], "Arg": None,
                "Color": "DarkYellow", "Issue": False, "Desc": "CommandLine not accessible (try running with sudo)"
            })
            continue

        for arg in split_jvm_args(proc["Cmd"]):
            if not arg:
                continue
            if re.match(r"^--(accessToken|clientId|xuid|uuid|session)\b", arg):
                continue

            m_cp = re.match(r"^(-cp|-classpath|--class-path)\s+(.*)$", arg)
            if m_cp:
                for seg in m_cp.group(2).split(os.pathsep):
                    seg = seg.strip().strip('"')
                    if not seg:
                        continue
                    h = get_text_hits(seg)
                    if h:
                        results.append({
                            "Pid": proc["Pid"], "Name": proc["Name"], "Arg": f"[classpath] {seg}",
                            "Color": "Red", "Issue": True, "Desc": f"matches known cheat patterns: {', '.join(h)}"
                        })
                continue

            is_rel = any(fnmatch.fnmatch(arg, pat) for pat in relevant_globs)
            color = "Gray"
            desc = ""
            if is_rel:
                if arg.startswith("-javaagent"):
                    color, desc = "Red", "agent injected at JVM level"
                elif arg.startswith("-agentpath"):
                    color, desc = "Red", "native agent loaded at JVM level"
                elif arg.startswith("-agentlib"):
                    color, desc = "Red", "native agent library loaded at JVM level"
                elif arg.startswith("-Djdk.attach.allowAttachSelf"):
                    color, desc = "Red", "allows runtime self-attach injection"
                elif arg.startswith("-Xbootclasspath"):
                    color, desc = "Yellow", "modifies the JVM boot classpath"
                elif arg.startswith("-Dfabric.addMods") or arg.startswith("-Dloader.addMods"):
                    color, desc = "Yellow", "loads mods from outside the mods folder"
                elif arg.startswith("-Dfabric.gameJarPath") or arg.startswith("-Dloader.gameJarPath"):
                    color, desc = "Yellow", "custom game jar path"
                elif arg.startswith("-Djava.library.path") or arg.startswith("-Djna.boot.library.path"):
                    color, desc = "Cyan", "native libraries path"

            hits = get_text_hits(arg)
            if hits:
                color = "Red"
                m = f"matches known cheat patterns: {', '.join(hits)}"
                desc = f"{desc}; {m}" if desc else m

            if not is_rel and not hits:
                continue

            results.append({
                "Pid": proc["Pid"], "Name": proc["Name"], "Arg": arg,
                "Color": color, "Issue": color in ("Red", "Yellow"), "Desc": desc
            })
    return results


def get_jvm_jar_paths(targets: List[Dict[str, Any]]) -> List[str]:
    found: "OrderedDict[str, bool]" = OrderedDict()
    for t in targets:
        if not t["Cmd"]:
            continue
        cands: List[Tuple[str, bool]] = []
        for arg in split_jvm_args(t["Cmd"]):
            m1 = re.match(r"^-(?:javaagent|agentpath):(.+?)(?:=.*)?$", arg)
            m2 = re.match(r"^-D(?:fabric|loader)\.(?:addMods|gameJarPath)[=\s]+(.+)$", arg)
            m3 = re.match(r"^(?:-cp|-classpath|--class-path)\s+(.+)$", arg)
            if m1:
                cands.append((m1.group(1).strip('"'), False))
            elif m2:
                for p in m2.group(1).split(os.pathsep):
                    cands.append((p.strip().strip('"'), False))
            elif m3:
                for p in m3.group(1).split(os.pathsep):
                    cands.append((p.strip().strip('"'), True))
        for c, is_cp in cands:
            if not c or not os.path.isabs(c):
                continue
            if os.path.isdir(c):
                try:
                    for f in os.listdir(c):
                        fp = os.path.join(c, f)
                        if os.path.isfile(fp) and test_jar_candidate(f):
                            found[os.path.realpath(fp)] = True
                except Exception:
                    pass
            elif test_jar_candidate(os.path.basename(c)) and os.path.isfile(c):
                if is_cp and HANDLE_SKIP_LIBRARIES and re.search(r"[/\\](libraries|runtime|jre|jdk)[/\\]", c):
                    continue
                found[os.path.realpath(c)] = True
    return list(found.keys())


def invoke_handle_scan(targets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for t in targets:
        write_host(f"   Reading handles of {t['Name']} PID {t['Pid']}...", "DarkGray")
        paths, diag = get_process_open_files(t["Pid"])
        out.append({"Pid": t["Pid"], "Name": t["Name"], "Paths": paths, "Diag": diag})
    return out


BLACKLISTED_MOD_RULES: List[Tuple[str, Tuple[str, ...]]] = [
    ("Tweakeroo", ("tweakeroo",)),
    ("TweakerMore", ("tweakermore",)),
    ("Item Scroller", ("item-scroller", "itemscroller")),
    ("Mouse Tweaks", ("mouse-tweaks", "mousetweaks")),
    ("InvMove", ("invmove", "inv-move")),
    ("ItemSwapper", ("itemswapper", "item-swapper")),
    ("ItemSwapX", ("itemswapx", "item-swap-x", "itemswap-x")),
    ("Swap Helper", ("swap-helper", "swaphelper")),
    ("AutoSwitch", ("autoswitch", "auto-switch")),
    ("BetterPvP", ("better-pvp", "betterpvp", "xaerobetterpvp", "xaeros-better-pvp")),
    ("ClickCrystals", ("clickcrystals", "click-crystals", "clickcrystal", "click-crystal")),
    ("Tweaks", (
        "inventory-tweaks", "inventorytweaks", "inventorytweak",
        "inventory-control-tweaks", "inventory-profiles-next",
        "client-tweaks", "clienttweaks", "tweakmyclient", "pvp-tweaks", "pvptweaks",
    )),
    ("Ping Equalizer", ("ping-equalizer", "pingequalizer", "ravenclaws-ping-equalizer", "pwxtsf2r")),
    ("SnapTap", ("snaptap", "snap-tap", "snaptapmod", "snappytappy")),
    ("AutoAttack", ("auto-attack", "autoattack")),
    ("AutoClicker", ("auto-clicker", "autoclicker", "r8axuw4u")),
    ("AutoTotem", ("autototem", "auto-totem")),
    ("Optimal Aim", ("optimal-aim", "optimalaim")),
    ("ElytraSwap", ("elytraswap", "elytra-swap")),
    ("ElytraMace", ("elytramace", "elytra-mace")),
    ("MaceCore", ("macecore", "mace-core")),
    ("Mace Attack Assistance", ("mace-attack-assistance", "maceattackassistance", "mace-assist", "maceassist")),
    ("PearlDetector", ("pearldetector", "pearl-detector")),
    ("Accurate Block Placement", ("accurate-block-placement", "accurateblockplacement", "accurate-block-placement-reborn", "accurateblockplacementreborn")),
    ("SmartBlockPlacement", ("smartblockplacement", "smart-block-placement")),
    ("Fast Block Placement", ("fastblockplacement", "fast-block-placement")),
    ("Crystal Switcher", ("crystal-switcher", "crystalswitcher")),
    ("Shikaru's Crystal Optimizer", ("shikarucrystaloptimizer", "shikaruscrystaloptimizer", "shikaru-crystal-optimizer", "shikaruco")),
    ("Walksy Crystal Optimizer", ("walksycrystaloptimizer", "walksy-crystal-optimizer", "walksycrystaloptimizermod")),
    ("lwfh Airplace", ("lwfh-airplace", "lwfhairplace", "airplace")),
    ("Vixsl's Ancient Side Crystals", ("ancient-side-crystals", "ancientsidecrystals", "vixsl")),
    ("Hazel Crystal Optimizer (HCO)", ("hazel-crystal-optimizer", "hazelcrystaloptimizer", "hazeloptimizer", "hazel-optimizer")),
    ("Crystal Macro Mod", ("crystal-macro", "crystalmacro")),
    ("Auto Anchor Optimizer", ("auto-anchor-optimizer", "autoanchoroptimizer", "anchor-optimizer", "anchoroptimizer")),
    ("CrystalCore", ("crystalcore", "crystal-core")),
    ("FilterKeys", ("filterkeys", "filter-keys")),
    ("Ghast", ("ghast-client", "ghastclient", "ghast-mod", "ghastmod")),
    ("Soup Visuals", ("soup-visual", "soup-visuals", "soupvisual", "soupvisuals", "soupapi", "soup-api", "qfosdn7t")),
    ("Enough Visuals", ("enough-visuals", "enoughvisuals", "5otnefmh")),
    ("PulseVisuals", ("pulsevisuals", "pulse-visuals", "pulsevisual")),
    ("FlyVisuals", ("flyvisuals", "fly-visuals", "flylauncher", "fly-launcher")),
    ("NovaVisuals", ("novavisuals", "nova-visuals")),
    ("TopkaVisuals", ("topkavisuals", "topka-visuals")),
    ("Visuals Client", (
        "nightvisuals", "catvisuals", "deltavisuals", "vortexvisuals", "zovvisuals",
        "rockstarvisuals", "nursultanvisuals", "celestialvisuals", "wexsidevisuals", "richvisuals",
    )),
]
BLACKLISTED_EXACT_SHORT_RULES: List[Tuple[str, Tuple[str, ...]]] = [
    ("Ghast", ("ghast",)),
    ("Hazel Crystal Optimizer (HCO)", ("hco",)),
]
VISUALS_SAFE_EXCLUSIONS = (
    "visual-workbench", "visualworkbench", "visual-overhaul",
    "visualoverhaul", "vibrant-visuals", "slugs-vibrant-visuals",
)


def get_blacklist_reasons(
    file_path: Optional[str] = None,
    slug: Optional[str] = None,
    mod_name: Optional[str] = None,
    project_id: Optional[str] = None,
    mod_ids: Optional[List[str]] = None,
    entry_paths: Optional[List[str]] = None,
) -> List[str]:
    reasons: List[str] = []
    seen: Set[str] = set()

    def add_reason(r: str) -> None:
        key = r.lower()
        if r and key not in seen:
            seen.add(key)
            reasons.append(r)

    id_tokens: List[str] = []
    for v in (slug, project_id):
        if v:
            id_tokens.append(str(v).lower())
    for mid in (mod_ids or []):
        if mid:
            id_tokens.append(str(mid).lower())

    name_tokens: List[str] = []
    if mod_name:
        name_tokens.append(str(mod_name).lower())
    if file_path:
        name_tokens.append(os.path.basename(file_path).lower())
        name_tokens.append(file_path.lower())

    for rule_name, keys in BLACKLISTED_MOD_RULES:
        matched = False
        for k in keys:
            k_flat = k.replace("-", "")
            for t in id_tokens:
                t_flat = re.sub(r"[^a-z0-9]", "", t)
                if t == k or t_flat == k_flat:
                    add_reason(f"{rule_name} — restricted mod (matched id/slug: {t})")
                    matched = True
                    break
            if matched:
                break
            for nt in name_tokens:
                nt_flat = re.sub(r"[^a-z0-9]", "", nt)
                if k_flat in nt_flat:
                    add_reason(f"{rule_name} — restricted mod/client (matched: {k})")
                    matched = True
                    break
            if matched:
                break
            if entry_paths and len(k_flat) >= 6:
                for ep in entry_paths:
                    ep_low = ep.lower()
                    if k_flat in ep_low or k in ep_low:
                        add_reason(f"{rule_name} — restricted mod/client detected inside JAR ({ep})")
                        matched = True
                        break
            if matched:
                break

    all_check = [v for v in ([slug, mod_name] + list(mod_ids or []) + ([os.path.basename(file_path)] if file_path else [])) if v]
    base_low = os.path.basename(file_path).lower() if file_path else ""
    for rule_name, short_keys in BLACKLISTED_EXACT_SHORT_RULES:
        for sk in short_keys:
            if any(re.sub(r"[^a-z0-9]", "", t) == sk for t in id_tokens):
                add_reason(f"{rule_name} — restricted mod (matched id/slug: {sk})")
                break
            if (mod_name and mod_name.strip().lower() == sk) or (
                base_low and re.match(rf"^{re.escape(sk)}(?:[-_.\s\d]|$)", base_low)
            ):
                add_reason(f"{rule_name} — restricted mod (matched: {sk})")
                break

    is_safe_visual = any(
        ex in re.sub(r"[^a-z0-9\-]", "", str(v).lower())
        for v in all_check for ex in VISUALS_SAFE_EXCLUSIONS
    )
    if not is_safe_visual:
        for v in all_check:
            if re.search(r"visuals\b", str(v), re.IGNORECASE):
                add_reason(f"Visuals mod/client — PvP visuals mods are restricted on most servers (matched: {v})")
                break
    if file_path:
        m_cv = CUSTOM_VISUALS_PATH_RE.search(file_path)
        if m_cv:
            add_reason(f"Custom visuals launcher dependency — detected path marker '{m_cv.group(1)}'")

    return reasons


def new_jar_result_set() -> Dict[str, Any]:
    return {
        "Verified": [], "Blacklisted": [], "Unknown": [], "Chance": [], "Susp": [],
        "Bypass": [], "Obf": [], "Failed": [], "Sources": {},
    }


def get_jar_result_issues(r: Dict[str, Any]) -> int:
    return len(r["Blacklisted"]) + len(r["Susp"]) + len(r["Bypass"]) + len(r["Obf"]) + len(r["Failed"])


def get_jar_info_count(r: Dict[str, Any]) -> int:
    flagged = {x["FileName"] for x in (r["Susp"] + r["Bypass"] + r["Obf"] + r["Failed"])}
    return sum(1 for x in r["Unknown"] if x["FileName"] not in flagged)


def invoke_jar_pipeline(paths: List[str], threads: int, trusted_project_ids: Set[str]) -> Dict[str, Any]:
    res_set = new_jar_result_set()
    files = list(dict.fromkeys(p for p in paths if os.path.isfile(p)))
    if not files:
        return res_set

    hashes: Dict[str, Optional[str]] = {}
    sha512s: Dict[str, Optional[str]] = {}
    for idx, full in enumerate(files, 1):
        sp = SPINNER_FRAMES[idx % len(SPINNER_FRAMES)]
        write_host(f"\r[{sp}] Hashing: {idx}/{len(files)}", "Yellow", no_newline=True)
        fh = get_file_hashes(full)
        hashes[full] = fh["sha1"] if fh else None
        sha512s[full] = fh["sha512"] if fh else None
    write_host("\r" + (" " * 100) + "\r", no_newline=True)

    mr_map = get_modrinth_bulk([h for h in hashes.values() if h])

    mega_items = [
        {"Hash": hashes[full].upper(), "Path": full}
        for full in files
        if hashes[full] and hashes[full] not in mr_map
    ]
    mega_results = run_megabase_parallel(mega_items, threads)
    mega_by_path = {mega_items[i]["Path"]: mega_results[i] for i in range(len(mega_items))}

    trusted: Set[str] = set()
    skip_deep: Set[str] = set()
    skip_obf: Set[str] = set()
    extra: Dict[str, List[str]] = {}
    bl_set: Set[str] = set()

    for full in files:
        h = hashes[full]
        mr = mr_map.get(h) if h else None
        d = resolve_jar_trust(full, h, mr, mega_by_path.get(full), trusted_project_ids, sha512=sha512s.get(full))
        entry = {
            "ModName": d["ModName"], "FileName": full, "FilePath": full,
            "Info": d["Info"], "AutoWhitelist": d["Auto"], "Note": d["Note"],
        }
        if d["ExtraFlags"]:
            extra[full] = list(d["ExtraFlags"])
        bl_reasons = get_blacklist_reasons(
            file_path=full, slug=d["Slug"], mod_name=d["ModName"],
            project_id=str(mr["Id"]) if mr and mr.get("Id") else None,
        )
        if bl_reasons:
            bl_set.add(full)
            res_set["Blacklisted"].append({
                "ModName": d["ModName"], "FileName": full, "FilePath": full,
                "Flags": bl_reasons, "Info": d["Info"],
            })
        if d["Class"] == "Trusted":
            trusted.add(full)
            if full not in bl_set:
                res_set["Verified"].append(entry)
        elif d["Class"] == "Chance":
            res_set["Chance"].append({
                "ModName": d["ModName"], "Slug": d["Slug"], "Downloads": d["Downloads"],
                "FileName": full, "FilePath": full, "Info": d["Info"],
            })
        elif d["Class"] == "Verified":
            if d["SkipDeep"]:
                skip_deep.add(full)
            if d["SkipObf"]:
                skip_obf.add(full)
            if full not in bl_set:
                res_set["Verified"].append(entry)
        else:
            res_set["Unknown"].append({"FileName": full, "FilePath": full})

    if res_set["Unknown"]:
        write_host(f"   🧭 Tracing download source of {len(res_set['Unknown'])} unknown jar(s)...", "DarkCyan")
        by_dir: Dict[str, List[Dict[str, str]]] = {}
        for u in res_set["Unknown"]:
            by_dir.setdefault(os.path.dirname(u["FilePath"]), []).append(u)
        for dpath, grp in by_dir.items():
            src = resolve_unknown_sources(grp, dpath)
            res_set["Sources"].update(src)

    scan_items = [
        {"Path": full, "Name": full, "SkipDeep": full in skip_deep, "SkipObf": full in skip_obf}
        for full in files if full not in trusted
    ]
    scan_res = invoke_scan_parallel(scan_items, threads)

    for ri, item in enumerate(scan_items):
        r = scan_res[ri]
        name = item["Path"]
        if not r or r.get("Failed"):
            msg = (r.get("Error") if r else None) or "no result returned"
            res_set["Failed"].append({"FileName": name, "FilePath": name, "Flags": [f"Scan failed — file was NOT analyzed: {msg}"]})
            res_set["Verified"] = [v for v in res_set["Verified"] if v["FileName"] != name]
            continue
        flagged = False
        m = r.get("Mod")
        if m and (m["Patterns"] or m["Strings"] or m["Fullwidth"]):
            res_set["Susp"].append({
                "FileName": name, "FilePath": name,
                "Patterns": m["Patterns"], "Strings": m["Strings"], "Fullwidth": m["Fullwidth"],
                "PatternLocations": m.get("PatternLocations") or {},
                "StringLocations": m.get("StringLocations") or {},
                "FullwidthLocations": m.get("FullwidthLocations") or {},
            })
            flagged = True
        bf = list(r.get("Bypass") or []) + extra.get(name, [])
        if bf:
            res_set["Bypass"].append({"FileName": name, "FilePath": name, "Flags": bf})
            flagged = True
        of = list(r.get("Obf") or [])
        if of and not flagged:
            res_set["Obf"].append({"FileName": name, "FilePath": name, "Flags": of})
            flagged = True
        if name not in bl_set:
            bl_int = get_blacklist_reasons(
                file_path=name, mod_ids=r.get("ModIds") or [], entry_paths=r.get("EntryPaths") or [],
            )
            if bl_int:
                bl_set.add(name)
                res_set["Blacklisted"].append({
                    "ModName": os.path.splitext(os.path.basename(name))[0],
                    "FileName": name, "FilePath": name, "Flags": bl_int, "Info": None,
                })
                flagged = True
        if flagged:
            res_set["Verified"] = [v for v in res_set["Verified"] if v["FileName"] != name]

    return res_set


# ===========================================================================
# Formatting & Output Cards
# ===========================================================================
def format_safe(text: Optional[str]) -> str:
    if not text:
        return ""
    out: List[str] = []
    for ch in text:
        c = ord(ch)
        if (
            c < 0x20 or c == 0x7F or (0x80 <= c <= 0x9F) or (0x200B <= c <= 0x200F)
            or (0x202A <= c <= 0x202E) or (0x2066 <= c <= 0x2069) or c == 0xFEFF
        ):
            out.append(f"<U+{c:04X}>")
        else:
            out.append(ch)
    return "".join(out)


def get_rel_name(path: str, root: Optional[str]) -> str:
    if root and path.startswith(root):
        return path[len(root):].lstrip("/\\")
    return path


def convert_to_date_text(value: Any) -> Optional[str]:
    if value is None or str(value) == "":
        return None
    try:
        if isinstance(value, datetime.datetime):
            return value.strftime("%Y-%m-%d")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            n = float(value)
            if n > 1e11:
                return datetime.datetime.fromtimestamp(n / 1000.0, tz=datetime.timezone.utc).strftime("%Y-%m-%d")
            if n > 1e8:
                return datetime.datetime.fromtimestamp(n, tz=datetime.timezone.utc).strftime("%Y-%m-%d")
        s = str(value)
        if len(s) >= 10 and re.match(r"^\d{4}-\d{2}-\d{2}", s):
            return s[:10]
        return s[:10] if len(s) >= 10 else s
    except Exception:
        s = str(value)
        return s[:10] if len(s) >= 10 else s


def write_wrapped(text: str, indent: int = 6, color: str = "White", inline: bool = False) -> None:
    safe = format_safe(text)
    try:
        w = shutil.get_terminal_size((120, 24)).columns
    except Exception:
        w = 120
    if w < 40:
        w = 120
    chunk = max(20, w - indent - 2)
    pad = " " * indent
    if not safe:
        write_host("")
        return
    for i in range(0, len(safe), chunk):
        line = safe[i:i + chunk]
        if i == 0 and inline:
            write_host(line, color)
        else:
            write_host(pad + line, color)


def read_yes_no(question: str) -> bool:
    while True:
        try:
            a = input(f"{question}: ").strip()
        except EOFError:
            return False
        if re.match(r"^(y|yes|s|si|sì)$", a, re.IGNORECASE):
            return True
        if re.match(r"^(n|no)$", a, re.IGNORECASE):
            return False
        write_host("  Please answer Y or N.", "DarkYellow")


def write_section_header(title: str, count: int, dot_color: str, count_color: str) -> None:
    write_host("")
    write_host("  ", no_newline=True)
    write_host("●", dot_color, no_newline=True)
    write_host(f"  {title}  ", "White", no_newline=True)
    write_host(f"({count})", count_color)
    write_host("")


def write_divider() -> None:
    write_host("  " + ("· " * 34), "DarkGray")
    write_host("")


def write_info_row(label: str, value: Optional[str], color: str = "Gray") -> None:
    if not value:
        return
    write_host("    ", no_newline=True)
    write_host(label.ljust(11), "DarkGray", no_newline=True)
    write_host(format_safe(value), color)


def write_card_header(badge: str, file_name: str, bg: str) -> None:
    color_map = {"DarkRed": "Red", "DarkMagenta": "Magenta", "DarkYellow": "Yellow"}
    color = color_map.get(bg, bg)
    write_host("  [", "DarkGray", no_newline=True)
    write_host(badge, color, no_newline=True)
    write_host("]", "DarkGray", no_newline=True)
    write_host("  ", no_newline=True)
    write_host(format_safe(file_name), "White")
    write_host("")


def write_flag_list(flags: List[str], dot: str, glyph: str = "●") -> None:
    for fl in flags:
        m = re.match(r"^(.+?) — (.+)$", fl)
        t, d = (m.group(1), m.group(2)) if m else (fl, "")
        write_host("    ", no_newline=True)
        write_host(f"{glyph} ", dot, no_newline=True)
        write_host(t, "White")
        if d:
            write_host(f"      {d}", "Gray")
    write_host("")
    write_divider()


def write_verified_line(mod: Dict[str, Any], file_text: str) -> None:
    write_host("  [", "DarkGray", no_newline=True)
    write_host("VERIFIED", "Green", no_newline=True)
    write_host("]", "DarkGray", no_newline=True)
    write_host("  ", no_newline=True)
    write_host(format_safe(file_text), "White")
    write_host("")
    i = mod.get("Info")
    write_info_row("Mod", str(mod.get("ModName") or ""), "White")
    if i:
        if i.get("Downloads") is not None:
            write_info_row("Downloads", f"{int(i['Downloads']):,}", "Cyan")
        if i.get("Followers") is not None:
            write_info_row("Followers", f"{int(i['Followers']):,}", "DarkCyan")
        if i.get("Version"):
            v = str(i["Version"])
            vd = convert_to_date_text(i.get("VersionDate"))
            if vd:
                v += f"   ({vd})"
            write_info_row("Version", v)
        write_info_row("Published", convert_to_date_text(i.get("Published")))
        write_info_row("Updated", convert_to_date_text(i.get("Updated")))
        write_info_row("Author", str(i.get("Authors") or ""))
        write_info_row("Source", str(i.get("Source") or ""), "DarkGray")
    if mod.get("Note"):
        write_info_row("Note", str(mod["Note"]), "DarkYellow")
    write_host("")
    write_divider()


def format_match_locations(loc_map: Optional[Dict[str, List[str]]], key: str, max_items: int = 3) -> str:
    if not loc_map:
        return ""
    locs = loc_map.get(key) or []
    if not locs:
        return ""
    shown = ", ".join(locs[:max_items])
    if len(locs) > max_items:
        shown += f" (+{len(locs) - max_items} more)"
    return format_safe(shown)


def write_suspicious_card(mod: Dict[str, Any]) -> None:
    write_card_header("FLAGGED", mod["FileName"], "DarkRed")
    pats = sorted(set(mod.get("Patterns") or []))
    pat_locs = mod.get("PatternLocations") or {}
    str_locs = mod.get("StringLocations") or {}
    fw_locs = mod.get("FullwidthLocations") or {}
    if pats:
        write_host("    PATTERNS", "DarkGray")
        for p in pats:
            loc = format_match_locations(pat_locs, p, max_items=3)
            if loc:
                write_host(f"      {p}", "Red", no_newline=True)
                write_host(f"  ({loc})", "DarkGray")
            else:
                write_host(f"      {p}", "Red")
        write_host("")
    pat_set = set(pats)
    uniq_str = sorted(s for s in set(mod.get("Strings") or []) if s not in pat_set)
    if uniq_str:
        write_host("    STRINGS", "DarkGray")
        for s in uniq_str:
            loc = format_match_locations(str_locs, s, max_items=3)
            if loc:
                write_host(f"      {s}", "DarkYellow", no_newline=True)
                write_host(f"  ({loc})", "DarkGray")
            else:
                write_host(f"      {s}", "DarkYellow")
        write_host("")
    fws = sorted(set(mod.get("Fullwidth") or []))
    if fws:
        write_host("    FULLWIDTH UNICODE", "DarkGray")
        for fw in fws:
            loc = format_match_locations(fw_locs, fw, max_items=3)
            if loc:
                write_host(f"      FULLWIDTH: {fw}", "Cyan", no_newline=True)
                write_host(f"  ({loc})", "DarkGray")
            else:
                write_host(f"      FULLWIDTH: {fw}", "Cyan")
        write_host("")
    write_divider()


def write_blacklisted_card(mod: Dict[str, Any]) -> None:
    write_card_header("BLACKLISTED", mod["FileName"], "DarkYellow")
    if mod.get("ModName"):
        write_info_row("Mod", str(mod["ModName"]), "White")
    info = mod.get("Info")
    if info and info.get("Url"):
        write_info_row("Link", str(info["Url"]), "DarkGray")
    write_flag_list(mod["Flags"], "Yellow")


def write_injection_card(mod: Dict[str, Any]) -> None:
    write_card_header("INJECTION", mod["FileName"], "DarkMagenta")
    write_flag_list(mod["Flags"], "Magenta")


def write_obfuscation_card(mod: Dict[str, Any]) -> None:
    write_card_header("OBFUSCATED", mod["FileName"], "DarkYellow")
    write_flag_list(mod["Flags"], "Yellow")


def write_chance_card(mod: Dict[str, Any]) -> None:
    write_card_header("MODRINTH METHOD CHANCE", mod["FileName"], "Cyan")
    i = mod.get("Info")
    write_info_row("Mod", str(mod.get("ModName") or ""), "White")
    write_info_row("Downloads", f"{int(mod['Downloads']):,}   (threshold {MODRINTH_METHOD_THRESHOLD:,})", "Cyan")
    if i:
        if i.get("Followers") is not None:
            write_info_row("Followers", f"{int(i['Followers']):,}", "DarkCyan")
        if i.get("Version"):
            v = str(i["Version"])
            vd = convert_to_date_text(i.get("VersionDate"))
            if vd:
                v += f"   ({vd})"
            write_info_row("Version", v)
        write_info_row("Published", convert_to_date_text(i.get("Published")))
        write_info_row("Updated", convert_to_date_text(i.get("Updated")))
        write_info_row("Author", str(i.get("Authors") or ""))
    write_info_row("Link", f"https://modrinth.com/mod/{mod.get('Slug')}", "DarkGray")
    write_host("")
    write_host("    Barely downloaded — a cheat client could be hidden inside a published mod.", "DarkYellow")
    write_host("")
    write_divider()


def write_unknown_boxes(mods: List[Dict[str, Any]], sources: Dict[str, Dict[str, Any]], show_path: bool = False) -> None:
    no_trace = "? (no download trace)"
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for mod in mods:
        si = sources.get(mod["FileName"])
        src = (si.get("Display") or si.get("Label")) if si else None
        key = src if src else no_trace
        groups.setdefault(key, []).append(mod)

    ordered_keys = sorted((k for k in groups if k != no_trace), key=lambda s: s.lower())
    if no_trace in groups:
        ordered_keys.append(no_trace)

    for src in ordered_keys:
        grp = groups[src]
        header = f"Source: {src} ({len(grp)})"
        if len(header) > 58:
            header = header[:55] + "..."
        top_line = "  ╔═ " + header + " " + ("═" * max(1, 62 - len(header))) + "╗"
        bot_line = "  ╚" + ("═" * 65) + "╝"
        write_host(top_line, "Yellow")
        for mod in grp:
            name = os.path.basename(mod["FileName"]) if show_path else mod["FileName"]
            write_host("  ║ ", "Yellow", no_newline=True)
            write_host("? ", "Yellow", no_newline=True)
            write_host(format_safe(name), "White")
            if show_path:
                write_wrapped(mod["FileName"], indent=6, color="DarkGray")
        write_host(bot_line, "Yellow")
        write_host("")


def write_jar_result_sections(r: Dict[str, Any], prefix: str, info_for_clean: bool = False) -> None:
    flagged = {x["FileName"] for x in (r["Susp"] + r["Bypass"] + r["Obf"] + r["Failed"])}
    if info_for_clean:
        clean_unknown = [u for u in r["Unknown"] if u["FileName"] not in flagged]
        other_unknown = [u for u in r["Unknown"] if u["FileName"] in flagged]
    else:
        clean_unknown = []
        other_unknown = list(r["Unknown"])

    if r["Verified"]:
        write_section_header(f"{prefix} — VERIFIED", len(r["Verified"]), "Green", "Green")
        for mod in r["Verified"]:
            write_verified_line(mod, os.path.basename(mod["FileName"]))
        write_host("")
    if clean_unknown:
        write_section_header(f"{prefix} — INFO", len(clean_unknown), "Cyan", "Cyan")
        write_host("    Not 100% clean — but no detections were found inside these jars.", "Gray")
        write_host("    They are not in Modrinth / Megabase, so they cannot be called verified.", "DarkGray")
        write_host("")
        for mod in clean_unknown:
            si = r["Sources"].get(mod["FileName"])
            write_host("  ", no_newline=True)
            write_host("[INFO]", "Cyan", no_newline=True)
            write_host("  ", no_newline=True)
            write_host(format_safe(os.path.basename(mod["FileName"])), "White", no_newline=True)
            write_host("   no detections found", "DarkGray")
            write_wrapped(mod["FileName"], indent=10, color="DarkGray")
            if si:
                write_host(f"          source: {format_safe(si['Display'])}", "DarkGray")
            write_host("")
        write_divider()
    if r["Chance"]:
        write_section_header(f"{prefix} — MODRINTH METHOD CHANCE", len(r["Chance"]), "Cyan", "Cyan")
        for mod in r["Chance"]:
            write_chance_card(mod)
    if other_unknown:
        write_section_header(f"{prefix} — UNKNOWN", len(other_unknown), "Yellow", "Yellow")
        write_unknown_boxes(other_unknown, r["Sources"], show_path=True)
    if r.get("Blacklisted"):
        write_section_header(f"{prefix} — BLACKLISTED", len(r["Blacklisted"]), "Yellow", "Yellow")
        for mod in r["Blacklisted"]:
            write_blacklisted_card(mod)
    if r["Susp"]:
        write_section_header(f"{prefix} — SUSPICIOUS", len(r["Susp"]), "Red", "Red")
        for mod in r["Susp"]:
            write_suspicious_card(mod)
    if r["Bypass"]:
        write_section_header(f"{prefix} — BYPASS / INJECTION", len(r["Bypass"]), "Magenta", "Magenta")
        for mod in r["Bypass"]:
            write_injection_card(mod)
    if r["Obf"]:
        write_section_header(f"{prefix} — OBFUSCATED", len(r["Obf"]), "DarkYellow", "Yellow")
        for mod in r["Obf"]:
            write_obfuscation_card(mod)
    if r["Failed"]:
        write_section_header(f"{prefix} — SCAN FAILED", len(r["Failed"]), "Red", "Red")
        for mod in r["Failed"]:
            write_card_header("SCAN FAILED", mod["FileName"], "DarkRed")
            write_flag_list(mod["Flags"], "Red")


SUMMARY_WIDTH = 65


def write_box_top() -> None:
    write_host("  ╭" + ("─" * SUMMARY_WIDTH) + "╮", "DarkCyan")


def write_box_mid() -> None:
    write_host("  ├" + ("─" * SUMMARY_WIDTH) + "┤", "DarkCyan")


def write_box_bottom() -> None:
    write_host("  ╰" + ("─" * SUMMARY_WIDTH) + "╯", "DarkCyan")


def write_box_title(text: str) -> None:
    pad = max(0, SUMMARY_WIDTH - 3 - len(text))
    write_host("  │", "DarkCyan", no_newline=True)
    write_host(f"   {text}", "White", no_newline=True)
    write_host(" " * pad, no_newline=True)
    write_host("│", "DarkCyan")


def write_summary_row(label: str, value: Any, color: str, dim_zero: bool = False) -> None:
    val = str(value)
    lbl = label.ljust(24)
    col = "DarkGray" if (dim_zero and val == "0") else color
    pad = max(0, SUMMARY_WIDTH - 5 - len(lbl) - len(val))
    write_host("  │", "DarkCyan", no_newline=True)
    write_host("   ", no_newline=True)
    write_host("●", col, no_newline=True)
    write_host(" ", no_newline=True)
    write_host(lbl, "Gray", no_newline=True)
    write_host(val, col, no_newline=True)
    write_host(" " * pad, no_newline=True)
    write_host("│", "DarkCyan")


# ===========================================================================
# Main Entry Point
# ===========================================================================
BANNER = r"""
  ███╗   ███╗███████╗ ██████╗ ██╗    ██╗  ███╗   ███╗ ██████╗ ██████╗
  ████╗ ████║██╔════╝██╔═══██╗██║    ██║  ████╗ ████║██╔═══██╗██╔══██╗
  ██╔████╔██║█████╗  ██║   ██║██║ █╗ ██║  ██╔████╔██║██║   ██║██║  ██║
  ██║╚██╔╝██║██╔══╝  ██║   ██║██║███╗██║  ██║╚██╔╝██║██║   ██║██║  ██║
  ██║ ╚═╝ ██║███████╗╚██████╔╝╚███╔███╔╝  ██║ ╚═╝ ██║╚██████╔╝██████╔╝
  ╚═╝     ╚═╝╚══════╝ ╚═════╝  ╚══╝╚══╝   ╚═╝     ╚═╝ ╚═════╝ ╚═════╝

   █████╗ ███╗   ██╗ █████╗ ██╗   ██╗   ██╗███████╗███████╗██████╗
  ██╔══██╗████╗  ██║██╔══██╗██║   ╚██╗ ██╔╝╚══███╔╝██╔════╝██╔══██╗
  ███████║██╔██╗ ██║███████║██║    ╚████╔╝   ███╔╝ █████╗  ██████╔╝
  ██╔══██║██║╚██╗██║██╔══██║██║     ╚██╔╝   ███╔╝  ██╔══╝  ██╔══██╗
  ██║  ██║██║ ╚████║██║  ██║███████╗ ██║   ███████╗███████╗██║  ██║
  ╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚══════╝ ╚═╝   ╚══════╝╚══════╝╚═╝  ╚═╝

                         \    /\
                          )  ( ')
                         (  /  )
                          \(__)|
"""


def main() -> int:
    clear_screen()
    write_host(BANNER, "Cyan")
    write_host("")
    write_host("                Made with ", "Gray", no_newline=True)
    write_host("♥ ", "Red", no_newline=True)
    write_host("by ", "Gray", no_newline=True)
    write_host("MeowTonynoh", "Cyan")
    write_host("")
    write_host("━" * 76, "DarkCyan")
    write_host("")

    state = ScanState(None)

    try:
        return _run_main(state)
    finally:
        if state.archive_temp:
            shutil.rmtree(state.archive_temp, ignore_errors=True)


def _run_main(state: ScanState) -> int:
    write_host("Select scan scope:", "White")
    write_host("  1) ", "Cyan", no_newline=True)
    write_host("Whole system (jars + .zip/.tar.gz/.rar/.mcpack archives + trash)", "DarkGray")
    write_host("  2) ", "Cyan", no_newline=True)
    write_host("Launchers only (PrismLauncher + Lunar + .minecraft)", "DarkGray")
    def_path = get_default_custom_path()
    write_host("  3) ", "Cyan", no_newline=True)
    write_host("Custom folder ", "DarkGray", no_newline=True)
    write_host(f"(default: {def_path})", "DarkGray")
    write_host("Choice [3]: ", "White", no_newline=True)
    try:
        scope_choice = input().strip() or "3"
    except EOFError:
        scope_choice = "3"
    write_host("")

    mods_path: Optional[str] = None
    if scope_choice == "1":
        state.scan_mode = "system"
    elif scope_choice == "2":
        state.scan_mode = "launchers"
    else:
        state.scan_mode = "custom"
        write_host("Enter path to the mods folder: ", no_newline=True)
        write_host("(press Enter to auto-detect)", "DarkGray")
        try:
            mods_path = input("PATH: ").strip().strip('"').strip("'")
        except EOFError:
            mods_path = ""
        write_host("")
        if not mods_path:
            write_host("🔎 Auto-detecting mods folder from running Minecraft...", "Cyan")
            mods_path = resolve_mods_folder()
            write_host("")
            if not mods_path:
                mods_path = def_path
                write_host("Using default ", no_newline=True)
                write_host(mods_path, "White")
                write_host("")
        else:
            mods_path = os.path.expanduser(mods_path)

        if not os.path.isdir(mods_path):
            if mods_path == def_path and def_path != get_default_minecraft_mods():
                fallback = get_default_minecraft_mods()
                if os.path.isdir(fallback):
                    mods_path = fallback
        if not os.path.isdir(mods_path):
            write_host("❌ Invalid Path!", "Red")
            write_host("The directory does not exist or is not accessible.", "Yellow")
            write_host("")
            write_host(f"Tried to access: {mods_path}", "Gray")
            write_host("")
            write_host("Press any key to exit...", "Gray")
            wait_any_key()
            return 1

    default_threads = 12 if state.scan_mode == "system" else (6 if state.scan_mode == "launchers" else 1)
    try:
        thread_input = input(f"Threads for scan passes 2-4 (1-64, default {default_threads}): ").strip()
    except EOFError:
        thread_input = ""
    if not thread_input:
        state.thread_count = default_threads
    else:
        try:
            state.thread_count = max(1, min(64, int(thread_input)))
        except ValueError:
            state.thread_count = default_threads

    write_host("")
    if state.scan_mode == "system":
        write_host("📁 Scan scope: whole system (trash included)", "Green")
    elif state.scan_mode == "launchers":
        write_host("📁 Scan scope: PrismLauncher + Lunar + .minecraft", "Green")
    else:
        write_host(f"📁 Scanning directory: {mods_path}", "Green")
    write_host(f"🧵 Threads: {state.thread_count}", "DarkGray")
    write_host("")

    # Show Minecraft uptime if running
    mc_procs = get_minecraft_java_targets()
    if mc_procs and mc_procs[0]["Start"] != datetime.datetime.min:
        mp = mc_procs[0]
        start_time = mp["Start"]
        delta = datetime.datetime.now() - start_time
        total_secs = max(0, int(delta.total_seconds()))
        hrs, rem = divmod(total_secs, 3600)
        mins, secs = divmod(rem, 60)
        write_host("🕒 { Minecraft Uptime }", "DarkCyan")
        write_host(f"   {mp['Name']} PID {mp['Pid']} started at {start_time.strftime('%Y-%m-%d %H:%M:%S')}", "Gray")
        write_host(f"   Running for: {hrs}h {mins}m {secs}s", "Gray")
        write_host("")

    # Fetch trusted authors' project IDs
    trusted_project_ids: Set[str] = set()
    for author in TRUSTED_AUTHORS:
        trusted_project_ids.update(get_modrinth_user_project_ids(author))

    # Collect JAR files
    try:
        if state.scan_mode == "system":
            add_system_jars(state)
        elif state.scan_mode == "launchers":
            found_dirs = 0
            for d in get_launcher_mod_dirs():
                if os.path.isdir(d):
                    write_host(f"   • {d}", "Gray")
                    collect_mods_dir_jars(state, d, recurse=False)
                    found_dirs += 1
            if found_dirs == 0:
                write_host("   (no launcher mod folders found)", "Yellow")
        else:
            collect_mods_dir_jars(state, mods_path or "", recurse=True)
    except Exception as exc:
        write_host(f"❌ Error accessing directory: {exc}", "Red")
        write_host("Press any key to exit...", "Gray")
        wait_any_key()
        return 1

    jar_files = list(state.jar_files)
    scan_where = (
        "the whole system" if state.scan_mode == "system"
        else "launcher mod folders" if state.scan_mode == "launchers"
        else (mods_path or "")
    )

    if not jar_files:
        write_host(f"⚠️  No JAR files found in: {scan_where}", "Yellow")
        write_host("Press any key to exit...", "Gray")
        wait_any_key()
        return 0

    file_word = "file" if len(jar_files) == 1 else "files"
    write_host(f"🔍 Found {len(jar_files)} JAR {file_word} to analyze", "Green")
    write_host("")

    total_files = len(jar_files)
    mod_word = "mod" if total_files == 1 else "mods"

    # Pass 1 — Hashing + Modrinth + Megabase
    write_host("🔍 Pass 1 — Hash verification (Modrinth + Megabase)...", "Cyan")
    hashes: Dict[str, Optional[str]] = {}
    sha512s: Dict[str, Optional[str]] = {}
    dedup_keys: Dict[str, Optional[str]] = {}
    for idx, jar in enumerate(jar_files, 1):
        sp = SPINNER_FRAMES[idx % len(SPINNER_FRAMES)]
        show_name = (
            state.get_full_display(jar["FullName"], jar["Name"])
            if state.scan_mode in ("system", "launchers") else jar["Name"]
        )
        write_status_line(f"[{sp}] Hashing: {idx}/{total_files} - {show_name}", "Yellow")
        fh = get_file_hashes(jar["FullName"])
        hashes[jar["FullName"]] = fh["sha1"] if fh else None
        sha512s[jar["FullName"]] = fh["sha512"] if fh else None
        dedup_keys[jar["FullName"]] = f"{fh['size']}:{fh['sha512']}" if fh else None
    clear_status_line()

    # Dedupe only for system / launcher scans (keyed by exact byte size + SHA-512 to prevent SHA-1 collisions)
    if state.scan_mode in ("system", "launchers"):
        kept: List[Dict[str, str]] = []
        for jar in jar_files:
            full = jar["FullName"]
            dk = dedup_keys.get(full)
            if dk:
                if dk in state.hash_primary:
                    primary = state.hash_primary[dk]
                    if primary != full:
                        state.path_dupes.setdefault(primary, []).append(full)
                        state.duplicate_jars.add(full)
                        state.duplicate_count += 1
                        continue
                else:
                    state.hash_primary[dk] = full
            kept.append(jar)
        if state.duplicate_count > 0:
            jar_files = kept
            total_files = len(jar_files)
            mod_word = "mod" if total_files == 1 else "mods"
            dup_word = "duplicate" if state.duplicate_count == 1 else "duplicates"
            write_host(f"   ↺ Merged {state.duplicate_count} {dup_word} with identical SHA-512", "DarkGray")

    write_status_line("[⣾] Querying Modrinth (bulk)...", "Yellow")
    mr_map = get_modrinth_bulk([hashes[j["FullName"]] for j in jar_files if hashes.get(j["FullName"])])
    clear_status_line()

    mega_items = [
        {"Hash": hashes[j["FullName"]].upper(), "Path": j["FullName"]}
        for j in jar_files
        if hashes.get(j["FullName"]) and hashes[j["FullName"]] not in mr_map
    ]
    mega_results = run_megabase_parallel(mega_items, state.thread_count)
    mega_by_path = {mega_items[i]["Path"]: mega_results[i] for i in range(len(mega_items))}

    verified_mods: List[Dict[str, Any]] = []
    blacklisted_mods: List[Dict[str, Any]] = []
    unknown_mods: List[Dict[str, Any]] = []
    suspicious_mods: List[Dict[str, Any]] = []
    bypass_mods: List[Dict[str, Any]] = []
    obfuscated_mods: List[Dict[str, Any]] = []
    chance_mods: List[Dict[str, Any]] = []
    failed_mods: List[Dict[str, Any]] = []

    trusted_files: Set[str] = set()
    whitelisted_files: Set[str] = set()
    high_dl_files: Set[str] = set()
    extra_flags: Dict[str, List[str]] = {}
    rel_by_path: Dict[str, str] = {}
    blacklisted_paths: Set[str] = set()
    info_by_path: Dict[str, Dict[str, Any]] = {}

    for jar in jar_files:
        full = jar["FullName"]
        h = hashes.get(full)
        rel = (
            state.get_full_display(full, jar["Name"])
            if state.scan_mode in ("system", "launchers")
            else get_rel_name(full, mods_path)
        )
        rel_by_path[full] = rel

        mr = mr_map.get(h) if h else None
        d = resolve_jar_trust(full, h, mr, mega_by_path.get(full), trusted_project_ids, sha512=sha512s.get(full))
        if d["ExtraFlags"]:
            extra_flags[full] = list(d["ExtraFlags"])
        info_by_path[full] = {"ModName": d["ModName"], "Info": d["Info"]}

        bl_reasons = get_blacklist_reasons(
            file_path=full, slug=d["Slug"], mod_name=d["ModName"],
            project_id=str(mr["Id"]) if mr and mr.get("Id") else None,
        )
        if bl_reasons:
            blacklisted_paths.add(full)
            blacklisted_mods.append({
                "ModName": d["ModName"], "FileName": rel, "FilePath": full,
                "Flags": bl_reasons, "Info": d["Info"],
            })

        entry = {
            "ModName": d["ModName"],
            "FileName": rel,
            "FilePath": full,
            "Info": d["Info"],
            "AutoWhitelist": d["Auto"],
            "Note": d["Note"],
        }
        if d["Class"] == "Trusted":
            trusted_files.add(full)
            if full not in blacklisted_paths:
                verified_mods.append(entry)
        elif d["Class"] == "Chance":
            chance_mods.append({
                "ModName": d["ModName"], "Slug": d["Slug"], "Downloads": d["Downloads"],
                "FileName": rel, "FilePath": full, "Info": d["Info"],
            })
        elif d["Class"] == "Verified":
            if d["SkipDeep"]:
                whitelisted_files.add(full)
            if d["SkipObf"]:
                high_dl_files.add(full)
            if full not in blacklisted_paths:
                verified_mods.append(entry)
        else:
            unknown_mods.append({"FileName": rel, "FilePath": full})

    # Passes 2, 3, 4
    scan_items = [
        {
            "Path": j["FullName"],
            "Name": j["FullName"],
            "SkipDeep": j["FullName"] in whitelisted_files,
            "SkipObf": j["FullName"] in high_dl_files,
        }
        for j in jar_files if j["FullName"] not in trusted_files
    ]
    scan_count = len(scan_items)
    scan_word = "mod" if scan_count == 1 else "mods"
    skipped_trusted = total_files - scan_count
    skip_note = f" ({skipped_trusted} trusted skipped)" if skipped_trusted > 0 else ""
    write_host(f"🔬 Pass 2 — Deep-scanning {scan_count} {scan_word}{skip_note} (incl. every nested archive)...", "Cyan")
    write_host(f"🛡️  Pass 3 — Bypass/injection scan on {scan_count} {scan_word}...", "Magenta")
    write_host(f"🔎 Pass 4 — Obfuscation analysis on {scan_count} {scan_word}...", "DarkCyan")
    scan_results = invoke_scan_parallel(scan_items, state.thread_count)

    for ri, item in enumerate(scan_items):
        r = scan_results[ri]
        path = item["Path"]
        rel = rel_by_path[path]
        if not r or r.get("Failed"):
            fail_msg = (r.get("Error") if r else None) or "no result returned"
            failed_mods.append({
                "FileName": rel,
                "FilePath": path,
                "Flags": [f"Scan failed — file was NOT analyzed: {fail_msg}"],
            })
            verified_mods = [v for v in verified_mods if v["FilePath"] != path]
            continue

        flagged_now = False
        m = r.get("Mod")
        if m and (m["Patterns"] or m["Strings"] or m["Fullwidth"]):
            suspicious_mods.append({
                "FileName": rel, "FilePath": path,
                "Patterns": m["Patterns"], "Strings": m["Strings"], "Fullwidth": m["Fullwidth"],
                "PatternLocations": m.get("PatternLocations") or {},
                "StringLocations": m.get("StringLocations") or {},
                "FullwidthLocations": m.get("FullwidthLocations") or {},
            })
            flagged_now = True

        bf = list(r.get("Bypass") or []) + extra_flags.get(path, [])
        if bf:
            bypass_mods.append({"FileName": rel, "FilePath": path, "Flags": bf})
            flagged_now = True

        of = list(r.get("Obf") or [])
        if of and not flagged_now:
            obfuscated_mods.append({"FileName": rel, "FilePath": path, "Flags": of})
            flagged_now = True

        if path not in blacklisted_paths:
            bl_int = get_blacklist_reasons(
                file_path=path, mod_ids=r.get("ModIds") or [], entry_paths=r.get("EntryPaths") or [],
            )
            if bl_int:
                blacklisted_paths.add(path)
                ib = info_by_path.get(path) or {}
                blacklisted_mods.append({
                    "ModName": ib.get("ModName") or os.path.splitext(os.path.basename(path))[0],
                    "FileName": rel, "FilePath": path, "Flags": bl_int, "Info": ib.get("Info"),
                })
                flagged_now = True

        if flagged_now:
            verified_mods = [v for v in verified_mods if v["FilePath"] != path]

    write_host("\r" + (" " * 100) + "\r", no_newline=True)
    write_host("")

    already_scanned = {os.path.realpath(j["FullName"]) for j in jar_files}

    # Pass 5 — Interactive JVM scan
    jvm_jar_res = new_jar_result_set()
    jvm_flags: List[Dict[str, Any]] = []
    jvm_issues = 0
    jvm_ran = False

    if read_yes_no("Do u wanna analyze the jvm flags? Y/N"):
        jvm_targets = select_java_targets()
        if jvm_targets:
            jvm_ran = True
            write_host("⚡ Pass 5 — Scanning JVM arguments (agents, injections, cheat patterns)...", "DarkYellow")
            jvm_flags = invoke_jvm_scan(jvm_targets)
            jvm_issues = sum(1 for f in jvm_flags if f["Issue"])
            if jvm_issues > 0:
                write_host("   ⚠️  JVM issues found!", "Yellow")
            else:
                write_host("   ✓  JVM looks clean", "DarkGray")
            jvm_jar_paths = [p for p in get_jvm_jar_paths(jvm_targets) if os.path.realpath(p) not in already_scanned]
            if jvm_jar_paths:
                write_host(f"   Verifying {len(jvm_jar_paths)} jar(s) referenced by the JVM arguments...", "DarkGray")
                jvm_jar_res = invoke_jar_pipeline(jvm_jar_paths, state.thread_count, trusted_project_ids)
                jvm_issues += get_jar_result_issues(jvm_jar_res)
    write_host("")

    # Pass 6 — Interactive Handle scan
    handle_ran = False
    handle_overview: List[Dict[str, Any]] = []
    handle_flagged: List[Dict[str, Any]] = []
    handle_res = new_jar_result_set()

    if read_yes_no("Do u wanna analyze the handles? Y/N"):
        handle_targets = select_java_targets()
        if handle_targets:
            handle_ran = True
            write_host("🧲 Pass 6 — Scanning process handles (loaded jars + same detection as mods)...", "DarkYellow")
            handle_data = invoke_handle_scan(handle_targets)

            extra_jars: "OrderedDict[str, bool]" = OrderedDict()
            for hd in handle_data:
                jar_paths = [p for p in hd["Paths"] if test_jar_candidate(os.path.basename(p))]
                in_mods = 0
                lib_skipped = 0
                queued = 0
                for p in hd["Paths"]:
                    hits = get_text_hits(p)
                    if hits:
                        handle_flagged.append({"Pid": hd["Pid"], "Name": hd["Name"], "Path": p, "Hits": hits})
                for jp in jar_paths:
                    rp = os.path.realpath(jp)
                    if rp in already_scanned:
                        in_mods += 1
                        continue
                    if HANDLE_SKIP_LIBRARIES and re.search(r"[/\\](libraries|runtime|jre|jdk)[/\\]", jp):
                        lib_skipped += 1
                        continue
                    if rp not in extra_jars:
                        extra_jars[rp] = True
                        queued += 1
                handle_overview.append({
                    "Pid": hd["Pid"], "Name": hd["Name"], "Total": len(hd["Paths"]),
                    "Jars": len(jar_paths), "InMods": in_mods, "LibSkipped": lib_skipped,
                    "Queued": queued, "Diag": hd["Diag"],
                })

            if extra_jars:
                write_host(f"   Verifying {len(extra_jars)} jar(s) found in handles...", "DarkGray")
                handle_res = invoke_jar_pipeline(list(extra_jars.keys()), state.thread_count, trusted_project_ids)

            h_issues = len(handle_flagged) + get_jar_result_issues(handle_res)
            if h_issues > 0:
                write_host("   ⚠️  Handle issues found!", "Yellow")
            else:
                write_host("   ✓  Handles look clean", "DarkGray")
    write_host("")

    # Pass 7 — Download source tracing for unknown mods
    sources: Dict[str, Dict[str, Any]] = {}
    if unknown_mods:
        uword = "mod" if len(unknown_mods) == 1 else "mods"
        write_host(f"🧭 Pass 7 — Tracing download source of {len(unknown_mods)} unknown {uword}...", "DarkCyan")
        source_root = mods_path if (state.scan_mode == "custom" and mods_path) else tempfile.gettempdir()
        sources = resolve_unknown_sources(unknown_mods, source_root)

    write_host("\r" + (" " * 100) + "\r", no_newline=True)

    # Render report sections
    if verified_mods:
        write_section_header("VERIFIED MODS", len(verified_mods), "Green", "Green")
        for mod in verified_mods:
            write_verified_line(mod, mod["FileName"])
        write_host("")

    if chance_mods:
        write_section_header("MODRINTH METHOD CHANCE", len(chance_mods), "Cyan", "Cyan")
        for mod in chance_mods:
            write_chance_card(mod)

    if unknown_mods:
        write_section_header("UNKNOWN MODS", len(unknown_mods), "Yellow", "Yellow")
        write_unknown_boxes(unknown_mods, sources)

    if blacklisted_mods:
        write_section_header("BLACKLISTED MODS", len(blacklisted_mods), "Yellow", "Yellow")
        for mod in blacklisted_mods:
            write_blacklisted_card(mod)

    if suspicious_mods:
        write_section_header("SUSPICIOUS MODS", len(suspicious_mods), "Red", "Red")
        for mod in suspicious_mods:
            write_suspicious_card(mod)

    if bypass_mods:
        write_section_header("BYPASS / INJECTION DETECTED", len(bypass_mods), "Magenta", "Magenta")
        for mod in bypass_mods:
            write_injection_card(mod)

    if obfuscated_mods:
        write_section_header("OBFUSCATED MODS", len(obfuscated_mods), "DarkYellow", "Yellow")
        for mod in obfuscated_mods:
            write_obfuscation_card(mod)

    if failed_mods:
        write_section_header("SCAN FAILED", len(failed_mods), "Red", "Red")
        for mod in failed_mods:
            write_card_header("SCAN FAILED", mod["FileName"], "DarkRed")
            write_flag_list(mod["Flags"], "Red")

    if jvm_flags:
        write_section_header("JVM / RUNTIME INJECTION", len(jvm_flags), "Yellow", "Yellow")
        by_pid: "OrderedDict[Any, List[Dict[str, Any]]]" = OrderedDict()
        for f in jvm_flags:
            by_pid.setdefault(f["Pid"], []).append(f)
        for pid_key, grp in by_pid.items():
            first = grp[0]
            write_card_header("JVM", f"{first['Name']} (PID {pid_key})", "Yellow")
            for f in grp:
                write_host("    ", no_newline=True)
                write_host("● ", f["Color"], no_newline=True)
                if f["Arg"]:
                    write_wrapped(f["Arg"], indent=6, color="White", inline=True)
                else:
                    write_host("Process not inspectable", "White")
                if f["Desc"]:
                    write_host(f"      {f['Desc']}", "Gray")
            write_host("")
            write_divider()

    if jvm_ran:
        write_jar_result_sections(jvm_jar_res, "JVM JARS")

    if handle_ran:
        write_section_header("PROCESS HANDLES", len(handle_overview), "Cyan", "Cyan")
        for ov in handle_overview:
            write_card_header("HANDLES", f"{ov['Name']} (PID {ov['Pid']})", "Cyan")
            if ov["Total"] == 0:
                write_host("    ● ", "DarkYellow", no_newline=True)
                write_host("No file handles could be read", "White")
                write_host("      try running with sudo or check process permissions", "Gray")
            else:
                write_host("    ● ", "Cyan", no_newline=True)
                write_host(f"{ov['Total']} file handles, {ov['Jars']} jar handles", "White")
                write_host(
                    f"      {ov['InMods']} already covered by the mods scan, {ov['LibSkipped']} library jars skipped, "
                    f"{ov['Queued']} extra jars deep-scanned", "Gray"
                )
            if ov["Diag"]:
                write_host(f"      note: {ov['Diag']}", "DarkYellow")
            for hf in [x for x in handle_flagged if x["Pid"] == ov["Pid"]]:
                write_host("    ", no_newline=True)
                write_host("● ", "Red", no_newline=True)
                write_wrapped(hf["Path"], indent=6, color="White", inline=True)
                write_host(f"      matches: {', '.join(hf['Hits'])}", "Red")
            write_host("")
            write_divider()
        write_jar_result_sections(handle_res, "HANDLES", info_for_clean=True)

    # Summary Box
    write_host("")
    write_box_top()
    write_box_title("SUMMARY")
    write_box_mid()
    write_summary_row("Total files scanned", total_files, "White")
    if state.duplicate_count > 0:
        write_summary_row("Duplicates merged", state.duplicate_count, "DarkGray", dim_zero=True)
    write_summary_row("Verified mods", len(verified_mods), "Green")
    write_summary_row("Blacklisted mods", len(blacklisted_mods), "Yellow", dim_zero=True)
    write_summary_row("Modrinth chance", len(chance_mods), "Cyan", dim_zero=True)
    write_summary_row("Unknown mods", len(unknown_mods), "Yellow", dim_zero=True)
    write_summary_row("Suspicious mods", len(suspicious_mods), "Red", dim_zero=True)
    write_summary_row("Bypass / injected", len(bypass_mods), "Magenta", dim_zero=True)
    write_summary_row("Obfuscated mods", len(obfuscated_mods), "Yellow", dim_zero=True)
    write_summary_row("Scan failed", len(failed_mods), "Red", dim_zero=True)
    if jvm_ran:
        write_summary_row("JVM issues", jvm_issues, "Yellow", dim_zero=True)
    else:
        write_summary_row("JVM issues", "skipped", "DarkGray")
    if handle_ran:
        write_summary_row("Handle issues", len(handle_flagged) + get_jar_result_issues(handle_res), "Yellow", dim_zero=True)
        write_summary_row("Handle info (no detections)", get_jar_info_count(handle_res), "Cyan", dim_zero=True)
    else:
        write_summary_row("Handle issues", "skipped", "DarkGray")
    write_box_bottom()

    # Save results file (fork requirement: ~/ss/MeowModResults.txt on Linux/macOS)
    try:
        lines: List[str] = [
            "Meow Mod Analyzer - Results",
            f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"Scan scope: {state.scan_mode}",
            f"Scanned: {scan_where}",
            "",
            "SUMMARY",
            f"Total files scanned: {total_files}",
        ]
        if state.duplicate_count > 0:
            lines.append(f"Duplicates merged:   {state.duplicate_count}")
        lines.extend([
            f"Verified mods:       {len(verified_mods)}",
            f"Blacklisted mods:    {len(blacklisted_mods)}",
            f"Modrinth chance:     {len(chance_mods)}",
            f"Unknown mods:        {len(unknown_mods)}",
            f"Suspicious mods:     {len(suspicious_mods)}",
            f"Bypass/injected:     {len(bypass_mods)}",
            f"Obfuscated mods:     {len(obfuscated_mods)}",
            f"Scan failed:         {len(failed_mods)}",
        ])

        if verified_mods:
            lines.extend(["", "VERIFIED MODS"])
            for mod in verified_mods:
                lines.append(f"✓ {mod['ModName']} -> {state.get_full_display(mod.get('FilePath'), mod['FileName'])}")
                for ex in state.get_extra_paths(mod.get("FilePath")):
                    lines.append(f"  ↳ {state.get_full_display_for_path(ex)}")

        if chance_mods:
            lines.extend(["", "MODRINTH CHANCE"])
            for mod in chance_mods:
                lines.append(f"~ {mod['ModName']} -> {state.get_full_display(mod.get('FilePath'), mod['FileName'])}")
                for ex in state.get_extra_paths(mod.get("FilePath")):
                    lines.append(f"  ↳ {state.get_full_display_for_path(ex)}")

        if unknown_mods:
            lines.extend(["", "UNKNOWN MODS"])
            no_trace = "? (no download trace)"
            unk_groups: Dict[str, List[Dict[str, Any]]] = {}
            for mod in unknown_mods:
                si = sources.get(mod["FileName"])
                src = (si.get("Display") or si.get("Label")) if si else None
                key = src if src else no_trace
                unk_groups.setdefault(key, []).append(mod)
            unk_order = sorted((k for k in unk_groups if k != no_trace), key=lambda s: s.lower())
            if no_trace in unk_groups:
                unk_order.append(no_trace)
            for src in unk_order:
                grp = unk_groups[src]
                lines.append(f"  [Source: {src} — {len(grp)}]")
                for mod in grp:
                    lines.append(f"  ? {state.get_full_display(mod.get('FilePath'), mod['FileName'])}")
                    for ex in state.get_extra_paths(mod.get("FilePath")):
                        lines.append(f"    ↳ {state.get_full_display_for_path(ex)}")
                lines.append("")

        if blacklisted_mods:
            lines.extend(["", "BLACKLISTED MODS"])
            for mod in blacklisted_mods:
                lines.append(f"! {mod['ModName']} -> {state.get_full_display(mod.get('FilePath'), mod['FileName'])}")
                for ex in state.get_extra_paths(mod.get("FilePath")):
                    lines.append(f"  ↳ {state.get_full_display_for_path(ex)}")
                for fl in mod.get("Flags") or []:
                    lines.append(f"  {fl}")

        if suspicious_mods:
            lines.extend(["", "SUSPICIOUS MODS"])
            for mod in suspicious_mods:
                lines.append(f"! {state.get_full_display(mod.get('FilePath'), mod['FileName'])}")
                for ex in state.get_extra_paths(mod.get("FilePath")):
                    lines.append(f"  ↳ {state.get_full_display_for_path(ex)}")
                pat_locs = mod.get("PatternLocations") or {}
                str_locs = mod.get("StringLocations") or {}
                fw_locs = mod.get("FullwidthLocations") or {}
                for p in sorted(set(mod.get("Patterns") or [])):
                    loc = format_match_locations(pat_locs, p, max_items=5)
                    lines.append(f"  Pattern: {p}  [{loc}]" if loc else f"  Pattern: {p}")
                for s in sorted(set(mod.get("Strings") or [])):
                    loc = format_match_locations(str_locs, s, max_items=5)
                    lines.append(f"  String:  {s}  [{loc}]" if loc else f"  String:  {s}")
                for f in sorted(set(mod.get("Fullwidth") or [])):
                    loc = format_match_locations(fw_locs, f, max_items=5)
                    lines.append(f"  Fullwidth: {f}  [{loc}]" if loc else f"  Fullwidth: {f}")

        if bypass_mods:
            lines.extend(["", "BYPASS / INJECTION"])
            for mod in bypass_mods:
                lines.append(f"! {state.get_full_display(mod.get('FilePath'), mod['FileName'])}")
                for ex in state.get_extra_paths(mod.get("FilePath")):
                    lines.append(f"  ↳ {state.get_full_display_for_path(ex)}")
                for fl in mod.get("Flags") or []:
                    lines.append(f"  {fl}")

        if obfuscated_mods:
            lines.extend(["", "OBFUSCATED MODS"])
            for mod in obfuscated_mods:
                lines.append(f"! {state.get_full_display(mod.get('FilePath'), mod['FileName'])}")
                for ex in state.get_extra_paths(mod.get("FilePath")):
                    lines.append(f"  ↳ {state.get_full_display_for_path(ex)}")
                for fl in mod.get("Flags") or []:
                    lines.append(f"  {fl}")

        if failed_mods:
            lines.extend(["", "SCAN FAILED"])
            for mod in failed_mods:
                lines.append(f"! {state.get_full_display(mod.get('FilePath'), mod['FileName'])}")
                for ex in state.get_extra_paths(mod.get("FilePath")):
                    lines.append(f"  ↳ {state.get_full_display_for_path(ex)}")
                for fl in mod.get("Flags") or []:
                    lines.append(f"  {fl}")

        results_dir = os.path.join(os.path.expanduser("~"), "ss")
        os.makedirs(results_dir, exist_ok=True)
        ts = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        results_file = os.path.join(results_dir, f"MeowModResults_{ts}.txt")
        suffix = 2
        while os.path.exists(results_file):
            results_file = os.path.join(results_dir, f"MeowModResults_{ts}_{suffix}.txt")
            suffix += 1
        with open(results_file, "w", encoding="utf-8") as fp:
            fp.write("\n".join(lines) + "\n")
        write_host(f"📝 Results saved to: {results_file}", "DarkGray")
        write_host("")
    except Exception as exc:
        write_host(f"⚠️  Could not write results file: {exc}", "Yellow")

    write_host("")
    write_host("  ✨ Analysis complete! Thanks for using Meow Mod Analyzer 🐱", "Cyan")
    write_host("")
    write_host("  👤 Created by: ", "White", no_newline=True)
    write_host("🌟 ", "Cyan", no_newline=True)
    write_host("Tonynoh", "Cyan")
    write_host("  📱 My Socials: ", "White", no_newline=True)
    write_host("💬 ", "Blue", no_newline=True)
    write_host("Discord  : ", "Blue", no_newline=True)
    write_host("tonyboy90_", "Blue")
    write_host("                 ", no_newline=True)
    write_host("🔗 ", "DarkGray", no_newline=True)
    write_host("GitHub   : ", "DarkGray", no_newline=True)
    write_host("https://github.com/MeowTonynoh", "DarkGray")
    write_host("                 ", no_newline=True)
    write_host("🎥 ", "Red", no_newline=True)
    write_host("YouTube  : ", "Red", no_newline=True)
    write_host("tonynoh-07", "Red")
    write_host("")
    write_host("  " + ("─" * 67), "DarkCyan")
    write_host("")
    write_host("Press any key to exit...", "DarkGray")
    wait_any_key()
    return 0


if __name__ == "__main__":
    sys.exit(main())
MEOW_PYTHON_ENGINE

chmod +x "$ENGINE_PY" 2>/dev/null || true
python3 "$ENGINE_PY" "$@"
