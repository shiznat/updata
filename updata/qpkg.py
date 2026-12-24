"""QNAP qpkg support: catalog parsing, platform detection, enumeration.

App Center apps (qpkgs) are registered in /etc/config/qpkg.conf with an
Install_Path and a Version key — the registry is the reliable source for
installed versions (most qpkg.cfg files carry no version at all).
App Center keeps a local catalog cache at /etc/config/rssdoc/
qpkgcenter_eng.xml — the same feed it checks for updates — with per-app
<version> and per-platform download <location> URLs.

Headless install: `qpkg_cli -m <file>.qpkg` — present on QuTS hero
5.2.11+ (/sbin/qpkg_cli); it queues the install in qpkgd and returns at
once, so the backend polls the registry until the versions move. Older
QTS lacks it, so we fall back to leaving the downloaded file and pointing
at App Center → Install Manually. The App Center catalog <location>
serves a zip wrapping the real .qpkg — extract before installing.

Platform detection follows the sherpa project's convention:
  uname -m  +  getcfg '' Platform -f /etc/platform.conf
  x86_64 -> i64 | i686/x86 -> i86 | aarch64 -> a64
  armv7l + ARM_MS -> a31 | armv7l + ARM_AL -> a41 | armv5tel -> a19
"""

import re

LOCAL_CATALOG = "/etc/config/rssdoc/qpkgcenter_eng.xml"
PLATFORM_CMD = "/sbin/getcfg '' Platform -d undefined -f /etc/platform.conf 2>/dev/null"
ARCH_CMD = "uname -m"

# One shell command: for each section in qpkg.conf, resolve Install_Path,
# read the version from qpkg.conf (qpkg.cfg Version/QPKG_VER as fallback)
# and the display name from qpkg.cfg, emit name|path|version|display.
QPKG_LIST_CMD = (
    "for s in $(sed -n 's/^\\[\\(.*\\)\\]$/\\1/p' /etc/config/qpkg.conf 2>/dev/null); do "
    'p=$(/sbin/getcfg "$s" Install_Path -d "" -f /etc/config/qpkg.conf 2>/dev/null); '
    '[ -n "$p" ] || continue; '
    'v=$(/sbin/getcfg "$s" Version -d "" -f /etc/config/qpkg.conf 2>/dev/null); '
    '[ -n "$v" ] || v=$(sed -n "s/^Version=//p" "$p/qpkg.cfg" 2>/dev/null | head -1 | tr -d \'"\'); '
    """[ -n "$v" ] || v=$(sed -n "s/^QPKG_VER=//p" "$p/qpkg.cfg" 2>/dev/null | head -1 | tr -d '"'); """
    'n=$(/sbin/getcfg "$s" Display_Name -d "" -f /etc/config/qpkg.conf 2>/dev/null); '
    """[ -n "$n" ] || n=$(sed -n "s/^QPKG_DISPLAY_NAME=//p" "$p/qpkg.cfg" 2>/dev/null | head -1 | tr -d '"'); """
    '[ -n "$n" ] || n="$s"; '
    'echo "$s|$p|$v|$n"; '
    "done"
)

# architecture tokens used to match catalog <platform> entries
ARCH_TOKENS = {
    "i64": ("x86_64", "TS-NASX86"),
    "i86": ("i686",),
    "a64": ("aarch64",),
    "a41": ("arm-x41", "TS-X41"),
    "a31": ("arm-x31", "TS-X31"),
    "a19": ("arm-x19", "TS-ARM-X19"),
}


def detect_arch(uname_m: str, platform: str) -> str:
    """Map uname -m + /etc/platform.conf Platform to a qpkg arch token."""
    if uname_m == "x86_64":
        return "i64"
    if uname_m in ("i686", "i586", "x86"):
        return "i86"
    if uname_m == "aarch64":
        return "a64"
    if uname_m == "armv7l":
        if "ARM_AL" in platform:
            return "a41"
        # ARM_MS (or unknown platform) -> 32-bit ARM Marvell family
        return "a31"
    if uname_m == "armv5tel":
        return "a19"
    return "unknown"


def parse_catalog(xml_text: str) -> dict:
    """Parse a qpkgcenter XML into {internalName: {name, version, locations}}."""
    out: dict = {}

    def tag(t: str, block: str) -> str:
        m = re.search(
            rf"<{t}>\s*(?:<!\[CDATA\[(.*?)\]\]>|(.*?))\s*</{t}>", block, re.S
        )
        if not m:
            return ""
        return (m.group(1) if m.group(1) is not None else m.group(2) or "").strip()

    for m in re.finditer(r"<item>(.*?)</item>", xml_text, re.S):
        item = m.group(1)
        internal = tag("internalName", item)
        if not internal:
            continue
        locs: dict = {}
        for pm in re.finditer(r"<platform>(.*?)</platform>", item, re.S):
            pid = tag("platformID", pm.group(1))
            loc = tag("location", pm.group(1))
            if pid and loc:
                locs[pid] = loc
        out[internal] = {
            "name": tag("name", item) or internal,
            "version": tag("version", item),
            "locations": locs,
        }
    return out


def pick_location(locations: dict, arch: str) -> str | None:
    """Choose the download URL matching the NAS architecture."""
    tokens = ARCH_TOKENS.get(arch, ())
    for pid, loc in locations.items():
        for t in tokens:
            if t.lower() in pid.lower() or t.lower() in loc.lower():
                return loc
    if len(locations) == 1:
        return next(iter(locations.values()))
    return None