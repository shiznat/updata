"""Smoke tests for updata — no pytest required.

Run:  .venv/bin/python tests/test_smoke.py

Covers:
  1. apt list parser (synthetic + security detection)
  2. upgrade command builders
  3. QNAP backend: firmware check (getcfg + live-update XML), firmware
     upgrade via update.sh, the Update-all expansion (listed items only)
  4. History: SQLite record/recent + summaries
  5. Full app flow through Flask's test client with a fake SSH layer:
     dashboard -> check -> items -> reboot-required state -> upgrade ->
     history panel -> reboot job with wait-for-recovery -> guards,
     plus a qnap host end to end.
  6. Host management: store persistence, add/edit/delete via the UI,
     validation, password-keep semantics, delete-while-running guard.
"""

import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import updata.ssh as ssh_mod  # noqa: E402
from updata import apt  # noqa: E402
from updata.backends import UpdateItem, get_backend  # noqa: E402
from updata.hosts import Host, load_hosts  # noqa: E402

REAL_SSHHOST = ssh_mod.SSHHost  # captured before tests monkey-patch it

# ---------------------------------------------------------------- fixtures ---

SAMPLE_APT_LIST = """\
Listing...
acl/jammy-upgrade 2.3.1-3 amd64 [upgradable from: 2.3.1-2]
bash/jammy-security 5.1-6ubuntu1.1 amd64 [upgradable from: 5.1-6ubuntu1]
libssl3/jammy-updates 3:3.0.2-0ubuntu1.10 amd64 [upgradable from: 3:3.0.2-0ubuntu1.9]
openssl/jammy-security 3:3.0.2-0ubuntu1.10 amd64 [upgradable from: 3:3.0.2-0ubuntu1.9]
pve-manager/bookworm 8.2.7 amd64 [upgradable from: 8.2.6]
"""

QNAP_XML = """\
<updates>
  <firmware version="5.2.10" model="TS-253E"/>
  <firmware version="5.2.11" model="TS-253E"/>
  <firmware version="5.2.12" model="TS-253E"/>
  <firmware version="6.0.3" model="TS-253E"/>
</updates>
"""

QPKG_CATALOG_XML = """<?xml version="1.0" encoding="UTF-8"?>
<plugins>
  <cachechk>20260101000000</cachechk>
  <item>
    <name><![CDATA[Plex Media Server]]></name>
    <internalName>PlexMediaServer</internalName>
    <version>1.42.0</version>
    <platform>
      <platformID>TS-X31</platformID>
      <location>https://download.qnap.com/QPKG/PlexMediaServer_1.42.0_arm-x31.qpkg</location>
    </platform>
    <platform>
      <platformID>TS-NASX86</platformID>
      <location>https://download.qnap.com/QPKG/PlexMediaServer_1.42.0_x86_64.qpkg</location>
    </platform>
  </item>
  <item>
    <name><![CDATA[HBS 3]]></name>
    <internalName>HBS3</internalName>
    <version>5.2.3</version>
    <platform>
      <platformID>TS-X31</platformID>
      <location>https://download.qnap.com/QPKG/HBS3_5.2.3_arm-x31.qpkg</location>
    </platform>
  </item>
  <item>
    <name><![CDATA[Container Station]]></name>
    <internalName>ContainerStation</internalName>
    <version>3.1.4.2954</version>
    <platform>
      <platformID>TS-NASX86</platformID>
      <location>https://download.qnap.com/QPKG/ContainerStation_3.1.4_x86_64.qpkg</location>
    </platform>
  </item>
  <item>
    <name><![CDATA[Notification Center]]></name>
    <internalName>NotificationCenter</internalName>
    <version>1.10.0.3410</version>
    <platform>
      <platformID>TS-X31</platformID>
      <location>https://download.qnap.com/QPKG/NotificationCenter_1.10.0.3410_20261105_x86_64.zip</location>
    </platform>
  </item>
</plugins>
"""

# Plex external feed (https://plex.tv/api/downloads/5.json) — no token needed.
PLEX_FEED_DATA = {
    "nas": {
        "QNAP": {
            "releases": [
                {"build": "linux-x86_64", "version": "1.43.6.11212-fa660d0cd",
                 "url": "https://downloads.plex.tv/plex-media-server-new/1.43.6.11212-fa660d0cd/qnap/PlexMediaServer-1.43.6.11212-fa660d0cd-x86_64.qpkg",
                 "checksum": "4a2003152763950f77ed39a6acb00d7b8fde94cd",
                 "release_date": 1795453056,
                 "label": "Intel/AMD 64-bit (QTS-4.3 and newer)", "distro": "qnap"},
                {"build": "linux-aarch64", "version": "1.43.6.11212-fa660d0cd",
                 "url": "https://downloads.plex.tv/plex-media-server-new/1.43.6.11212-fa660d0cd/qnap/PlexMediaServer-1.43.6.11212-fa660d0cd-aarch64.qpkg",
                 "checksum": "ba0a09795b7554d79ad5e886ee766a42f993b36a",
                 "release_date": 1795453056,
                 "label": "ARMv8 (TS-x28, and TS-x32 Series)", "distro": "qnap"},
                {"build": "linux-armv7hf", "version": "1.43.6.11212-fa660d0cd",
                 "url": "https://downloads.plex.tv/plex-media-server-new/1.43.6.11212-fa660d0cd/qnap/PlexMediaServer-1.43.6.11212-fa660d0cd-armv7hf.qpkg",
                 "checksum": "70c20879587e46b1f097154c60f76b4104092fdb",
                 "release_date": 1795453056,
                 "label": "ARMv7 (TS-x31, and TS-x31U Series)", "distro": "qnap"},
                {"build": "linux-armv7neon", "version": "1.43.6.11212-fa660d0cd",
                 "url": "https://downloads.plex.tv/plex-media-server-new/1.43.6.11212-fa660d0cd/qnap/PlexMediaServer-1.43.6.11212-fa660d0cd-armv7neon.qpkg",
                 "checksum": "95fc82934756da8a3c7a1b7123f32900b8b74c42",
                 "release_date": 1795453056,
                 "label": "ARMv7 (TS-x31+, TS-x31P, TS-x31P2, TS-x31X, and TS-x31XU Series)",
                 "distro": "qnap"},
            ]
        }
    }
}

STATS_OUTPUT = """\
UPDATA_STATS_V1
cpu  1000 50 300 9000 200 10 5 0 0 0
cpu  1040 52 312 9200 205 10 6 0 0 0
2.10 1.80 1.50 2/350 12345
MemTotal:       16384000 kB
MemAvailable:    8192000 kB
Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/sda1 41287680 29000000 12287680 71% /
tmpfs 2048000 1000 2047000 1% /run
/dev/sda2 1024000 512000 512000 50% /var/lib/vz
//10.0.0.50/config 102400000 47000000 55400000 46% /mnt/ha_config
nas1:/volume1/storage 8124000000 81240000 8042760000 1% /mnt/storage
efivarfs 256 108 144 43% /sys/firmware/efi/efivars

123456.78 999999.00
"""

# the real QNAP df -P shape — QTS system mounts under /mnt/, the tmpfs
# root on "none", an NFS root export (host:/), and the two real volumes
QNAP_STATS_OUTPUT = """\
UPDATA_STATS_V1
cpu  1000 50 300 9000 200 10 5 0 0 0
cpu  1040 52 312 9200 205 10 6 0 0 0
2.10 1.80 1.50 2/350 12345
MemTotal:       16384000 kB
MemAvailable:    8192000 kB
Filesystem 1024-blocks Used Available Capacity Mounted on
none 409600 349260 60340 85% /
/dev/md9 505300 146312 358988 29% /mnt/HDA_ROOT
/dev/mmcblk0p5 7931 46 7885 1% /mnt/boot_config
/dev/md13 426660 397968 28692 93% /mnt/ext
/dev/mapper/vg2-lv1312 2263944 3500 2260444 0% /mnt/pool2
/dev/loop0 55280 19984 35296 36% /mnt/ext/opt/FileStation5
/dev/mapper/cachedev1 1647713384 822311368 824861344 50% /share/CACHEDEV1_DATA
/dev/mapper/cachedev2 23005154644 19866027300 3138586672 86% /share/CACHEDEV2_DATA
10.0.0.53:/ 202948608 117420032 76748800 60% /share/external/.nd/1000/abc
tmpfs 16384 0 16384 0% /share/NFSv=4

123456.78 999999.00
"""

# substring -> (rc, out, err) for qnap-type hosts
QNAP_RESPONSES = [
    ("UPDATA_STATS_V1", (0, STATS_OUTPUT, "")),
    ("getcfg system version", (0, "5.2.10\n", "")),
    ("Build Number", (0, "20240601\n", "")),
    ("Product Model", (0, "TS-253E\n", "")),
    ("Hero Live Update XML",
     (0, "https://update.qnap.com/QTS_HERO_FW_5.2.0.xml\n", "")),
    ("QTS Live Update XML",
     (0, "https://update.qnap.com/QTS_FW_5.2.0.xml\n", "")),
    ("ln -sf", (0, "", "")),
    ("update.sh", (0, "Flashing firmware...\nUpdate done.\n", "")),
    ("uname -m", (0, "armv7l\n", "")),
    ("platform.conf", (0, "ARM_MS\n", "")),
    ("rssdoc/qpkgcenter", (0, QPKG_CATALOG_XML, "")),
    ("unzip -o -q", (0, "EX_OK\n", "")),
    ("*.img", (0, "/share/CACHEDEV1_DATA/.updata/TS-X53E_20260101-h5.2.12.3600.img\n", "")),
    ("Install_Path", (0, "", "")),  # stateful listing, handled in _match
]

APT_RESPONSES = [
    ("UPDATA_STATS_V1", (0, STATS_OUTPUT, "")),
    ("echo updata-ok", (0, "updata-ok\nfakehost\n", "")),
    (apt.LIST_CMD, (0, SAMPLE_APT_LIST, "")),
    (apt.REBOOT_CHECK, (0, "reboot required\n", "")),
    (apt.REBOOT_PKGS, (0, "linux-image-generic\n", "")),
    ("os-release", (0, "Ubuntu 22.04.4 LTS\n", "")),
    ("uname -r", (0, "6.8.0-45-generic\n", "")),
    ("uname -n", (0, "fakehost\n", "")),
]

# docker inspect --format output for the sock-guard consumer scan:
# /Name Hostname|Type:Source;... — Caddy + dockhand bind the host socket,
# mcp-dockhand reaches Docker via a volume (not a consumer)
FAKE_CONSUMERS_OUT = """\
/Caddy caddyh1|bind:/data/docker/caddy/config;bind:/var/run/docker.sock;
/dockhand dockhandh1|bind:/var/run/docker.sock;
/mcp-dockhand mcpdh1|volume:/var/lib/docker/volumes/mcpdata;
"""

# Proxmox VE host (labels: pve) — pveversion + repo layout + kernel packages
PVEVERSION_OUT = ("pve-manager/8.2.7/9c89ae4876f2d3e8 "
                  "(running kernel: 6.8.12-11-pve)\n")
PVE_REPO_OUT = (
    "deb http://download.proxmox.com/debian/pve bookworm pve-no-subscription\n"
    "deb https://enterprise.proxmox.com/debian/pve bookworm pve-enterprise\n")
PVE_LIST = """\
Listing...
bash/jammy-upgrade 5.1-6ubuntu1.1 amd64 [upgradable from: 5.1-6ubuntu1]
openssl/jammy-security 3.0.2-0ubuntu1.10 amd64 [upgradable from: 3.0.2-0ubuntu1.9]
pve-kernel-6.8.12-11-pve/bookworm 6.8.12-11 amd64 [upgradable from: 6.8.8-9]
pve-headers-6.8.12-11-pve/bookworm 6.8.12-11 amd64 [upgradable from: 6.8.8-9]
pve-kernel-meta/bookworm 8.2.7 amd64 [upgradable from: 8.2.6]
proxmox-ve/bookworm 8.3.0 amd64 [upgradable from: 8.2.6]
"""
PVE_RESPONSES = [
    ("pveversion", (0, PVEVERSION_OUT, "")),
    ("sources.list.d", (0, PVE_REPO_OUT, "")),
] + APT_RESPONSES


class FakeSSH:
    """Drop-in for SSHHost backed by canned command outputs.

    Class-level state (rebooted/upgraded/dist_done) simulates persistence
    across the fresh SSHHost instances each job creates.
    """

    delay = 0.0
    waited = False
    rebooted: set = set()   # host names rebooted so far
    upgraded: dict = {}     # host name -> set of upgraded package names
    dist_done: set = set()  # host names that ran dist-upgrade
    qpkg_upgraded: set = set()  # qpkg internalNames upgraded so far
    qpkg_checksum: str = ""     # sha1sum output for the checksum-verify path
    qpkg_cli: bool = True       # /sbin/qpkg_cli present (QuTS hero 5.2.11+)
    qpkg_poll_stall: bool = False  # qpkgd still working when the window closes
    restart_rc: int = 0         # rc returned for `systemctl restart` (self-update)
    qnap_hero: bool = False     # /etc/QTS_ZFS present (hero edition)
    fw_error: str = ""          # /tmp/update_error_code content after a flash
    fw_error_log: str = ""      # /tmp/update_error_log content
    restart_err: str = ""       # stderr for the restart branch
    calls: list = []            # (cmd, sudo) per run/stream — tagging assertions
    # docker.sock guard (v0.78.0): stat identity of /var/run/docker.sock,
    # flipped by the upgrade commands when sock_flip simulates a dockerd
    # restart; sock_restarts records the `docker restart` calls
    sock_id: str = "65024:111"
    sock_flip: bool = False
    sock_restarts: list = []
    docker_ready: bool = True   # docker info answers

    def __init__(self, host):
        self.host = host
        self.list_src = SAMPLE_APT_LIST
        if getattr(host, "type", "apt") == "qnap":
            self.responses = QNAP_RESPONSES
        elif "pve" in (getattr(host, "labels", None) or []):
            self.responses = PVE_RESPONSES
            self.list_src = PVE_LIST
        else:
            self.responses = APT_RESPONSES

    def _filtered_list(self):
        gone = FakeSSH.upgraded.get(self.host.name, set())
        keep = []
        for ln in self.list_src.splitlines():
            if ln.startswith("Listing..."):
                keep.append(ln)
                continue
            if self.host.name in FakeSSH.dist_done or ln.split("/")[0] in gone:
                continue
            keep.append(ln)
        return "\n".join(keep) + "\n"

    def _qpkg_listing(self):
        ver = "1.42.0" if "PlexMediaServer" in FakeSSH.qpkg_upgraded else "1.41.0"
        hbs = "5.2.3" if "HBS3" in FakeSSH.qpkg_upgraded else "5.2.2"
        nc = ("1.10.0.3410" if "NotificationCenter" in FakeSSH.qpkg_upgraded
              else "1.10.0.3331")
        return ("PlexMediaServer|/share/CACHEDEV1_DATA/.qpkg/PlexMediaServer|"
                + ver + "|Plex Media Server\n"
                "HBS3|/share/CACHEDEV1_DATA/.qpkg/HBS3|"
                + hbs + "|HBS 3\n"
                "ContainerStation|/share/CACHEDEV1_DATA/.qpkg/container-station|"
                "3.1.4|Container Station\n"
                "NotificationCenter|/mnt/ext/opt/NotificationCenter|"
                + nc + "|Notification Center\n")

    def _match(self, cmd):
        name = self.host.name
        if cmd.strip() == "reboot":
            FakeSSH.rebooted.add(name)
            return (0, "Broadcast message from root...\n", "")
        if "/etc/QTS_ZFS" in cmd:
            return (0, "hero\n" if FakeSSH.qnap_hero else "qts\n", "")
        if "update_error_code" in cmd:
            return (0, (FakeSSH.fw_error + "\n") if FakeSSH.fw_error else "", "")
        if "update_error_log" in cmd:
            return (0, (FakeSSH.fw_error_log + "\n")
                    if FakeSSH.fw_error_log else "", "")
        if "random/boot_id" in cmd:
            b = "bootid-after-222" if name in FakeSSH.rebooted else "bootid-before-111"
            return (0, b + "\n", "")
        if "command -v qpkg_cli" in cmd:
            return (0, ("YES" if FakeSSH.qpkg_cli else "NO") + "\n", "")
        if cmd.startswith("got=$(/sbin/getcfg") and " Version " in cmd:
            # version poll probe: got=$(getcfg X Version ...); echo "$got|old|want"
            m = re.search(r"got=\$\(/sbin/getcfg (\S+) Version", cmd)
            m2 = re.search(r'echo "\$got\|([^|]*)\|([^"]*)"', cmd)
            internal = m.group(1) if m else ""
            old, want = (m2.group(1), m2.group(2)) if m2 else ("", "")
            if internal in FakeSSH.qpkg_upgraded and not FakeSSH.qpkg_poll_stall:
                return (0, f"{want}|{old}|{want}\n", "")
            return (0, f"{old}|{old}|{want}\n", "")
        if cmd.startswith("find ") and "_*.qpkg" in cmd:
            m = re.search(r"-name '([^']+)_", cmd)
            if m:
                return (0, f"/mnt/ext/.updata/{m.group(1)}_9.9.9_x86_64.qpkg\n", "")
        if "qpkg_cli -m" in cmd:
            for internal in ("PlexMediaServer", "HBS3", "NotificationCenter"):
                if f"/{internal}_" in cmd:
                    FakeSSH.qpkg_upgraded.add(internal)
            if FakeSSH.sock_flip:
                # a Container Station qpkg upgrade can restart the NAS dockerd
                FakeSSH.sock_id = "65024:222"
            return (0, "[CLI] QPKG is queuing\n", "")
        if "wget -q -O" in cmd:
            return (0, "DL_OK\n", "")
        if "sha1sum" in cmd:
            return (0, (FakeSSH.qpkg_checksum + "\n") if FakeSSH.qpkg_checksum else "", "")
        # docker.sock guard commands (v0.78.0)
        if cmd.startswith("stat ") and "docker.sock" in cmd:
            return (0, FakeSSH.sock_id + "\n", "")
        if "docker inspect --format" in cmd:
            return (0, FAKE_CONSUMERS_OUT, "")
        if cmd.startswith("docker restart "):
            FakeSSH.sock_restarts.append(cmd.split()[-1])
            return (0, cmd.split()[-1] + "\n", "")
        if cmd.startswith("docker info"):
            return (0, "", "") if FakeSSH.docker_ready else (1, "", "Cannot connect to the Docker daemon")
        for needle, resp in self.responses:
            if needle in cmd:
                if needle == apt.LIST_CMD:
                    return (0, self._filtered_list(), "")
                if needle == "Install_Path":
                    return (0, self._qpkg_listing(), "")
                if needle == apt.REBOOT_CHECK and name in FakeSSH.rebooted:
                    return (0, "", "")  # reboot cleared the flag
                return resp
        if cmd.startswith("apt-get update"):
            return (0, "Hit:1 http://archive.ubuntu.com jammy InRelease\n", "")
        if "--only-upgrade" in cmd:
            names = cmd.split("install")[-1].split()
            FakeSSH.upgraded.setdefault(name, set()).update(names)
            if FakeSSH.sock_flip:
                FakeSSH.sock_id = "65024:222"  # dockerd restarted mid-upgrade
            out = "Reading package lists... Done\n"
            for n in names:
                out += f"Unpacking {n} (2:1.0) over (2:0.9) ...\n"
            return (0, out, "")
        if "dist-upgrade" in cmd:
            FakeSSH.dist_done.add(name)
            if FakeSSH.sock_flip:
                FakeSSH.sock_id = "65024:222"
            out = "Reading package lists... Done\n"
            for ln in self.list_src.splitlines():
                if ln.startswith("Listing...") or not ln.strip():
                    continue
                out += f"Unpacking {ln.split('/')[0]} (2:1.0) over (2:0.9) ...\n"
            return (0, out, "")
        if "systemctl restart" in cmd:
            return (FakeSSH.restart_rc, "", FakeSSH.restart_err)
        return (0, "", "")

    def run(self, cmd, timeout=300, sudo=None):
        FakeSSH.calls.append((cmd, sudo))
        if self.delay:
            time.sleep(self.delay)
        return self._match(cmd)

    def stream(self, cmd, on_line, idle_timeout=3600, sudo=None):
        FakeSSH.calls.append((cmd, sudo))
        if self.delay:
            time.sleep(self.delay)
        rc, out, _ = self._match(cmd)
        for line in out.splitlines():
            on_line(line)
        return rc

    def wait_online(self, timeout=900, interval=20):
        self.waited = True
        return True


class FakeJob:
    def __init__(self):
        self.lines: list[str] = []
        self.rc = None
        self.reboot_required = False
        self.installed: list[dict] = []
        self.docker_socket = None

    def line(self, text):
        self.lines.append(text)


# auto-download (v0.64): the live-update XML is a per-model catalog with
# downloadURL mirrors — nothing staged, nothing to upload
FW_XML = """<docRoot><storage>
  <model><productName>TS-253E,TS-253B</productName>
    <modelName>TS-X53E</modelName><internalModelName>TS-X53E</internalModelName>
    <firmware><version>5.2.12</version><number>3600</number>
      <buildNumber>20260101</buildNumber>
      <downloadURL>https://download.qnap.com/Storage/QuTShero/TS-X53E/a.zip</downloadURL>
      <downloadURL>https://eu1.qnap.com/Storage/QuTShero/TS-X53E/a.zip</downloadURL>
    </firmware></model>
  <model><modelName>TS-X64</modelName>
    <firmware><version>5.2.13</version><buildNumber>20261114</buildNumber>
      <downloadURL>https://download.qnap.com/Storage/QuTShero/TS-X64/b.zip</downloadURL>
    </firmware></model>
</storage></docRoot>"""

# ------------------------------------------------------------------- tests ---

failures = []


def check(name, cond, detail=""):
    status = "ok " if cond else "FAIL"
    print(f"  [{status}] {name}" + (f"  — {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(name)


def test_parser():
    print("parser:")
    pkgs = apt.parse_upgradable(SAMPLE_APT_LIST)
    check("count", len(pkgs) == 5, f"got {len(pkgs)}")
    # security updates first, then alphabetical (the listing's priority order)
    check("security first, then alpha",
          [p.name for p in pkgs]
          == ["bash", "openssl", "acl", "libssl3", "pve-manager"],
          str([p.name for p in pkgs]))
    bash = next(p for p in pkgs if p.name == "bash")
    check("bash version", bash.version == "5.1-6ubuntu1.1")
    check("bash old", bash.old_version == "5.1-6ubuntu1")
    check("bash security", bash.security)
    check("acl not security", not next(p for p in pkgs if p.name == "acl").security)
    check("pve origin", next(p for p in pkgs if p.name == "pve-manager").origin == "bookworm")
    check("empty input", apt.parse_upgradable("Listing...\n") == [])
    # installed-line parsing (upgrade stream capture)
    rec = apt.parse_installed_line(
        "Unpacking xxd (2:9.1.2141-1ubuntu4.12) over (2:9.1.2141-1ubuntu4.10) ...")
    check("installed parse", rec == {"name": "xxd",
          "old": "2:9.1.2141-1ubuntu4.10", "new": "2:9.1.2141-1ubuntu4.12"}, str(rec))
    rec2 = apt.parse_installed_line("Unpacking foo:amd64 (1.2) ...")
    check("installed no-over", rec2 == {"name": "foo", "old": "", "new": "1.2"},
          str(rec2))
    check("installed non-match",
          apt.parse_installed_line("Reading package lists... Done") is None)


def test_cmds():
    print("commands:")
    c1 = apt.upgrade_cmd(["bash", "acl"])
    check("selected cmd", "--only-upgrade install bash acl" in c1 and c1.startswith("DEBIAN_FRONTEND"), c1)
    c2 = apt.upgrade_cmd(None)
    check("all cmd", c2.endswith("dist-upgrade") and "--only-upgrade" not in c2, c2)
    check("confold", "--force-confold" in c1)


def test_qnap_backend():
    print("qnap backend:")
    import updata.backends.qnap as qnap_mod

    # the flash-verdict poll would otherwise sleep through the suite
    qnap_mod.FLASH_ERROR_POLLS = 1
    qnap_mod._fetch = lambda url, timeout=15: QNAP_XML
    import updata.qpkg_feeds as qpkg_feeds_mod
    qpkg_feeds_mod._fetch_json = lambda url, timeout=15: None  # no feed -> catalog
    qpkg_feeds_mod.reset_cache()
    ssh_mod.SSHHost = FakeSSH

    host = Host(name="qnap1", host="10.9.9.50", user="admin", type="qnap")
    backend = get_backend(host)
    check("registry picks qnap", backend.type_name == "qnap")

    job = FakeJob()
    result = backend.check(job)
    fw = next((i for i in result.items if i.kind == "firmware"), None)
    check("firmware item present", fw is not None)
    check("firmware current", fw and fw.old_version == "5.2.10")
    check("firmware latest", fw and fw.new_version == "5.2.12", fw and fw.new_version)
    check("firmware updatable", fw and fw.updatable is True)
    check("model info", result.info.get("model") == "TS-253E")
    check("firmware info", result.info.get("firmware") == "5.2.10 (build 20240601)")
    check("latest info", result.info.get("latest firmware") == "5.2.12")

    # edition-aware catalog (v0.81.0): a standard NAS reads the QTS catalog,
    # a hero NAS (/etc/QTS_ZFS) the hero one — both URLs are on the NAS
    job = FakeJob()
    backend.check(job)
    check("edition: standard NAS picks the QTS catalog",
          any("fetching live-update XML: https://update.qnap.com/QTS_FW_5.2.0.xml"
              in l for l in job.lines),
          "\n".join(job.lines)[:300])
    FakeSSH.qnap_hero = True
    job = FakeJob()
    backend.check(job)
    check("edition: hero NAS picks the hero catalog",
          any("fetching live-update XML: https://update.qnap.com/QTS_HERO_FW_5.2.0.xml"
              in l for l in job.lines),
          "\n".join(job.lines)[:300])
    check("edition: hero line logged",
          any("NAS edition: hero" in l for l in job.lines))
    FakeSSH.qnap_hero = False

    # upgrade: explicit selection, nothing staged — the manual image path
    # is gone (auto-download is the only method). QNAP_XML is a legacy XML
    # with no model blocks -> release unresolvable -> rc 2 with the
    # web-UI fallback note.
    job = FakeJob()
    backend.upgrade(job, ["QTS firmware"])
    check("unresolvable model: rc 2", job.rc == 2, str(job.rc))
    check("unresolvable model: explains",
          any("not in the live-update XML" in l for l in job.lines),
          "\n".join(job.lines)[:300])

    from updata.backends.qnap import firmware_release
    rel = firmware_release(FW_XML, "TS-X53E")
    check("firmware_release: model match",
          rel is not None and rel["version"] == "5.2.12"
          and len(rel["urls"]) == 2, str(rel))
    check("firmware_release: productName token match",
          firmware_release(FW_XML, "TS-253B") is not None)
    check("firmware_release: no match",
          firmware_release(FW_XML, "TS-999") is None)
    check("firmware_release: legacy XML (no model blocks)",
          firmware_release(QNAP_XML, "TS-253E") is None)

    # check prefers the model's own block over the series-wide max —
    # TS-X64's 5.2.13 must not leak into a TS-253E host's latest
    qnap_mod._fetch = lambda url, timeout=15: FW_XML
    host3 = Host(name="qnap3", host="10.9.9.53", user="admin", type="qnap")
    backend3 = get_backend(host3)
    fw3 = next((i for i in backend3.check(FakeJob()).items
                if i.kind == "firmware"), None)
    check("check: model-aware latest",
          fw3 is not None and fw3.new_version == "5.2.12",
          fw3 and fw3.new_version)

    # upgrade with nothing staged: download -> extract -> flash -> clean
    job = FakeJob()
    backend3.upgrade(job, ["QTS firmware"])
    check("auto-download: rc 0", job.rc == 0, str(job.rc))
    check("auto-download: extracted img flashed",
          any(".updata/" in l and ".img" in l for l in job.lines),
          "\n".join(job.lines)[:300])
    check("auto-download: reboot flagged", job.reboot_required is True)
    check("auto-download: staged files cleaned",
          any(c[0].startswith("rm -f") for c in FakeSSH.calls))
    check("auto-download: stale verdict markers cleared pre-flash",
          any("update_error_code" in c[0] and c[0].startswith("rm -f")
              for c in FakeSSH.calls))

    # the flash verdict (v0.81.0): update.sh exits 0 even when QTS rejects
    # the image — the worker writes /tmp/update_error_code. A rejection must
    # fail the job, not flag a reboot.
    FakeSSH.fw_error = "35"
    FakeSSH.fw_error_log = ("[Firmware Update] Failed to update. Firmware "
                            "edition mismatched. Error code: FW035")
    qnap_mod._fetch = lambda url, timeout=15: FW_XML
    job = FakeJob()
    backend3.upgrade(job, ["QTS firmware"])
    check("flash verdict: rejection fails the job", job.rc == 35, str(job.rc))
    check("flash verdict: error code + message logged",
          any("error code 35" in l and "FW035" in l for l in job.lines),
          "\n".join(job.lines)[-300:])
    check("flash verdict: no reboot flag on rejection",
          job.reboot_required is False)
    FakeSSH.fw_error = ""
    FakeSSH.fw_error_log = ""
    qnap_mod._fetch = lambda url, timeout=15: QNAP_XML  # restore

    # all-mode (empty selection): the backend re-derives — firmware
    # attempted (the XML compare is the safety net) + every updatable
    # qpkg. In production the app expands "Update all" into the last
    # check's listed item names before it gets here (v0.75.0), so
    # all-mode only happens for a host that was never checked.
    FakeSSH.qpkg_upgraded.clear()
    job = FakeJob()
    backend3.upgrade(job, [])
    texts_g = "\n".join(job.lines)
    check("all-mode: firmware attempted",
          "QNAP firmware update" in texts_g, texts_g[:200])
    check("all-mode: qpkgs processed", "qpkg_cli" in texts_g, texts_g[:200])

    # a selection that aged (the item is no longer updatable — upgraded
    # elsewhere, or the list is older than the upgrade) must not
    # reinstall: the version compare runs in names mode too (v0.76.1).
    # HBS 3 sits at the catalog version (5.2.3 = 5.2.3), so a check would
    # never list it — selecting it simulates a stale list.
    job = FakeJob()
    backend.upgrade(job, ["HBS 3"])
    check("stale selection skipped",
          "no qpkg updates to apply" in "\n".join(job.lines),
          "\n".join(job.lines)[:200])

    # version comparison
    from updata.backends.qnap import latest_in_series, version_key, version_gt
    check("version_key", version_key("5.2.12") > version_key("5.2.10"))
    check("series filter", latest_in_series(QNAP_XML, "5.2.10") == "5.2.12")
    check("up to date", latest_in_series(
        '<f version="5.2.10"/>', "5.2.10") == "5.2.10")
    # version_gt: a source version that only extends the installed version
    # with build metadata is the same release, not an update (the Plex
    # qpkg.conf / feed granularity mismatch)
    check("version_gt: build suffix is same release",
          version_gt("1.43.6.11212-fa660d0cd", "1.43.6") is False)
    check("version_gt: real update",
          version_gt("1.43.7.11300-abc", "1.43.6") is True)
    check("version_gt: plain newer",
          version_gt("1.42.0", "1.41.0") is True)
    check("version_gt: equal is not newer",
          version_gt("1.42.0", "1.42.0") is False)

    # qpkg support
    FakeSSH.qpkg_upgraded.clear()
    result2 = backend.check(FakeJob())
    check("platform detected", result2.info.get("platform") == "a31",
          str(result2.info))
    pq = next((i for i in result2.items
               if i.kind == "qpkg" and i.name == "Plex Media Server"), None)
    check("qpkg item present", pq is not None)
    check("qpkg display name", pq and pq.name == "Plex Media Server")
    check("qpkg versions",
          pq and pq.old_version == "1.41.0" and pq.new_version == "1.42.0",
          pq and f"{pq.old_version}->{pq.new_version}")
    check("qpkg updatable", pq and pq.updatable is True)
    check("qpkg origin", pq and pq.origin == "app center")
    # a non-Plex App Center app flows through the catalog path too
    hb = next((i for i in result2.items
               if i.kind == "qpkg" and i.name == "HBS 3"), None)
    check("catalog app present", hb is not None)
    check("catalog app versions",
          hb and hb.old_version == "5.2.2" and hb.new_version == "5.2.3",
          hb and f"{hb.old_version}->{hb.new_version}")
    check("catalog app updatable", hb and hb.updatable is True)
    check("catalog app origin", hb and hb.origin == "app center", hb and hb.origin)
    # a qpkg with a source but no pending update is not listed (v0.52.0)
    cs = next((i for i in result2.items
               if i.kind == "qpkg" and i.name == "Container Station"), None)
    check("non-updatable qpkg not listed", cs is None,
          str([i.name for i in result2.items]))
    from updata.qpkg import QPKG_LIST_CMD
    check("qpkg list reads Version from qpkg.conf",
          'getcfg "$s" Version' in QPKG_LIST_CMD, QPKG_LIST_CMD[:160])
    check("qpkg list reads Display_Name from qpkg.conf",
          'getcfg "$s" Display_Name' in QPKG_LIST_CMD, QPKG_LIST_CMD[:160])
    import inspect
    check("inner selection excludes the zip",
          "grep -vxF" in inspect.getsource(qnap_mod.QnapBackend._upgrade_qpkgs))

    job = FakeJob()
    backend.upgrade(job, ["Plex Media Server"])
    check("qpkg upgrade rc 0", job.rc == 0, str(job.rc))
    texts = "\n".join(job.lines)
    check("arm-x31 url picked", "arm-x31" in texts, texts[:300])
    check("qpkg_cli ran", "qpkg_cli" in texts)
    check("installed line", any("installed 1.42.0" in l for l in job.lines))

    result3 = backend.check(FakeJob())
    pq3 = next((i for i in result3.items
                if i.kind == "qpkg" and i.name == "Plex Media Server"), None)
    check("upgraded qpkg drops off the list", pq3 is None,
          str([i.name for i in result3.items]))

    # a non-Plex App Center app upgrades through the catalog path
    job = FakeJob()
    backend.upgrade(job, ["HBS 3"])
    texts_hb = "\n".join(job.lines)
    check("catalog app upgrade rc 0", job.rc == 0, str(job.rc))
    check("catalog app url picked",
          "HBS3_5.2.3_arm-x31.qpkg" in texts_hb, texts_hb[:300])
    check("catalog app installed", any("installed 5.2.3" in l for l in job.lines))

    # zip-wrapped catalog download (v0.74.0): the catalog <location> serves
    # a zip wrapping the real .qpkg — unzip extracts it, qpkg_cli -m gets
    # the inner file, and the version poll confirms the install
    FakeSSH.qpkg_upgraded.clear()
    job = FakeJob()
    backend.upgrade(job, ["Notification Center"])
    texts_nc = "\n".join(job.lines)
    check("zip-wrap upgrade rc 0", job.rc == 0, str(job.rc))
    check("zip-wrap extracted inner qpkg",
          any("extracted" in l and "NotificationCenter_9.9.9" in l
              for l in job.lines), texts_nc[:300])
    check("zip-wrap installs the inner file",
          any("qpkg_cli -m" in l and "NotificationCenter_9.9.9" in l
              for l in job.lines), texts_nc[:300])
    check("zip-wrap installed line",
          any("installed 1.10.0.3410" in l for l in job.lines), texts_nc[:300])
    result_nc = backend.check(FakeJob())
    nc = next((i for i in result_nc.items
               if i.kind == "qpkg" and i.name == "Notification Center"), None)
    check("zip-wrap drops off the list", nc is None,
          str([i.name for i in result_nc.items]))

    # old QTS without qpkg_cli: the extracted file stays staged for
    # App Center → Install Manually (rc 2, not a false "not available")
    FakeSSH.qpkg_cli = False
    FakeSSH.qpkg_upgraded.clear()
    job = FakeJob()
    backend.upgrade(job, ["Notification Center"])
    texts_nq = "\n".join(job.lines)
    check("no qpkg_cli rc 2", job.rc == 2, str(job.rc))
    check("no qpkg_cli message", "qpkg_cli not available" in texts_nq,
          texts_nq[:300])
    check("no qpkg_cli file staged",
          "NotificationCenter_9.9.9_x86_64.qpkg" in texts_nq, texts_nq[:300])
    FakeSSH.qpkg_cli = True

    # qpkgd still working when the poll window closes — report, don't hang
    FakeSSH.qpkg_upgraded.clear()
    FakeSSH.qpkg_poll_stall = True
    _wt, _wi = qnap_mod.QPKG_WAIT_TIMEOUT, qnap_mod.QPKG_WAIT_INTERVAL
    qnap_mod.QPKG_WAIT_TIMEOUT, qnap_mod.QPKG_WAIT_INTERVAL = 0.2, 0.05
    job = FakeJob()
    backend.upgrade(job, ["HBS 3"])
    check("poll stall rc 1", job.rc == 1, str(job.rc))
    check("poll stall reports straggler",
          any("still" in l and "HBS3" in l for l in job.lines),
          "\n".join(job.lines)[:300])
    qnap_mod.QPKG_WAIT_TIMEOUT, qnap_mod.QPKG_WAIT_INTERVAL = _wt, _wi
    FakeSSH.qpkg_poll_stall = False

    # external feed (Plex ships ahead of the App Center catalog)
    qpkg_feeds_mod.reset_cache()
    qpkg_feeds_mod._fetch_json = lambda url, timeout=15: PLEX_FEED_DATA
    FakeSSH.qpkg_upgraded.clear()
    FakeSSH.qpkg_checksum = "70c20879587e46b1f097154c60f76b4104092fdb"  # armv7hf
    result4 = backend.check(FakeJob())
    pq4 = next((i for i in result4.items
                if i.kind == "qpkg" and i.name == "Plex Media Server"), None)
    check("feed origin", pq4 and pq4.origin == "plex feed", pq4 and pq4.origin)
    check("feed version",
          pq4 and pq4.new_version == "1.43.6.11212-fa660d0cd",
          pq4 and pq4.new_version)
    check("feed updatable", pq4 and pq4.updatable is True)
    job = FakeJob()
    backend.upgrade(job, ["Plex Media Server"])
    texts4 = "\n".join(job.lines)
    check("feed download url", "downloads.plex.tv" in texts4, texts4[:300])
    check("feed checksum ok", any("checksum ok" in l for l in job.lines), texts4[:300])
    check("feed installed line",
          any("installed 1.43.6.11212-fa660d0cd" in l for l in job.lines))
    # restore the catalog-fallback stub for later tests
    qpkg_feeds_mod._fetch_json = lambda url, timeout=15: None
    qpkg_feeds_mod.reset_cache()
    FakeSSH.qpkg_checksum = ""

    # catalog parsing + platform mapping units
    from updata.qpkg import detect_arch, parse_catalog, pick_location
    cat = parse_catalog(QPKG_CATALOG_XML)
    check("catalog parsed",
          set(cat) == {"PlexMediaServer", "HBS3", "ContainerStation",
                       "NotificationCenter"}, str(set(cat)))
    check("catalog version", cat["PlexMediaServer"]["version"] == "1.42.0")
    check("catalog locations", len(cat["PlexMediaServer"]["locations"]) == 2)
    check("pick a31",
          "arm-x31" in (pick_location(cat["PlexMediaServer"]["locations"], "a31") or ""))
    check("pick i64",
          "x86_64" in (pick_location(cat["PlexMediaServer"]["locations"], "i64") or ""))
    check("pick single fallback", pick_location({"only": "u"}, "zzz") == "u")
    check("pick none", pick_location(cat["PlexMediaServer"]["locations"], "a19") is None)
    check("detect i64", detect_arch("x86_64", "x") == "i64")
    check("detect a64", detect_arch("aarch64", "x") == "a64")
    check("detect a41", detect_arch("armv7l", "ARM_AL") == "a41")
    check("detect a19", detect_arch("armv5tel", "x") == "a19")


def test_pve():
    print("proxmox-aware:")
    from updata import apt as apt_mod
    from updata.backends import UpdateItem, get_backend
    from updata.hosts import Host

    pv = apt_mod.parse_pveversion(PVEVERSION_OUT)
    check("pveversion parsed",
          pv == {"version": "8.2.7", "build": "9c89ae4876f2d3e8",
                 "kernel": "6.8.12-11-pve"}, str(pv))
    check("pveversion none",
          apt_mod.parse_pveversion("sh: pveversion: not found") is None)
    check("repos both", apt_mod.parse_pve_repos(PVE_REPO_OUT)
          == {"enterprise": True, "nosub": True})
    check("repos enterprise only",
          apt_mod.parse_pve_repos(
              "deb https://enterprise.proxmox.com/debian/pve bookworm pve-enterprise")
          == {"enterprise": True, "nosub": False})
    check("repos nosub only",
          apt_mod.parse_pve_repos(
              "deb http://download.proxmox.com/debian/pve bookworm pve-no-subscription")
          == {"enterprise": False, "nosub": True})
    check("repos none",
          apt_mod.parse_pve_repos("") == {"enterprise": False, "nosub": False})

    pkgs = apt_mod.parse_upgradable(PVE_LIST)
    check("kernel members",
          apt_mod.kernel_group_members(pkgs) == [
              "pve-headers-6.8.12-11-pve", "pve-kernel-6.8.12-11-pve",
              "pve-kernel-meta"],
          str(apt_mod.kernel_group_members(pkgs)))
    check("is_kernel_pkg",
          apt_mod.is_kernel_pkg("pve-kernel-meta")
          and apt_mod.is_kernel_pkg("pve-headers-6.8.12-11-pve")
          and not apt_mod.is_kernel_pkg("pve-manager"))

    # backend: check groups kernels + exposes PVE info
    ssh_mod.SSHHost = FakeSSH
    FakeSSH.upgraded.pop("pveunit", None)
    b = get_backend(Host(name="pveunit", host="10.9.9.20", labels=["pve"]))
    res = b.check(FakeJob())
    check("pve info", res.info.get("proxmox")
          == "8.2.7 (build 9c89ae4876f2d3e8, kernel 6.8.12-11-pve)",
          str(res.info))
    check("pve repos info",
          res.info.get("pve repos") == "enterprise + no-subscription",
          str(res.info))
    kg = next((i for i in res.items if i.name == "pve-kernel"), None)
    check("kernel grouped", kg is not None, str([i.name for i in res.items]))
    check("group versions", kg is not None
          and "6.8.12-11" in kg.new_version
          and "6.8.8-9" in kg.old_version and "8.2.6" in kg.old_version,
          kg and f"{kg.old_version} -> {kg.new_version}")
    check("flat kernels gone",
          not any(apt_mod.is_kernel_pkg(i.name) for i in res.items),
          str([i.name for i in res.items]))
    check("non-kernel kept", any(i.name == "bash" for i in res.items))
    # the listing order: security first (openssl), then alphabetical — and
    # the grouped kernel item lands in its sorted position, not dangling last
    check("items security-first, kernel group in position",
          [i.name for i in res.items]
          == ["openssl", "bash", "proxmox-ve", "pve-kernel"],
          str([i.name for i in res.items]))

    # upgrade: the group expands to its member packages
    job = FakeJob()
    b.upgrade(job, ["pve-kernel"])
    check("upgrade rc 0", job.rc == 0, str(job.rc))
    check("expansion logged", any("expanding" in l for l in job.lines),
          str(job.lines[:4]))
    res2 = b.check(FakeJob())
    check("members gone after upgrade",
          not any(apt_mod.is_kernel_pkg(i.name) for i in res2.items),
          str([i.name for i in res2.items]))
    ok, detail = b.verify(FakeJob(), ["pve-kernel"], res2.items)
    check("verify group clean", ok, detail)
    ok2, detail2 = b.verify(
        FakeJob(), ["pve-kernel"],
        [UpdateItem(name="pve-kernel-6.8.12-11-pve", old_version="1",
                    new_version="2", origin="bookworm")])
    check("verify group straggler",
          not ok2 and "pve-kernel-6.8.12-11-pve" in detail2, detail2)


def test_sudo_tagging():
    print("sudo tagging (v0.34 least-privilege update user):")
    # -- wrap(): the sudo parameter drives the wrap; None follows the host --
    sudo_host = Host(name="t", host="10.9.9.70", user="updata", sudo=True)
    bare_host = Host(name="t2", host="10.9.9.71", user="root", sudo=False)
    spw = "tag-sudo-pass"
    pwhost = Host(name="t3", host="10.9.9.72", user="updata", sudo=True,
                  sudo_password=spw)
    sh_sudo = REAL_SSHHOST(sudo_host)
    sh_bare = REAL_SSHHOST(bare_host)
    sh_priv = REAL_SSHHOST(pwhost)
    check("wrap: sudo=False forces bare",
          sh_sudo.wrap("df -P", sudo=False) == ("df -P", None))
    check("wrap: sudo=True wraps with no sh -c (alias allows apt directly)",
          sh_bare.wrap("apt-get update", sudo=True)
          == ("sudo -n apt-get update", None))
    check("wrap: sudo=None follows host flag (sudo host wraps)",
          sh_sudo.wrap("df") == sh_sudo.wrap("df", sudo=True))
    check("wrap: sudo=None follows host flag (bare host stays bare)",
          sh_bare.wrap("df") == ("df", None))
    check("wrap: env assignment hoisted before sudo (env_keep preserves it)",
          sh_bare.wrap("DEBIAN_FRONTEND=noninteractive apt-get -y dist-upgrade",
                       sudo=True)
          == ("DEBIAN_FRONTEND=noninteractive sudo -n apt-get -y dist-upgrade",
              None))
    check("wrap: sudo_password feeds via stdin (not on the command line)",
          "mktemp" in sh_priv.wrap("apt-get update", sudo=True)[0]
          and "sudo -S" in sh_priv.wrap("apt-get update", sudo=True)[0]
          and "sh -c" not in sh_priv.wrap("apt-get update", sudo=True)[0]
          and spw not in sh_priv.wrap("apt-get update", sudo=True)[0]
          and sh_priv.wrap("apt-get update", sudo=True)[1] == spw + "\n")
    check("wrap: sudo_password hoists env before sudo -S",
          "DEBIAN_FRONTEND=noninteractive sudo -S"
          in sh_priv.wrap("DEBIAN_FRONTEND=noninteractive apt-get dist-upgrade",
                          sudo=True)[0])
    check("wrap: sudo=False beats sudo_password",
          sh_priv.wrap("df -P", sudo=False) == ("df -P", None))

    # -- backend call sites: reads run bare, root ops get wrapped ----------
    ssh_mod.SSHHost = FakeSSH
    FakeSSH.calls.clear()
    b = get_backend(Host(name="tagunit", host="10.9.9.70", user="updata",
                         sudo=True))
    job = FakeJob()
    b.check(job)

    def tagged(needle):
        return [c for c in FakeSSH.calls if needle in c[0]]

    upd = tagged("apt-get update")
    check("check: APT_UPDATE tagged sudo=True",
          bool(upd) and all(c[1] is True for c in upd), str(upd))
    lst = tagged(apt.LIST_CMD)
    check("check: LIST_CMD tagged sudo=False",
          bool(lst) and all(c[1] is False for c in lst), str(lst))
    rb = tagged("reboot-required")
    check("check: reboot-required reads tagged sudo=False",
          bool(rb) and all(c[1] is False for c in rb), str(rb))
    osr = tagged("/etc/os-release")
    check("check: os-release read tagged sudo=False",
          bool(osr) and all(c[1] is False for c in osr), str(osr))

    FakeSSH.calls.clear()
    b.upgrade(job, None)
    du = tagged("dist-upgrade")
    check("upgrade: dist-upgrade tagged sudo=True",
          bool(du) and all(c[1] is True for c in du), str(du))
    rb2 = tagged("reboot-required")
    check("upgrade: post REBOOT_CHECK tagged sudo=False",
          bool(rb2) and all(c[1] is False for c in rb2), str(rb2))


def test_docker_sock_guard():
    """v0.78.0: a docker-ce/qpkg upgrade restarts dockerd and recreates
    /var/run/docker.sock — containers that bind-mounted it keep the dead
    old one. The guard stats the socket before/after, waits for dockerd,
    and restarts every consumer (skipping updata's own container)."""
    print("docker.sock guard (v0.78.0):")
    import updata.backends.qnap as qnap_mod
    import updata.qpkg_feeds as qpkg_feeds_mod
    from updata.backends import DockerSockGuard, get_backend
    from updata.hosts import Host

    # -- parser units --
    check("consumers: bind sock found",
          apt.parse_sock_consumers(FAKE_CONSUMERS_OUT) == ["Caddy", "dockhand"],
          str(apt.parse_sock_consumers(FAKE_CONSUMERS_OUT)))
    check("consumers: volume-only mount skipped",
          "mcp-dockhand" not in apt.parse_sock_consumers(FAKE_CONSUMERS_OUT))
    check("consumers: /run variant counts",
          apt.parse_sock_consumers("/X xh|bind:/run/docker.sock;") == ["X"])
    check("consumers: self skipped by name or hostname",
          apt.parse_sock_consumers(FAKE_CONSUMERS_OUT,
                                   ("Caddy", "dockhandh1")) == [])
    check("consumers: empty and garbage",
          apt.parse_sock_consumers("") == []
          and apt.parse_sock_consumers("no pipe here\n") == [])

    # -- apt backend: the upgrade recreates the socket --
    ssh_mod.SSHHost = FakeSSH
    FakeSSH.sock_id = "65024:111"
    FakeSSH.sock_flip = True
    FakeSSH.sock_restarts.clear()
    FakeSSH.upgraded.pop("sockunit", None)
    b = get_backend(Host(name="sockunit", host="10.9.9.80"))
    job = FakeJob()
    b.upgrade(job, ["bash"])
    texts = "\n".join(job.lines)
    check("apt guard: fired on recreated socket",
          job.docker_socket is not None, str(job.docker_socket))
    check("apt guard: both consumers restarted",
          job.docker_socket and job.docker_socket["restarted"] == ["Caddy", "dockhand"],
          str(job.docker_socket))
    check("apt guard: docker restart ran for each",
          FakeSSH.sock_restarts == ["Caddy", "dockhand"],
          str(FakeSSH.sock_restarts))
    check("apt guard: job log lines",
          "docker.sock guard" in texts and "restarting Caddy" in texts
          and "2/2 consumer(s)" in texts, texts[:400])
    check("apt guard: restart commands run bare",
          all(c[1] is False for c in FakeSSH.calls if "docker restart" in c[0]),
          str([c for c in FakeSSH.calls if "docker" in c[0]]))

    # -- apt backend: socket untouched -> guard silent --
    FakeSSH.sock_id = "65024:111"
    FakeSSH.sock_flip = False
    FakeSSH.sock_restarts.clear()
    FakeSSH.upgraded.pop("sockunit2", None)
    b2 = get_backend(Host(name="sockunit2", host="10.9.9.81"))
    job2 = FakeJob()
    b2.upgrade(job2, ["bash"])
    check("apt guard: silent when unchanged",
          job2.docker_socket is None and not FakeSSH.sock_restarts,
          str(job2.docker_socket))
    check("apt guard: no guard lines when unchanged",
          "docker.sock guard" not in "\n".join(job2.lines))

    # -- not-ready path: docker never answers --
    DockerSockGuard.wait_tries, DockerSockGuard.wait_delay = 2, 0.01
    FakeSSH.docker_ready = False
    FakeSSH.sock_id = "65024:111"
    FakeSSH.sock_flip = True
    FakeSSH.sock_restarts.clear()
    FakeSSH.upgraded.pop("sockunit3", None)
    b3 = get_backend(Host(name="sockunit3", host="10.9.9.82"))
    job3 = FakeJob()
    b3.upgrade(job3, ["bash"])
    check("apt guard: not-ready recorded",
          job3.docker_socket == {"recreated": True, "ready": False,
                                 "restarted": [], "consumers": []},
          str(job3.docker_socket))
    check("apt guard: not-ready log line",
          "not answering" in "\n".join(job3.lines),
          "\n".join(job3.lines)[-300:])
    DockerSockGuard.wait_tries, DockerSockGuard.wait_delay = 15, 2.0
    FakeSSH.docker_ready = True

    # -- history summary bit --
    from updata.history import summarize
    s = summarize("upgrade", {"packages": ["bash"], "rc": 0,
                              "docker_socket": {"recreated": True, "ready": True,
                                                "restarted": ["Caddy", "dockhand"],
                                                "consumers": ["Caddy", "dockhand"]}})
    check("history: restarted bit",
          "docker sock recreated" in s and "restarted: Caddy, dockhand" in s, s)
    s2 = summarize("upgrade", {"packages": "all", "rc": 0,
                               "docker_socket": {"recreated": True, "ready": True,
                                                 "restarted": [], "consumers": []}})
    check("history: no-consumers bit", "no consumers" in s2, s2)
    s3 = summarize("upgrade", {"packages": "all", "rc": 0,
                               "docker_socket": {"recreated": True, "ready": False,
                                                 "restarted": [], "consumers": []}})
    check("history: not-answering bit", "not answering" in s3, s3)
    s4 = summarize("upgrade", {"packages": "all", "rc": 0})
    check("history: no sock field -> no bit", "docker sock" not in s4, s4)

    # -- qnap backend: a Container Station qpkg upgrade --
    qnap_mod._fetch = lambda url, timeout=15: QNAP_XML
    qpkg_feeds_mod._fetch_json = lambda url, timeout=15: None
    qpkg_feeds_mod.reset_cache()
    FakeSSH.qpkg_upgraded.clear()
    FakeSSH.sock_id = "65024:111"
    FakeSSH.sock_flip = True
    FakeSSH.sock_restarts.clear()
    qb = get_backend(Host(name="sockqnap", host="10.9.9.83", user="admin",
                          type="qnap"))
    jobq = FakeJob()
    qb.upgrade(jobq, ["Plex Media Server"])
    check("qnap guard: fired",
          jobq.docker_socket is not None
          and jobq.docker_socket["restarted"] == ["Caddy", "dockhand"],
          str(jobq.docker_socket))

    # leave the fake SSH clean for later tests
    FakeSSH.sock_id = "65024:111"
    FakeSSH.sock_flip = False
    FakeSSH.sock_restarts.clear()
    FakeSSH.docker_ready = True
    FakeSSH.qpkg_upgraded.clear()


def test_history():
    print("history:")
    import os
    import tempfile

    from updata.history import History

    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    os.unlink(tmp.name)  # History creates it fresh
    h = History(tmp.name)
    h.record("hx", "upgrade", packages=["bash", "acl"], rc=0,
             reboot_required=True, remaining=3, verified=True)
    h.record("hx", "reboot", reason="manual", verified=True)
    h.record("hx", "autoremove", rc=0)
    h.record("hx", "check", count=5, reboot_required=True)
    rows = h.recent("hx")
    check("history count", len(rows) == 4, str(len(rows)))
    check("newest first", rows[0]["kind"] == "check")
    up = next(r for r in rows if r["kind"] == "upgrade")
    check("upgrade summary",
          "bash, acl" in up["summary"] and "rc=0" in up["summary"]
          and "reboot required" in up["summary"] and "3 remaining" in up["summary"]
          and "verified" in up["summary"],
          up["summary"])
    rb = next(r for r in rows if r["kind"] == "reboot")
    check("reboot summary", "manual" in rb["summary"] and "verified" in rb["summary"],
          rb["summary"])
    check("check summary", "5 update item(s)" in rows[0]["summary"]
          and "reboot pending" in rows[0]["summary"], rows[0]["summary"])
    ar = next(r for r in rows if r["kind"] == "autoremove")
    check("autoremove summary", "autoremove" in ar["summary"]
          and "rc=0" in ar["summary"], ar["summary"])
    check("host filter", h.recent("other") == [])
    # persistence across instances
    h2 = History(tmp.name)
    check("persists across instances", len(h2.recent("hx")) == 4)
    os.unlink(tmp.name)


def test_keys():
    print("ssh keys:")
    import shutil
    import stat
    import tempfile

    from updata.keys import KeyManager

    tmpdir = tempfile.mkdtemp()
    km = KeyManager(tmpdir)
    check("no key initially", not km.exists())
    check("info before gen", km.info()["public_key"] is None)
    res = km.generate()
    check("generated", res["generated"] is True)
    check("exists", km.exists())
    pub = km.public_key()
    check("pubkey format", pub.startswith("ssh-ed25519 "), pub[:30])
    check("fingerprint", bool(km.fingerprint()))
    mode = stat.S_IMODE(km.private_path.stat().st_mode)
    check("private 600", mode == 0o600, oct(mode))
    # the keys dir itself is 0700 when the manager creates it
    sub = Path(tmpdir) / "subkeys"
    km_sub = KeyManager(sub)
    km_sub.generate()
    dmode = stat.S_IMODE(sub.stat().st_mode)
    check("keys dir 700", dmode == 0o700, oct(dmode))
    res2 = km.generate()
    check("no regen without force", res2["generated"] is False)
    res3 = km.generate(force=True)
    check("regen with force", res3["generated"] is True)
    check("pubkey changed", km.public_key() != pub)
    # cryptography fallback (used when ssh-keygen is absent)
    tmpdir2 = tempfile.mkdtemp()
    km2 = KeyManager(tmpdir2)
    km2._generate_cryptography("test-comment")
    check("cryptography fallback exists", km2.exists())
    check("cryptography pub format", km2.public_key().startswith("ssh-ed25519 "))
    priv = km2.private_path.read_text()
    check("cryptography priv format",
          priv.startswith("-----BEGIN") or priv.startswith("OpenSSH"), priv[:20])
    shutil.rmtree(tmpdir, ignore_errors=True)
    shutil.rmtree(tmpdir2, ignore_errors=True)


def test_verify():
    print("post-upgrade verify:")
    from updata.backends import UpdateItem, get_backend

    host = Host(name="v", host="10.0.0.1")
    b = get_backend(host)
    rem = [UpdateItem(name="bash", old_version="1", new_version="2", origin="x")]
    ok, detail = b.verify(FakeJob(), ["bash"], rem)
    check("straggler detected", not ok and "bash" in detail, detail)
    ok, detail = b.verify(FakeJob(), ["bash", "acl"], [])
    check("clean verify", ok and "2/2" in detail, detail)
    ok, detail = b.verify(FakeJob(), [], rem)
    check("all: remaining reported", not ok and "1 item(s)" in detail, detail)
    ok, detail = b.verify(FakeJob(), [], [])
    check("all: clean", ok, detail)
    qh = Host(name="q", host="10.0.0.2", type="qnap")
    qb = get_backend(qh)
    ok, detail = qb.verify(FakeJob(), ["QTS firmware"], [])
    check("qnap deferred to reboot", ok and "reboot" in detail.lower(), detail)


def test_auth():
    print("auth:")
    import os
    import tempfile

    from updata.auth import AuthManager, hash_password, verify_password

    # unit: hashing + manager
    h = hash_password("hunter2hunter2")
    check("hash format", h.startswith("pbkdf2:sha256:600000$"))
    check("verify ok", verify_password("hunter2hunter2", h))
    check("verify wrong", not verify_password("hunter2hunter3", h))
    check("verify garbage", not verify_password("x", "garbage"))

    tmpdir = tempfile.mkdtemp()
    am = AuthManager(tmpdir)
    check("not configured", not am.configured())
    k1 = am.secret_key()
    check("secret 32 bytes", len(k1) == 32)
    check("secret persists", am.secret_key() == k1)
    am.set_password("s3cret-pass")
    check("configured", am.configured())
    check("check ok", am.check("s3cret-pass"))
    check("check bad", not am.check("nope"))
    check("change ok", am.change("s3cret-pass", "n3w-pass-99"))
    check("changed", am.check("n3w-pass-99") and not am.check("s3cret-pass"))
    check("change wrong old", not am.change("bad", "x"))

    # env bootstrap
    os.environ["UPDATA_PASSWORD"] = "env-boot-123"
    am2 = AuthManager(tempfile.mkdtemp())
    rec = am2.get()
    check("env bootstrap", rec is not None and am2.check("env-boot-123"))
    del os.environ["UPDATA_PASSWORD"]

    # first-run setup flow on a fresh app
    import updata.app as app_mod

    hosts_tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    hosts_tmp.write("hosts:\n  - name: only\n    host: 10.9.9.9\n")
    hosts_tmp.close()
    os.environ["UPDATA_HOSTS"] = hosts_tmp.name
    os.environ["UPDATA_DB"] = tempfile.mkdtemp() + "/h.db"
    os.environ["UPDATA_KEYS"] = tempfile.mkdtemp()
    os.environ["UPDATA_DATA"] = tempfile.mkdtemp()
    app2 = app_mod.create_app()
    app2.testing = True
    c = app2.test_client()
    r = c.get("/", follow_redirects=False)
    check("gate redirects to login",
          r.status_code == 302 and "/login" in r.headers.get("Location", ""), str(r.status_code))
    r = c.get("/login")
    check("setup page on first run", "Set up" in r.get_data(as_text=True))
    check("setup page asks for a username, no prefill",
          'name="username"' in r.get_data(as_text=True)
          and 'value="admin"' not in r.get_data(as_text=True))
    r = c.post("/login", data={"username": "admin", "password": "short", "password2": "first-run-pass"})
    check("short pw rejected", r.status_code == 400
          and "at least 8" in r.get_data(as_text=True))
    r = c.post("/login", data={"username": "admin", "password": "smoke-test-pass", "password2": "mismatch"},
               follow_redirects=True)
    check("mismatch rejected", "do not match" in r.get_data(as_text=True))
    r = c.post("/login", data={"username": "smokeadmin", "password": "smoke-test-pass", "password2": "smoke-test-pass"},
               follow_redirects=True)
    check("setup signs in", r.status_code == 200
          and "Dashboard" in r.get_data(as_text=True))
    r = c.get("/")
    check("session works", r.status_code == 200)
    r = c.get("/logout", follow_redirects=False)
    check("logout redirects", r.status_code == 302)
    r = c.get("/")
    check("gate again after logout", r.status_code == 302)
    r = c.post("/login", data={"username": "smokeadmin", "password": "smoke-test-pass"}, follow_redirects=True)
    check("re-login", "Dashboard" in r.get_data(as_text=True))
    # sign out from anywhere (v0.88.0): topbar button on every page,
    # hidden on the login screen itself
    r = c.get("/")
    check("topbar: sign-out button on the dashboard",
          'href="/logout"' in r.get_data(as_text=True)
          and "Sign out" in r.get_data(as_text=True))
    c3 = app2.test_client()  # no session — the login screen itself
    r = c3.get("/login")
    check("topbar: no sign-out on the login screen",
          'href="/logout"' not in r.get_data(as_text=True))
    # unauthenticated API -> 401 JSON, wrong password -> 401
    c2 = app2.test_client()
    r = c2.get("/api/host/only/active")
    check("api 401 unauthenticated", r.status_code == 401, str(r.status_code))
    r = c2.post("/login", data={"username": "smokeadmin", "password": "wrong"})
    check("wrong password 401", r.status_code == 401, str(r.status_code))
    # username required at sign-in (v0.89.0): a wrong or missing username
    # folds into one 401 — and the pre-rename default no longer works
    r = c2.post("/login", data={"username": "admin", "password": "wrong"})
    check("wrong username 401", r.status_code == 401
          and "wrong username or password" in r.get_data(as_text=True))
    r = c2.post("/login", data={"username": "admin", "password": "smoke-test-pass"})
    check("missing username 401", r.status_code == 401
          and "wrong username or password" in r.get_data(as_text=True))
    Path(hosts_tmp.name).unlink()


def test_notify():
    print("notifications:")
    import tempfile

    from updata.backends import CheckResult, UpdateItem
    from updata.notify import Message, NotifyManager

    result = CheckResult(
        items=[
            UpdateItem("bash", "5.1", "5.2", "jammy-security", security=True),
            UpdateItem("openssl", "3.0.2", "3.0.3", "jammy-security", security=True),
            UpdateItem("pve-manager", "8.2", "8.3", "pve-no-subscription"),
            UpdateItem("linux-image-6.8.0", "6.8", "6.9", "noble-updates"),
            UpdateItem("QTS firmware", "5.2.10", "5.2.12", "qnap firmware",
                       kind="firmware"),
            UpdateItem("Plex Media Server", "1.41", "1.42", "app center",
                       kind="qpkg"),
            UpdateItem("Plex Media Server", "1.42", "1.43", "plex feed",
                       kind="qpkg"),
        ],
        reboot_required=True,
        reboot_pkgs=["linux-image-6.8.0"],
    )
    cats = {c: True for c in ("security", "kernel", "reboot", "firmware",
                              "qpkg", "plex")}
    f = NotifyManager.classify(result, cats)
    check("classify security", f.get("security") == ["bash", "openssl"],
          str(f.get("security")))
    check("classify kernel", f.get("kernel") == ["linux-image-6.8.0"],
          str(f.get("kernel")))
    check("classify reboot", f.get("reboot") == ["linux-image-6.8.0"])
    check("classify firmware", len(f.get("firmware", [])) == 1)
    check("classify qpkg", len(f.get("qpkg", [])) == 1)
    check("classify plex (own source, own category)",
          len(f.get("plex", [])) == 1, str(f.get("plex")))
    check("pve-manager not kernel", "pve-manager" not in f.get("kernel", []))
    cats2 = {"security": False, "kernel": False, "reboot": False,
             "firmware": True, "qpkg": True, "plex": True}
    f2 = NotifyManager.classify(result, cats2)
    check("category toggles", set(f2) == {"firmware", "qpkg", "plex"},
          str(set(f2)))
    fp1 = NotifyManager.fingerprint("h", f)
    check("fingerprint stable", fp1 == NotifyManager.fingerprint("h", dict(f)))
    check("fingerprint varies", fp1 != NotifyManager.fingerprint("h", f2))

    # dedupe + send via a stubbed webhook
    nfile = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
    nfile.close()
    nm = NotifyManager(nfile.name)
    nm.save({"webhook_url": "https://example.test/hook", "enabled": True,
             "interval_hours": 0, "categories": cats})
    check("stats interval default 60", nm.config().get("stats_interval") == 60)
    sent = []
    nm.send = lambda url, embeds: (sent.append((url, embeds)), (True, "HTTP 204"))[1]
    line = nm.notify_findings("h1", f)
    check("notify line", line is not None and "notified" in line, str(line))
    check("webhook used", sent and sent[0][0] == "https://example.test/hook")
    emb = sent[0][1][0]
    check("embed title", emb["title"] == "updata — h1", emb["title"])
    check("embed body", "2 security" in emb["description"]
          and "bash" in emb["description"], emb["description"][:100])
    check("deduped", nm.notify_findings("h1", f) is None)
    f_changed = {**f, "security": f["security"] + ["libssl3"]}
    check("changed set re-notifies",
          nm.notify_findings("h1", f_changed) is not None)
    check("state persisted", "h1" in nm.state())
    nm2 = NotifyManager(nfile.name)
    check("state survives restart", "h1" in nm2.state()
          and nm2.notify_findings("h1", f_changed) is None)
    cfgd = nm2.config()
    cfgd["enabled"] = False
    nm2.save(cfgd)
    before = len(sent)
    nm2.notify_findings("h2", f)
    check("disabled stays silent", len(sent) == before)

    # -- services layer + offline alerts (v0.42) --
    # a legacy top-level webhook_url migrates to a discord service on load
    nfile2 = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
    nfile2.close()
    nmg = NotifyManager(nfile2.name)
    nmg.save({"webhook_url": "https://example.test/hook", "enabled": True,
              "interval_hours": 0, "categories": cats})
    cfg_m = nmg.config()
    check("legacy webhook_url migrates to a service",
          any(s.get("type") == "discord"
              and s.get("webhook_url") == "https://example.test/hook"
              for s in cfg_m.get("services", [])),
          str(cfg_m.get("services")))
    check("services_configured after migration",
          nmg.services_configured(cfg_m))
    sent_d = []
    nmg.send = lambda url, embeds: (
        sent_d.append((url, embeds)), (True, "HTTP 204"))[1]
    results = nmg.dispatch(NotifyManager.test_message())
    check("dispatch hits the service",
          len(results) == 1 and results[0][0] == "discord" and results[0][1],
          str(results))
    check("test message rendered",
          sent_d and sent_d[0][1][0]["title"] == "updata — test",
          sent_d[0][1][0]["title"] if sent_d else "—")

    # -- telegram service (v0.87.0): bot token + chat id, markdown render,
    # 4096-char chunking, missing-field refusal
    from updata.notify import TelegramService
    nmt = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
    nmt.close()
    nmt2 = NotifyManager(nmt.name)
    nmt2.save({"enabled": True, "interval_hours": 0, "categories": cats,
               "services": [{"type": "telegram", "bot_token": "123:abc-TG",
                             "chat_id": "-1001234567890", "enabled": True}]})
    cfg_t = nmt2.config()
    check("telegram: service stored",
          any(s.get("type") == "telegram"
              and s.get("chat_id") == "-1001234567890"
              for s in cfg_t.get("services", [])),
          str(cfg_t.get("services")))
    check("telegram: configured", nmt2.services_configured(cfg_t))
    tg_posts = []
    _orig_tg_post = TelegramService._post
    TelegramService._post = lambda self, text: (
        tg_posts.append(text), (True, "HTTP 200"))[1]
    res_t = nmt2.dispatch(NotifyManager.test_message())
    check("telegram: dispatch ok",
          len(res_t) == 1 and res_t[0][0] == "telegram" and res_t[0][1],
          str(res_t))
    check("telegram: message rendered as markdown",
          tg_posts and tg_posts[0].startswith("**updata — test**")
          and "the services work" in tg_posts[0],
          tg_posts[0] if tg_posts else "—")
    # the bot API's 4096-char cap: a long body chunks into multiple sends
    tg_posts.clear()
    nmt2.dispatch(Message(title="t", lines=["x" * 9000]))
    check("telegram: chunked at 4096", len(tg_posts) == 3
          and all(len(p) <= 4096 for p in tg_posts),
          str([len(p) for p in tg_posts]))
    # missing fields are refused with a clear detail, not sent
    nmt3 = NotifyManager(nmt.name)
    nmt3.save({"enabled": True, "interval_hours": 0, "categories": cats,
               "services": [{"type": "telegram", "bot_token": "123:abc-TG",
                             "chat_id": "", "enabled": True}]})
    res_v = nmt3.dispatch(NotifyManager.test_message())
    check("telegram: missing chat_id refused",
          res_v and res_v[0][0] == "telegram" and not res_v[0][1]
          and "chat id" in res_v[0][2], str(res_v))
    TelegramService._post = _orig_tg_post

    # offline alerts: send, dedupe per outage, recovery re-arms
    nfo = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
    nfo.close()
    nmo = NotifyManager(nfo.name)
    nmo.save({"enabled": True, "interval_hours": 0, "categories": cats,
              "services": [{"type": "discord",
                            "webhook_url": "https://example.test/hook",
                            "enabled": True}],
              "offline_alerts": {"enabled": True, "after_minutes": 5}})
    sent_o = []
    nmo.send = lambda url, embeds: (
        sent_o.append(embeds), (True, "HTTP 204"))[1]
    line = nmo.notify_offline("downhost", 320)
    check("offline alert sent", line is not None and "offline" in line,
          str(line))
    check("offline embed title",
          sent_o and sent_o[0][0]["title"] == "updata — downhost ⚠ offline",
          sent_o[0][0]["title"] if sent_o else "—")
    check("offline deduped per outage",
          nmo.notify_offline("downhost", 400) is None)
    check("recovery clears + notes",
          nmo.notify_online("downhost", 320) is not None
          and nmo.state()["downhost"].get("off_fp") is None)
    check("recovery re-arms a new outage",
          nmo.notify_offline("downhost", 320) is not None)
    check("reboot_grace defaults to 15",
          nmo.config()["offline_alerts"].get("reboot_grace") == 15,
          str(nmo.config()["offline_alerts"]))
    # reboot context (v0.57): past the grace window the alert escalates
    nrb = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
    nrb.close()
    nmr = NotifyManager(nrb.name)
    nmr.save({"enabled": True, "interval_hours": 0, "categories": cats,
              "services": [{"type": "discord",
                            "webhook_url": "https://example.test/hook",
                            "enabled": True}],
              "offline_alerts": {"enabled": True, "after_minutes": 5,
                                 "reboot_grace": 15}})
    sent_r = []
    nmr.send = lambda url, embeds: (sent_r.append(embeds), (True, "HTTP 204"))[1]
    line_r = nmr.notify_offline("rbhost", 320, rebooted=True,
                                since_reboot_s=1000, grace_s=900)
    check("reboot-aware offline alert", line_r is not None
          and "after reboot" in line_r, str(line_r))
    check("reboot-aware offline title",
          sent_r and sent_r[0][0]["title"] == "updata — rbhost ⚠ offline after reboot",
          sent_r[0][0]["title"] if sent_r else "—")
    check("reboot-aware offline body",
          sent_r and "after a reboot" in sent_r[0][0]["description"],
          sent_r[0][0]["description"][:80] if sent_r else "—")
    line_b = nmr.notify_online("rbhost", 320, rebooted=True)
    check("reboot-aware recovery note", line_b is not None
          and any("after a reboot" in e[0]["description"] for e in sent_r[1:]),
          str([e[0]["description"][:60] for e in sent_r[1:]]))
    # categories relevant per host type (v0.58): the per-host tabs show
    # only what the type can produce
    from updata.notify import CATEGORIES as _CATS, relevant_categories
    check("relevant categories per host type",
          relevant_categories("apt") == ("security", "kernel", "reboot")
          and relevant_categories("qnap") == ("firmware", "qpkg", "plex",
                                              "reboot")
          and relevant_categories("ha") == ("ha",)
          and relevant_categories("weird") == _CATS,
          str(relevant_categories("apt")))
    cfgd2 = nmo.config()
    cfgd2["offline_alerts"] = {"enabled": False, "after_minutes": 5}
    nmo.save(cfgd2)
    before_o = len(sent_o)
    nmo.notify_offline("downhost2", 320)
    check("offline alerts disabled", len(sent_o) == before_o)

    # per-host notification overrides: the effective_* helpers merge a host's
    # overrides over the fleet defaults (categories / thresholds / offline)
    from updata.hosts import Host
    nfh = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
    nfh.close()
    nmh = NotifyManager(nfh.name)
    nmh.save({
        "enabled": True, "interval_hours": 0,
        "categories": {c: True for c in ("security", "kernel", "reboot",
                                         "firmware", "qpkg", "ha")},
        "system_alerts": {"enabled": True, "disk_pct": 90, "cpu_pct": 85,
                          "cpu_minutes": 5, "mem_pct": 90},
        "offline_alerts": {"enabled": True, "after_minutes": 5},
        "hosts": {"qnap1": {
            "categories": {"kernel": False},
            "system_alerts": {"disk_pct": 70},
            "offline_alerts": {"after_minutes": 15},
        }},
    })
    check("host_overrides: empty for an untouched host",
          nmh.host_overrides("fake") == {}, str(nmh.host_overrides("fake")))
    ec = nmh.effective_categories("qnap1")
    check("effective_categories: host override merges over fleet",
          ec.get("kernel") is False and ec.get("security") is True, str(ec))
    check("effective_categories: untouched host inherits fleet",
          nmh.effective_categories("fake") == nmh.config()["categories"])
    check("effective_thresholds: plain host inherits fleet",
          nmh.effective_thresholds(Host(name="fake", host="10.0.0.1"))
          ["disk_pct"] == 90)
    check("effective_thresholds: host-form alerts apply",
          nmh.effective_thresholds(
              Host(name="fake", host="10.0.0.1", alerts={"disk_pct": 80}))
          ["disk_pct"] == 80)
    check("effective_thresholds: per-host override wins over both",
          nmh.effective_thresholds(Host(name="qnap1", host="10.0.0.2"))
          ["disk_pct"] == 70)
    check("effective_offline: host override merges",
          nmh.effective_offline("qnap1").get("after_minutes") == 15
          and nmh.effective_offline("qnap1").get("enabled") is True)
    check("effective_offline: untouched host inherits fleet",
          nmh.effective_offline("fake").get("after_minutes") == 5)
    Path(nfh.name).unlink()
    Path(nmt.name).unlink()
    Path(nfile2.name).unlink()
    Path(nfo.name).unlink()
    Path(nfile.name).unlink()


def test_settings():
    print("settings:")
    import os
    import tempfile

    from updata.settings import SettingsManager

    # unit: round-trip + fallback chain
    d = tempfile.mkdtemp()
    sm = SettingsManager(d)
    check("default username", sm.username() == "admin", sm.username())
    check("default port", sm.port() == 8099, str(sm.port()))
    sm.set_username("youruser")
    check("username round-trip", sm.username() == "youruser")
    sm.set_port(9000)
    check("port round-trip", sm.port() == 9000)
    # dashboard layout (v0.45): sort mode + custom order
    check("dashboard_sort default custom", sm.dashboard_sort() == "custom")
    check("dashboard_order default empty", sm.dashboard_order() == [])
    sm.set_dashboard_sort("name")
    check("dashboard_sort round-trip", sm.dashboard_sort() == "name")
    sm.set_dashboard_order(["b", "a"])
    check("dashboard_order round-trip", sm.dashboard_order() == ["b", "a"])
    sm.set_dashboard_sort("bogus")
    check("dashboard_sort invalid -> custom", sm.dashboard_sort() == "custom")
    # accent theme (v0.72.0)
    check("accent default orange", sm.accent() == "orange")
    sm.set_accent("blue")
    check("accent round-trip", sm.accent() == "blue")
    sm.set_accent("chartreuse")
    check("accent invalid -> orange", sm.accent() == "orange")
    sm2 = SettingsManager(d)
    check("persists", sm2.username() == "youruser" and sm2.port() == 9000)
    check("dashboard layout persists",
          sm2.dashboard_sort() == "custom" and sm2.dashboard_order() == ["b", "a"])
    # auth.json fallback when settings.json has no username
    d2 = tempfile.mkdtemp()
    sm3 = SettingsManager(d2)
    (Path(d2) / "auth.json").write_text(
        '{"user": "fromauth", "password_hash": "x"}')
    check("auth.json fallback", sm3.username() == "fromauth", sm3.username())

    # app level
    hosts_tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    hosts_tmp.write("hosts:\n  - name: only\n    host: 10.9.9.9\n")
    hosts_tmp.close()
    os.environ["UPDATA_HOSTS"] = hosts_tmp.name
    os.environ["UPDATA_DB"] = tempfile.mkdtemp() + "/h.db"
    os.environ["UPDATA_KEYS"] = tempfile.mkdtemp()
    os.environ["UPDATA_DATA"] = tempfile.mkdtemp()
    os.environ["UPDATA_PASSWORD"] = "smoke-test-pass"
    import updata.app as app_mod
    app = app_mod.create_app()
    app.testing = True
    c = app.test_client()
    pw = "smoke-test-pass"
    c.post("/login", data={"username": "admin", "password": pw})

    r = c.get("/settings")
    check("settings page 200", r.status_code == 200)
    sbody = r.get_data(as_text=True)
    check("settings tabs", 'data-tab="network"' in sbody
          and 'data-tab="access"' in sbody
          and 'data-tab="notifications"' in sbody
          and 'data-panel="network"' in sbody
          and 'data-panel="access" hidden' in sbody
          and 'data-panel="notifications" hidden' in sbody)
    check("settings tab membership",
          sbody.index('data-panel="network"')
          < sbody.index('value="account"')
          < sbody.index('data-panel="access"')
          < sbody.index('data-panel="notifications"')
          < sbody.index('action="/notifications"'))
    body = r.get_data(as_text=True)
    check("settings paths panel", "hosts.yaml" in body
          and "settings.json" in body)
    # the existence flag: settings.json hasn't been created yet (no save
    # has run), so its row is marked "not created yet"
    import re as _re
    m = _re.search(r"settings\.json</b>\s*(<span|<br)", body)
    check("settings.json marked not-created",
          m is not None and m.group(1) == "<span", str(m and m.group(1)))
    check("footer corrected", "Everything except" in body
          and "UPDATA_STATE" in body)
    check("settings shows username", 'value="admin"' in body)
    # telegram service block (v0.87.0): fields + end-user setup guide
    check("telegram: setup block on the settings page",
          'name="tg_token"' in body and 'name="tg_chat"' in body
          and "BotFather" in body and "getUpdates" in body)

    # accent theme (v0.72.0): swatches, instant switch, unknown rejected
    check("accent: six swatches render", body.count('class="accent-dot') == 6,
          str(body.count('class="accent-dot')))
    check("accent: page renders data-accent", 'data-accent="orange"' in body)
    r = c.post("/settings", data={"action": "accent", "accent": "blue"},
               follow_redirects=True)
    abody = r.get_data(as_text=True)
    check("accent: POST switches theme", 'data-accent="blue"' in abody
          and "accent: blue" in abody)
    r = c.post("/settings", data={"action": "accent", "accent": "chartreuse"},
               follow_redirects=True)
    abody = r.get_data(as_text=True)
    check("accent: unknown rejected", 'data-accent="blue"' in abody
          and "unknown accent" in abody)
    from updata.settings import ACCENT_NAMES
    css = (ROOT / "updata" / "static" / "style.css").read_text()
    check("accent: every theme has a CSS block",
          all(f'[data-accent="{n}"]' in css for n in ACCENT_NAMES
              if n != "orange")
          and "--accent-line" in css and "--accent-tint" in css)
    check("accent: every swatch has a name-class background rule",
          all(f'.accent-dot.{n}' in css for n in ACCENT_NAMES),
          str([n for n in ACCENT_NAMES if f'.accent-dot.{n}' not in css]))
    check("accent: swatches carry the name class",
          'accent-dot orange' in body and 'accent-dot pink' in body)

    # username-only change
    r = c.post("/settings", data={"action": "account", "username": "youruser"},
               follow_redirects=True)
    check("username changed", "account saved" in r.get_data(as_text=True))
    check("username on page", 'value="youruser"' in r.get_data(as_text=True))
    # the flag flips: the save wrote settings.json, so its row is no
    # longer marked "not created yet"
    body_after = c.get("/settings").get_data(as_text=True)
    m2 = _re.search(r"settings\.json</b>\s*(<span|<br)", body_after)
    check("settings.json unmarked after save",
          m2 is not None and m2.group(1) == "<br", str(m2 and m2.group(1)))

    # username + password change together — the change revokes ALL sessions,
    # so the actor is bounced to login and must re-authenticate with the new one
    np456 = "newpass-456"
    r = c.post("/settings", data={"action": "account", "username": "youruser",
                                  "old": pw, "new": np456,
                                  "new2": np456}, follow_redirects=True)
    body = r.get_data(as_text=True)
    check("password change killed session", "Sign in" in body
          and "account saved" not in body, body[:200])
    r = c.post("/login", data={"username": "youruser", "password": np456}, follow_redirects=True)
    check("password changed via settings",
          "Dashboard" in r.get_data(as_text=True))

    # wrong current password rejected
    r = c.post("/settings", data={"action": "account", "username": "youruser",
                                  "old": "bad", "new": "xxxxxxx!",
                                  "new2": "xxxxxxx!"}, follow_redirects=True)
    check("wrong current rejected",
          "current password is wrong" in r.get_data(as_text=True))

    # port
    r = c.post("/settings", data={"action": "server", "port": "9001"},
               follow_redirects=True)
    check("port saved", "restart updata" in r.get_data(as_text=True))
    r = c.post("/settings", data={"action": "server", "port": "99999"},
               follow_redirects=True)
    check("bad port rejected", "port must be 1-65535" in r.get_data(as_text=True))

    # /account GET redirects to settings
    r = c.get("/account", follow_redirects=False)
    check("account redirects to settings", r.status_code == 302
          and "/settings" in r.headers.get("Location", ""),
          str(r.status_code))
    Path(hosts_tmp.name).unlink()


def test_stats():
    print("system stats:")
    import tempfile
    from collections import deque

    from updata.hosts import Host
    from updata.notify import NotifyManager
    from updata.stats import StatsSampler, cpu_pct, ha_wants_stats, parse_stats

    snap = parse_stats(STATS_OUTPUT)
    check("parse cpu", snap["cpu_pct"] == 21.2, str(snap["cpu_pct"]))
    check("parse load", snap["load1"] == 2.1)
    check("parse mem", snap["mem_used_pct"] == 50.0)
    check("parse disks", len(snap["disks"]) == 2, str(snap["disks"]))
    root = next(d for d in snap["disks"] if d["mount"] == "/")
    check("root disk pct", root["used_pct"] == 71.0, str(root["used_pct"]))
    check("pseudo excluded",
          all(d["device"] not in ("tmpfs", "efivarfs") for d in snap["disks"]))
    check("network mounts excluded",
          all(d["mount"] not in ("/mnt/ha_config", "/mnt/storage")
              for d in snap["disks"]), str(snap["disks"]))
    # v0.68.4: one row per device — the ASWT addon container df's one
    # partition fifteen ways (bind mounts of the host data partition).
    # Representative: shortest mount, file-level binds (/etc/*, /run/*)
    # ranked last.
    BIND_OUT = STATS_OUTPUT.replace(
        "/dev/sda2 1024000 512000 512000 50% /var/lib/vz",
        "/dev/sda1 41287680 29000000 12287680 71% /data\n"
        "/dev/sda1 41287680 29000000 12287680 71% /addons\n"
        "/dev/sda1 41287680 29000000 12287680 71% /etc/hosts\n"
        "/dev/sda2 1024000 512000 512000 50% /var/lib/vz")
    bsnap = parse_stats(BIND_OUT)
    check("bind mounts collapse per device",
          [d["mount"] for d in bsnap["disks"]] == ["/", "/var/lib/vz"],
          str([d["mount"] for d in bsnap["disks"]]))
    check("parse uptime", snap["uptime_s"] == 123456.78)
    check("garbage -> None", parse_stats("hello") is None)
    check("cpu single sample", cpu_pct([[1, 1, 1, 1, 0, 0, 0, 0]]) is None)

    # ha hosts: stats are gated on SSH credentials — the token covers
    # updates, not the box's own CPU / memory / disk
    check("ha_wants_stats: key or password enables ha stats",
          ha_wants_stats(Host(name="h", host="h", type="ha", key_file="/k"))
          and ha_wants_stats(Host(name="h", host="h", type="ha",
                                  password="ha-stats-pw"))
          and not ha_wants_stats(Host(name="h", host="h", type="ha",
                                      token="t")))

    # sampler + violations
    class StubSSH:
        def __init__(self, host):
            self.host = host

        def run(self, cmd, timeout=300, sudo=None):
            return (0, STATS_OUTPUT, "")

    sampler = StatsSampler(StubSSH, interval=60)
    h = Host(name="statshost", host="10.9.9.1")
    snap2 = sampler.sample(h)
    check("sample via ssh", snap2 is not None and snap2["cpu_pct"] == 21.2)
    cfg = {"disk_pct": 70, "cpu_pct": 85, "cpu_minutes": 5, "mem_pct": 90}
    v = sampler.violations("statshost", snap2, cfg)
    check("disk violation", any("disk /" in x for x in v), str(v))
    check("no mem violation", not any("memory" in x for x in v))
    check("no cpu violation (1 sample)", not any("cpu" in x for x in v))
    # sustained cpu: backfill the history ring
    now = time.time()
    sampler.cpu_history["statshost"] = deque(
        [(now - 300 + i * 60, 90.0) for i in range(6)])
    v2 = sampler.violations("statshost", snap2, cfg)
    check("sustained cpu violation",
          any("cpu" in x and "avg" in x for x in v2), str(v2))
    # single hot sample -> no alert
    sampler.cpu_history["statshost"] = deque([(now, 95.0)])
    v3 = sampler.violations("statshost", snap2, cfg)
    check("single hot sample no alert", not any("cpu" in x for x in v3))

    # idle gate: the sampler pauses when the UI has seen no requests
    import updata.app as app_mod
    now = time.time()
    check("stats_idle fresh", not app_mod.stats_idle({"ts": now}))
    check("stats_idle stale", app_mod.stats_idle({"ts": now - 300}))
    check("stats_idle never seen", app_mod.stats_idle({}))
    check("stats_idle custom grace",
          not app_mod.stats_idle({"ts": now - 100}, grace=200))

    # notify_system dedupe / recovery / disabled
    nfile = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
    nfile.close()
    nm = NotifyManager(nfile.name)
    nm.save({"webhook_url": "https://example.test/hook", "enabled": True,
             "interval_hours": 0,
             "categories": {c: True for c in
                            ("security", "kernel", "reboot", "firmware", "qpkg")},
             "system_alerts": {"enabled": True, "disk_pct": 70, "cpu_pct": 85,
                               "cpu_minutes": 5, "mem_pct": 90}})
    sent2 = []
    nm.send = lambda url, embeds: (sent2.append(embeds), (True, "HTTP 204"))[1]
    viols = ["disk / at 71.0% (39G)"]
    line = nm.notify_system("statshost", viols)
    check("system alert sent", line is not None and "system alert" in line,
          str(line))
    check("system embed title",
          sent2[0][0]["title"] == "updata — statshost ⚠ system",
          sent2[0][0]["title"])
    check("system deduped", nm.notify_system("statshost", viols) is None)
    viols2 = ["disk / at 71.0% (39G)", "memory at 91.0%"]
    check("changed violations re-alert",
          nm.notify_system("statshost", viols2) is not None)
    check("recovery clears",
          nm.notify_system("statshost", []) is None
          and nm.state()["statshost"].get("sys_fp") is None)
    check("recurrence re-alerts",
          nm.notify_system("statshost", viols) is not None)
    cfgd = nm.config()
    cfgd["system_alerts"] = {**cfgd["system_alerts"], "enabled": False}
    nm.save(cfgd)
    before = len(sent2)
    nm.notify_system("other", viols)
    check("system alerts disabled", len(sent2) == before)
    Path(nfile.name).unlink()


def test_qnap_storage_filter():
    print("qnap storage filter:")
    from updata.hosts import Host
    from updata.stats import (NETWORK_DEVICE_RE, PSEUDO_DEVICE_RE,
                              StatsSampler, _qnap_system_disk)

    # the network regex must catch an NFS root export (host:/, no path)
    check("network host:/ caught", bool(NETWORK_DEVICE_RE.match("10.0.0.53:/")))
    check("network host:/path caught",
          bool(NETWORK_DEVICE_RE.match("10.0.0.53:/mnt")))
    check("local device not network",
          not NETWORK_DEVICE_RE.match("/dev/sda1"))

    # a /dev/-prefixed pseudo block device is caught (loop0 etc.)
    check("dev/loop0 is pseudo",
          bool(PSEUDO_DEVICE_RE.match("/dev/loop0".removeprefix("/dev/"))))

    # the qnap system-disk predicate
    check("qnap /mnt/ext is system",
          _qnap_system_disk({"mount": "/mnt/ext", "device": "/dev/md13"}))
    check("qnap none-root is system",
          _qnap_system_disk({"mount": "/", "device": "none"}))
    check("qnap volume kept",
          not _qnap_system_disk({"mount": "/share/CACHEDEV1_DATA",
                                 "device": "/dev/mapper/cachedev1"}))

    # integration: a qnap-type host sees only the real volumes
    class QNapSSH:
        def __init__(self, host):
            self.host = host

        def run(self, cmd, timeout=300, sudo=None):
            return (0, QNAP_STATS_OUTPUT, "")

    sampler = StatsSampler(QNapSSH, interval=60)
    qh = Host(name="qnap1", host="10.9.9.51", type="qnap")
    qsnap = sampler.sample(qh)
    check("qnap disks = volumes only",
          [d["mount"] for d in qsnap["disks"]]
          == ["/share/CACHEDEV1_DATA", "/share/CACHEDEV2_DATA"],
          str([d["mount"] for d in qsnap["disks"]]))

    # a non-qnap host keeps the /mnt system mounts (loop0 + NFS still go)
    ah = Host(name="qnap-plain", host="10.9.9.52")
    asnap = sampler.sample(ah)
    mounts = [d["mount"] for d in asnap["disks"]]
    check("plain host keeps /mnt system mounts",
          "/mnt/ext" in mounts and "/mnt/HDA_ROOT" in mounts, str(mounts))
    check("plain host filters loop0 + NFS root",
          "/mnt/ext/opt/FileStation5" not in mounts
          and not any(m.startswith("/share/external") for m in mounts),
          str(mounts))


def test_idle_interval():
    from updata.stats import idle_interval
    check("idle default 300", idle_interval({}) == 300.0)
    cfg = {"idle_stats_interval": 300, "system_alerts": {"cpu_minutes": 5}}
    check("idle 300 cpu5 kept", idle_interval(cfg) == 300.0)
    cfg = {"idle_stats_interval": 200, "system_alerts": {"cpu_minutes": 5}}
    check("idle dead zone -> 240", idle_interval(cfg) == 240.0)
    cfg = {"idle_stats_interval": 600, "system_alerts": {"cpu_minutes": 5}}
    check("idle above window -> clamp", idle_interval(cfg) == 300.0)
    cfg = {"idle_stats_interval": 300, "system_alerts": {"cpu_minutes": 3}}
    check("idle cpu3 -> clamp 180", idle_interval(cfg) == 180.0)
    cfg = {"idle_stats_interval": 150, "system_alerts": {"cpu_minutes": 5}}
    check("idle 150 kept", idle_interval(cfg) == 150.0)
    check("idle min clamp 60", idle_interval({"idle_stats_interval": 30}) == 60.0)
    check("idle bad value -> default", idle_interval({"idle_stats_interval": "x"}) == 300.0)


def test_sessions():
    print("sessions:")
    import tempfile

    from updata.sessions import SessionManager

    d = tempfile.mkdtemp()
    sm = SessionManager(d)
    s1 = sm.issue()
    check("issue + active", sm.active(s1) and len(s1) >= 20, s1)
    check("unknown sid", not sm.active("nope"))
    check("empty sid", not sm.active("") and not sm.active(None))
    # single-session policy: a second issue revokes the first
    s2 = sm.issue()
    check("single session", not sm.active(s1) and sm.active(s2))
    sm.revoke(s2)
    check("revoke", not sm.active(s2))
    s3 = sm.issue()
    check("count", sm.count() == 1, str(sm.count()))
    sm.revoke_all()
    check("revoke_all", not sm.active(s3) and sm.count() == 0)
    # file-backed: a fresh manager (app restart) sees the same registry
    s4 = sm.issue()
    sm2 = SessionManager(d)
    check("survives restart", sm2.active(s4))
    sm2.revoke_all()
    check("file 0600",
          oct((Path(d) / "sessions.json").stat().st_mode)[-3:] == "600",
          oct((Path(d) / "sessions.json").stat().st_mode))

    # idle timeout: 30 min default — a hit slides the clock, an aged
    # session expires lazily and is purged from the registry
    import json as _json
    import os as _os

    def age(sid, seconds):
        p = Path(d) / "sessions.json"
        rec = _json.loads(p.read_text())
        rec[sid] = time.time() - seconds
        p.write_text(_json.dumps(rec))

    sm3 = SessionManager(d)
    s5 = sm3.issue()
    age(s5, 29 * 60)
    sm4 = SessionManager(d)  # fresh cache reads the aged file
    check("idle: 29 min still alive", sm4.active(s5))
    ts = _json.loads((Path(d) / "sessions.json").read_text())[s5]
    check("idle: hit slides the clock", ts > time.time() - 60, str(ts))
    age(s5, 31 * 60)
    sm5 = SessionManager(d)
    check("idle: 31 min expired", not sm5.active(s5))
    check("idle: expired purged", sm5.count() == 0, str(sm5.count()))
    check("idle: default is 30 min", SessionManager(d).idle_timeout == 1800.0)
    check("idle: ctor override", SessionManager(d, idle_timeout=45).idle_timeout == 45.0)
    _os.environ["UPDATA_SESSION_IDLE"] = "42"
    check("idle: env override", SessionManager(d).idle_timeout == 42.0)
    del _os.environ["UPDATA_SESSION_IDLE"]


def test_mfa():
    print("mfa / totp:")
    import json
    import tempfile

    from updata.auth import (AuthManager, generate_totp_secret, totp_code,
                             totp_uri, verify_totp)

    # RFC 6238 SHA-1 vectors: secret "12345678901234567890" (ASCII)
    vec = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    for t, want in ((59, "287082"), (1111111109, "081804"),
                    (1111111111, "050471"), (2000000000, "279037")):
        got = totp_code(vec, t=t)
        check(f"rfc6238 t={t}", got == want, f"{got} != {want}")

    sec = generate_totp_secret()
    check("secret shape", len(sec) == 32 and sec.isupper() and sec.isalnum(), sec)
    check("secrets unique", generate_totp_secret() != sec)
    code = totp_code(sec)
    check("code shape", len(code) == 6 and code.isdigit(), code)
    check("verify current", verify_totp(sec, code))
    check("verify spaced", verify_totp(sec, f"{code[:3]} {code[3:]}"))
    bad = "000000" if code != "000000" else "111111"
    check("verify wrong", not verify_totp(sec, bad))
    check("verify empty", not verify_totp(sec, ""))
    check("verify short", not verify_totp(sec, "12"))
    prev = totp_code(sec, t=time.time() - 30)
    check("window accepts prev step", verify_totp(sec, prev))

    uri = totp_uri("admin", sec)
    check("uri shape", uri.startswith("otpauth://totp/updata:admin?secret=")
          and "period=30" in uri and "algorithm=SHA1" in uri, uri)

    # enrollment lifecycle (auth.json record)
    d = tempfile.mkdtemp()
    ap = Path(d) / "auth.json"
    ph = "pbkdf2:sha256:600000$aa$bb"
    ap.write_text(json.dumps({"user": "admin", "password_hash": ph}))
    am = AuthManager(d)
    check("no totp initially", am.totp_secret() is None and not am.totp_enabled())
    am.set_totp_pending(generate_totp_secret())
    check("pending stored", am.totp_pending() is not None
          and am.totp_secret() is None)
    check("enable promotes", am.enable_totp() is True
          and am.totp_enabled() and am.totp_pending() is None
          and am.totp_secret() is not None)
    check("password_hash preserved",
          json.loads(ap.read_text())["password_hash"] == ph)
    check("auth.json 0600", oct(ap.stat().st_mode)[-3:] == "600",
          oct(ap.stat().st_mode))
    # -- recovery codes (same manager, totp active) --
    from updata.auth import generate_recovery_codes, recovery_code_hash
    codes = generate_recovery_codes()
    check("recovery count", len(codes) == 10, str(len(codes)))
    check("recovery format",
          all(len(c) == 11 and c[5] == "-" for c in codes), codes[0])
    check("recovery unique", len(set(codes)) == 10)
    am.set_recovery_codes([recovery_code_hash(c) for c in codes])
    check("recovery stored", len(am.recovery_codes()) == 10)
    check("use recovery", am.use_recovery_code(codes[0]))
    check("consumed", not am.use_recovery_code(codes[0]))
    check("normalised", am.use_recovery_code(f" {codes[1].lower()} "))
    check("wrong recovery", not am.use_recovery_code("AAAAA-BBBBB"))
    check("empty recovery", not am.use_recovery_code(""))
    am.set_recovery_pending(codes[2:4])
    check("pending take clears", am.take_recovery_pending() == codes[2:4]
          and am.recovery_pending() is None)
    am.disable_totp()
    check("disabled", am.totp_secret() is None and am.totp_pending() is None)
    check("disable clears recovery", am.recovery_codes() == [])
    check("enable with no pending", am.enable_totp() is False)


def test_app():
    print("app flow:")
    import os
    import tempfile

    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    tmp.write(
        "hosts:\n"
        "  - name: fake\n"
        "    host: 10.9.9.9\n"
        "    user: root\n"
        "  - name: slow\n"
        "    host: 10.9.9.10\n"
        "    user: root\n"
        "  - name: qnap1\n"
        "    host: 10.9.9.50\n"
        "    user: admin\n"
        "    type: qnap\n"
        "    port: 2022\n"
        "  - name: ha-box\n"
        "    host: 10.0.0.50\n"
        "    type: ha\n"
        "    token: ha-tok-123\n"
        "  - name: pvebox\n"
        "    host: 10.9.9.20\n"
        "    labels:\n"
        "    - pve\n"
    )
    tmp.close()
    db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db.close()
    os.unlink(db.name)
    os.environ["UPDATA_HOSTS"] = tmp.name
    os.environ["UPDATA_DB"] = db.name
    keysdir = tempfile.mkdtemp()
    authdir = tempfile.mkdtemp()
    os.environ["UPDATA_KEYS"] = keysdir
    os.environ["UPDATA_DATA"] = authdir
    os.environ["UPDATA_PASSWORD"] = "smoke-test-pass"

    import json as _json

    import updata.notify as notify_mod
    notifyfile = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    _json.dump({"webhook_url": "https://discord.example.test/hook",
                "enabled": True, "interval_hours": 0,
                "categories": {c: True for c in notify_mod.CATEGORIES},
                "system_alerts": {"enabled": True, "disk_pct": 70,
                                  "cpu_pct": 85, "cpu_minutes": 5,
                                  "mem_pct": 90}},
               notifyfile)
    notifyfile.close()
    os.environ["UPDATA_NOTIFY"] = notifyfile.name
    sent_embeds = []
    notify_mod.NotifyManager.send = lambda self, url, embeds: (
        sent_embeds.extend(embeds), (True, "HTTP 204"))[1]

    ssh_mod.SSHHost = FakeSSH
    FakeSSH.rebooted.clear()
    FakeSSH.upgraded.clear()
    FakeSSH.dist_done.clear()
    FakeSSH.qpkg_upgraded.clear()
    FakeSSH.calls.clear()
    FakeSSH.sock_id = "65024:111"
    FakeSSH.sock_flip = False
    FakeSSH.sock_restarts.clear()
    FakeSSH.docker_ready = True
    import updata.app as app_mod

    orig_init = FakeSSH.__init__

    def delayed_init(self, host):
        orig_init(self, host)
        if host.name == "slow":
            self.delay = 1.5

    FakeSSH.__init__ = delayed_init

    app = app_mod.create_app()
    app.testing = True
    time.sleep(0.6)  # stats sampler thread: first pass
    client = app.test_client()

    # auth: UPDATA_PASSWORD bootstrapped the store; log in first
    r = client.post("/login", data={"username": "admin", "password": "smoke-test-pass"}, follow_redirects=True)
    check("login", r.status_code == 200
          and "Dashboard" in r.get_data(as_text=True))

    r = client.get("/")
    check("dashboard 200", r.status_code == 200)
    body = r.get_data(as_text=True)
    check("dashboard lists hosts", all(h in body for h in ("fake", "slow", "qnap1")))
    check("ha card: token host shows the API port, not root@22",
          "10.0.0.50:8123 · token" in body)
    check("dashboard meters", 'meter-label">CPU' in body and "21.2%" in body, body[:200])
    check("dashboard meter tiers", "meter-fill ok" in body and "meter-fill hot" in body, body[:200])
    check("card stat chips", "stat-chip" in body and "stat-chip zero" in body, body[:200])
    check("dashboard topbar: Manage hosts (endpoint access moved to settings)",
          "Manage hosts" in body and "SSH keys" not in body)

    # endpoint access lives in the settings access tab; /access deep-links in
    r = client.get("/access")
    check("/access deep-links into the settings access tab",
          r.status_code == 302 and r.headers.get("Location") == "/settings#access")
    check("legacy /keys redirects to /access",
          client.get("/keys").headers.get("Location") == "/access")
    acc_body = client.get("/settings").get_data(as_text=True)
    check("endpoint access title", "Endpoint access" in acc_body)
    check("endpoint access lead: three methods",
          "SSH password" in acc_body and "API token" in acc_body)
    check("access panel empty state", "No key generated yet" in acc_body)
    check("access panel holds the guide (runner key + per-host)",
          "The runner key" in acc_body and "Per-host" in acc_body)
    r = client.post("/access/generate", follow_redirects=True)
    body = r.get_data(as_text=True)
    check("key generated", "ssh-ed25519" in body)
    check("copy button", "Copy public key" in body)
    check("qnap guide (share dir + port)",
          "HDA_DATA" in body and "-p 2022" in body)
    check("ha guide (token note + least-privilege)", "API-monitored" in body
          and "like a password" in body)
    check("ha guide: optional host stats note",
          "Optional — host stats" in body and "Advanced SSH" in body)
    check("README: ha host stats documented",
          "Host stats (optional)" in (ROOT / "README.md").read_text())
    check("README: self-host is a default panel, not an added host",
          "updata host" in (ROOT / "README.md").read_text()
          and "self: true" in (ROOT / "README.md").read_text())
    check("sudoers guide (update user)", "Cmnd_Alias UPDATA" in body)
    check("least-privilege guide names the root operations",
          "--only-upgrade" in body and "autoremove" in body)
    check("least-privilege guide covers password auth + cross-reference",
          "Password auth" in body and "minimum required privileges" in body)
    check("qnap guide: why password over the key",
          "ED25519 key is not allowed" in body)
    check("pve guide: why not the API", "POST /apt/upgrade" in body)
    r = client.post("/api/host/fake/ssh-test")
    d = r.get_json()
    check("ssh-test ok", d["ok"] is True and "updata-ok" in d["detail"], str(d))

    # -- Test button on the host form (/hosts/test) ------------------------------
    from updata.backends import agh as agh_tb, ha as ha_tb
    r = client.post("/hosts/test", data={"name": "", "type": "agh"})
    d = r.get_json()
    check("hosts/test: empty name rejected", d["ok"] is False
          and "required" in d["detail"], str(d))
    agh_tb._http_get = lambda url, auth=None, timeout=12: _json.dumps(
        {"version": "v1.0.2"})
    r = client.post("/hosts/test", data={"name": "agh-btn", "host": "10.9.9.77",
                                          "port": "80", "type": "agh",
                                          "user": "admin", "password": "agh-pw"})
    d = r.get_json()
    check("hosts/test: agh ok", d["ok"] is True and "v1.0.2" in d["detail"], str(d))

    def agh_401(url, auth=None, timeout=12):
        raise OSError("HTTP Error 401: Unauthorized")

    agh_tb._http_get = agh_401
    r = client.post("/hosts/test", data={"name": "agh-btn", "host": "10.9.9.77",
                                          "port": "80", "type": "agh",
                                          "user": "admin", "password": "agh-pw"})
    d = r.get_json()
    check("hosts/test: agh 401 detail", d["ok"] is False
          and "401" in d["detail"], str(d))
    ha_tb._http_get = lambda url, token=None, timeout=12: _json.dumps({"name": "HA"})
    r = client.post("/hosts/test", data={"name": "ha-btn", "host": "10.9.9.78",
                                          "type": "ha", "token": "ha-tok-123"})
    d = r.get_json()
    check("hosts/test: ha ok", d["ok"] is True and "token accepted" in d["detail"], str(d))
    r = client.post("/hosts/test", data={"name": "ha-box", "host": "10.0.0.50",
                                          "type": "ha"})
    d = r.get_json()
    check("hosts/test: edit form merges stored token", d["ok"] is True, str(d))
    r = client.post("/hosts/test", data={"name": "fake", "host": "10.9.9.9",
                                          "user": "root"})
    d = r.get_json()
    check("hosts/test: apt ssh ok", d["ok"] is True
          and d["detail"].startswith("SSH ok"), str(d))

    # -- Docker deployment (v0.71.0) ---------------------------------------------
    rd = (ROOT / "README.md").read_text()
    compose_file = (ROOT / "deploy" / "docker-compose.yml").read_text()
    compose_body = compose_file[compose_file.index("services:"):]
    check("README: compose example mirrors deploy/docker-compose.yml",
          compose_body.strip() in rd)
    check("deploy: Dockerfile + compose + Caddyfile + service unit",
          all((ROOT / "deploy" / f).exists()
              for f in ("Dockerfile", "docker-compose.yml", "Caddyfile",
                        "updata.service")))
    check("README: layout lists the agh backend", "agh.py" in rd)

    # -- README screenshots tie to docs/screenshots/ -----------------------------
    import re
    refs = set(re.findall(r"docs/screenshots/([A-Za-z0-9._-]+\.png)", rd))
    have = {f.name for f in (ROOT / "docs" / "screenshots").iterdir()}
    check("README: every screenshot reference resolves", bool(refs) and refs <= have,
          f"refs={sorted(refs)} have={sorted(have)}")
    check("README: no orphan screenshots", refs == have,
          f"orphans={sorted(have - refs)}")

    # -- offline can't-connect state (v0.73.0): overlay + SW page ----------
    b = (ROOT / "updata" / "templates" / "base.html").read_text()
    check("offline overlay in base layout", 'id="offline-overlay"' in b
          and "updataPing" in b and "updataRetry" in b
          and "visibilitychange" in b)
    check("overlay styled", "#offline-overlay" in
          (ROOT / "updata" / "static" / "style.css").read_text())
    swjs = (ROOT / "updata" / "static" / "sw.js").read_text()
    check("sw: can't-connect page, no stale-shell fallback",
          "Can't connect" in swjs and "OFFLINE_PAGE" in swjs
          and swjs.count("caches.match") == 1)

    # -- live shell final render (v0.73.1): fast jobs keep their story -----
    h = (ROOT / "updata" / "templates" / "host.html").read_text()
    check("live shell renders the final job for fast upgrades",
          "lastJid" in h and "shellFinished" in h
          and "/api/jobs/${lastJid}" in h)

    # -- HA background re-check (v0.73.2): async applies self-heal ----------
    appsrc = (ROOT / "updata" / "app.py").read_text()
    check("ha upgrade schedules a background re-check",
          "recheck-" in appsrc and '"re-check"' in appsrc)
    histsrc = (ROOT / "updata" / "history.py").read_text()
    check("history summarizes re-check events",
          'kind == "re-check"' in histsrc)

    # 409 guard via the slow host
    r = client.post("/h/slow/check")
    check("slow check submitted", r.status_code == 200)
    r = client.post("/h/slow/upgrade", json={"all": True})
    check("409 while running", r.status_code == 409, f"got {r.status_code}")

    # check job on 'fake'
    r = client.post("/h/fake/check")
    check("check submitted", r.status_code == 200)
    jid = r.get_json()["job"]["id"]
    for _ in range(50):
        r = client.get("/api/host/fake/active")
        if r.get_json()["job"] is None:
            break
        time.sleep(0.1)
    r = client.get(f"/api/jobs/{jid}")
    job = r.get_json()["job"]
    check("job done", job["status"] == "done", job["status"])
    check("job mentions count", any("5 update item(s)" in l["text"] for l in job["log"]))
    check("job notes reboot-required",
          any("reboot required" in l["text"] for l in job["log"]))
    texts = [l["text"] for l in job["log"]]
    check("high-priority logged",
          any("high priority: 2 security, 1 reboot" in t for t in texts),
          str(texts))
    check("discord notified (fake)",
          any(e.get("title") == "updata — fake" for e in sent_embeds),
          str([e.get("title") for e in sent_embeds]))
    fake_emb = next(e for e in sent_embeds if e.get("title") == "updata — fake")
    check("fake embed content", "2 security" in fake_emb["description"]
          and "bash" in fake_emb["description"], fake_emb["description"][:120])

    # host page shows items + info panel + reboot banner
    r = client.get("/h/fake")
    body = r.get_data(as_text=True)
    check("host page 200", r.status_code == 200)
    check("page has packages", "libssl3" in body and "pve-manager" in body)
    check("page has security tag", "tag-sec" in body)
    check("info panel", "Ubuntu 22.04.4 LTS" in body)
    check("reboot banner", "Reboot required" in body and "btn-reboot-banner" in body)
    check("reboot pkgs listed", "linux-image-generic" in body)
    check("host system section", "System" in body and "CPU" in body)
    check("host page topbar: hosts button gone (redundant inside a host page)",
          'href="/hosts">hosts<' not in body
          and 'href="/">← dashboard' in body)
    check("host system values", "21.2%" in body and "/var/lib/vz" in body)
    check("syspanel groups: cpu/memory vs storage",
          'class="sysgroup"' in body and "sysgroup-storage" in body
          and "Storage" in body)
    check("syspanel columns: cpu/mem left, storage right",
          'class="syscol"' in body and "syscol-storage" in body
          and "sysfoot" in body)
    css = client.get("/static/style.css").get_data(as_text=True)
    check("syspanel responsive: stacks below 900px",
          "@media (min-width: 900px)" in css
          and ".syscol-storage" in css)
    # the syspanel bars tier off the same effective thresholds as the
    # dashboard meters — fake host: cpu/mem ok, / (71%) hot, /var/lib/vz
    # (50% >= max(40, 70-20)) warn, so all three tiers appear
    check("syspanel bars tier like the dashboard meters",
          "statbar-fill ok" in body and "statbar-fill warn" in body
          and "statbar-fill hot" in body)
    check("syspanel tier colours in css (dashboard palette)",
          ".statbar-fill.ok { background: var(--green); }" in css
          and ".statbar-fill.warn { background: var(--amber); }" in css
          and ".sysrow .mono.hot { color: var(--red); }" in css)
    check("mobile syspanel: bar goes full-width (stacked sysrow)",
          ".sysrow { grid-template-columns: 1fr auto;" in css
          and ".sysrow .statbar { grid-column: 1 / -1;" in css)
    # accent identity: the updata wordmark + every host name render orange;
    # the upgrades badge moves off orange (host names own it now) to blue
    check("accent identity: brand + host names render orange",
          ".brand { display: inline-flex;" in css
          and "font-weight: 700; font-size: 17px; color: var(--accent);" in css
          and ".card-title { font-size: 17px; font-weight: 600; color: var(--accent);" in css
          and ".host-head h1 { color: var(--accent); }" in css
          and ".hostkey-head b.mono { color: var(--accent); }" in css)
    check("topbar: brand + actions ride the 1100px content column",
          'class="topbar-inner"' in body
          and ".topbar-inner {" in css
          and "max-width: 1100px; margin: 0 auto; padding: 10px 20px;" in css)
    dash_body = client.get("/").get_data(as_text=True)
    check("upgrades badge drops orange for blue (host names own accent)",
          'class="num info"' in dash_body
          and 'class="num accent"' not in dash_body
          and ".fwidget .num.info { color: var(--blue); }" in css)
    import re as _re
    check("mobile table: origin column classed + hidden below 640px",
          'class="col-origin"' in body
          and "@media (max-width: 640px)" in css
          and ".col-origin { display: none; }" in css)
    m = _re.search(r"querySelectorAll\('\[data-check\]'\).*?\n\}\);", dash_body, _re.S)
    blk = m.group(0) if m else ""
    check("card Check waits for the job before reloading (no immediate-reload race)",
          "checking" in blk and "/active" in blk and "setTimeout" in blk
          and "location.reload()" in blk)
    stats_blocks = _re.findall(r'<div class="card-stats">(.*?)</div>', dash_body, _re.S)
    foot_blocks = _re.findall(r'<div class="card-foot">(.*?)</div>', dash_body, _re.S)
    action_blocks = _re.findall(r'<div class="card-actions">(.*?)</div>', dash_body, _re.S)
    check("uptime left the stat-chip row for the card-foot line",
          all("time since boot" not in s for s in stats_blocks)
          and all("time since boot" not in a for a in action_blocks))
    check("checked line rides the card-actions row beside the buttons",
          any(("checked for updates" in a or "never checked" in a) for a in action_blocks)
          and all(("checked for updates" not in f and "never checked" not in f) for f in foot_blocks))
    origin_cells = _re.findall(r'<td class="col-origin">(.*?)</td>', body, _re.S)
    check("mobile table: security badge moved into the item cell",
          origin_cells and all("tag-sec" not in c for c in origin_cells)
          and "tag-sec" in body,
          str(origin_cells[:2]))
    hosts_body = client.get("/hosts").get_data(as_text=True)
    settings_body = client.get("/settings").get_data(as_text=True)
    check("mobile audit: hosts table + settings grid classed for stacking",
          "hosts-table" in hosts_body and "settings-grid" in settings_body)
    check("settings: endpoint access guide lives in its tab (no link-out)",
          "The runner key" in settings_body
          and 'data-panel="access"' in settings_body)
    check("mobile audit: mono wraps, hosts/settings stack, topbar nowrap",
          "0.92em; overflow-wrap: anywhere" in css
          and ".hosts-table tbody tr" in css
          and ".fgrid.settings-grid { grid-template-columns: 1fr !important; }" in css
          and ".topbar .btn { white-space: nowrap; }" in css)
    check("mobile: hosts-table actions stack — Edit left, Remove right",
          ".hosts-table td.actions-col { display: flex; width: auto; justify-content: space-between;" in css)
    check("card actions: Open → rides the right edge",
          ".card-actions > a:last-child { margin-left: auto; }" in css)
    check("card stats centred",
          ".card-stats { display: flex; gap: 8px; margin-top: 4px; flex-wrap: wrap; justify-content: center; }" in css)
    check("restart banner wraps on mobile (label + buttons stack, no squish)",
          "display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between" in css
          and ".banner-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }" in css)
    check("upgrades are the headline: pending bar + hero chip CSS",
          ".card.updates-pending { box-shadow: inset -3px 0 0 var(--accent); }" in css
          and ".stat-chip.pending b { font-size: 20px; color: var(--accent); }" in css)
    check("fleet summary compacts on mobile (3-col grid, smaller widgets)",
          ".fleet-summary { grid-template-columns: repeat(3, 1fr); gap: 8px;" in css
          and ".fwidget .num { font-size: 18px; }" in css)
    check("live shell modal", 'id="shelloverlay"' in body and 'id="shelllog"' in body)
    check("shell button in the toolbar (always visible)",
          'id="btn-shell"' in body
          and body.index('id="btn-shell"') < body.index('id="jobpanel"')
          and ">Live shell<" in body)
    check("css cache-bust", "style.css?v=" in body)
    # logo: the stacked-arrow mark is the favicon AND the topbar brand icon
    check("logo: favicon link + topbar brand icon",
          'rel="icon"' in body and "logo.svg" in body
          and 'class="brand-icon"' in body)
    r = client.get("/static/logo.svg")
    check("logo.svg served", r.status_code == 200
          and "M32 5 L48 24" in r.get_data(as_text=True))
    check("host summary chips", "stat-chip" in body and "stat-chip sec" in body
          and "stat-chip reboot" in body, body[:200])
    check("host summary security flag is numberless",
          "from security" not in body)

    # dashboard reboot badge
    r = client.get("/")
    check("dashboard reboot badge", "pill-reboot" in r.get_data(as_text=True))

    # upgrade selected
    r = client.post("/h/fake/upgrade", json={"packages": ["bash", "acl"]})
    check("upgrade submitted", r.status_code == 200)
    uid = r.get_json()["job"]["id"]
    for _ in range(50):
        r = client.get(f"/api/jobs/{uid}")
        job = r.get_json()["job"]
        if job["status"] != "running":
            break
        time.sleep(0.1)
    check("upgrade done", job["status"] == "done", job["status"])
    check("upgrade rc 0", job["rc"] == 0)
    check("reboot flagged", job["reboot_required"] is True)
    check("post-update remaining",
          any("post-update: 3 item(s)" in l["text"] for l in job["log"]),
          str([l["text"] for l in job["log"]]))
    check("upgrade verified", job["verified"] is True, str(job["verified"]))
    check("verify log", any("no longer upgradable" in l["text"] for l in job["log"]))
    r = client.get(f"/job/{uid}")
    check("job page verified badge", "✓ verified" in r.get_data(as_text=True))

    # history panel on host page
    r = client.get("/h/fake")
    body = r.get_data(as_text=True)
    check("history panel", "History" in body)
    check("history upgrade row", "bash, acl" in body)
    check("history installed summary", "2 installed: bash, acl" in body)
    check("installed updates section", "Installed updates" in body)
    check("installed version transition", "2:0.9" in body and "2:1.0" in body)

    # reboot job with wait-for-recovery
    r = client.post("/h/fake/reboot")
    check("reboot submitted", r.status_code == 200)
    rid = r.get_json()["job"]["id"]
    check("reboot kind", r.get_json()["job"]["kind"] == "reboot")
    # v0.68.2: a token-only ha host has no reboot path — the route refuses
    # and the host page's Reboot host button explains itself
    r = client.post("/h/ha-box/reboot")
    check("reboot route refuses a token-only ha host", r.status_code == 400,
          str(r.status_code))
    hbox = client.get("/h/ha-box").get_data(as_text=True)
    check("token-only ha host page: Reboot host disabled with its reason",
          'id="btn-reboot" disabled' in hbox
          and "reboot from the HAOS UI" in hbox)
    fpage = client.get("/h/fake").get_data(as_text=True)
    check("apt host page: Reboot host stays live",
          'id="btn-reboot" disabled' not in fpage)
    # the reboot records a marker for the reboot-aware offline alerts
    # (v0.57) — caught while the job runs, before any stats cycle could
    # pop it on recovery
    marks_file = Path(authdir) / "reboot_expected.json"
    marks_rb = {}
    for _ in range(60):
        try:
            marks_rb = _json.loads(marks_file.read_text())
        except Exception:
            marks_rb = {}
        if "fake" in marks_rb:
            break
        time.sleep(0.05)
    check("reboot job records the reboot marker", "fake" in marks_rb,
          str(marks_rb))
    for _ in range(50):
        r = client.get(f"/api/jobs/{rid}")
        job = r.get_json()["job"]
        if job["status"] != "running":
            break
        time.sleep(0.1)
    check("reboot done", job["status"] == "done", job["status"])
    texts = [l["text"] for l in job["log"]]
    check("reboot waited", any("back online" in t for t in texts))
    check("boot id verified", any("boot id changed" in t for t in texts), str(texts))
    check("flag cleared", any("reboot-required flag cleared" in t for t in texts), str(texts))
    check("post-reboot refresh", any("post-reboot: 3 item(s)" in t for t in texts), str(texts))
    check("reboot job verified", job["verified"] is True, str(job["verified"]))
    # v0.34 tagging: the reboot op runs sudo-wrapped
    rbc = [c for c in FakeSSH.calls if c[0].strip() == "reboot"]
    check("reboot tagged sudo=True",
          bool(rbc) and all(c[1] is True for c in rbc), str(rbc))

    # reboot recorded in history
    r = client.get("/h/fake")
    check("history reboot row", "reboot (manual)" in r.get_data(as_text=True))

    # guards
    r = client.post("/h/fake/upgrade", json={})
    check("400 no packages", r.status_code == 400, f"got {r.status_code}")
    r = client.get("/h/nope")
    check("404 unknown host", r.status_code == 404)

    # qnap host end to end — Plex via the feed (badge), HBS3 via the catalog
    import updata.qpkg_feeds as qf_app
    import updata.backends.qnap as qnap_mod
    qnap_mod._fetch = lambda url, timeout=15: FW_XML
    qf_app._fetch_json = lambda url, timeout=15: PLEX_FEED_DATA
    qf_app.reset_cache()
    r = client.post("/h/qnap1/check")
    check("qnap check submitted", r.status_code == 200)
    for _ in range(50):
        r = client.get("/api/host/qnap1/active")
        if r.get_json()["job"] is None:
            break
        time.sleep(0.1)
    r = client.get("/h/qnap1")
    body = r.get_data(as_text=True)
    check("qnap page shows firmware", "QTS firmware" in body)
    check("qnap page shows versions", "5.2.10" in body and "5.2.12" in body)
    check("qnap info panel", "TS-253E" in body)
    check("qnap page shows plex", "Plex Media Server" in body)
    check("app center section", "App Center Updates" in body)
    check("plex feed badge", "direct from Plex" in body)
    check("catalog app on page", "HBS 3" in body)
    qf_app._fetch_json = lambda url, timeout=15: None
    qf_app.reset_cache()

    r = client.post("/h/qnap1/upgrade", json={"packages": ["QTS firmware"]})
    check("qnap upgrade submitted", r.status_code == 200)
    quid = r.get_json()["job"]["id"]
    for _ in range(50):
        r = client.get(f"/api/jobs/{quid}")
        job = r.get_json()["job"]
        if job["status"] != "running":
            break
        time.sleep(0.1)
    check("qnap upgrade done", job["status"] == "done", job["status"])
    check("qnap reboot flagged", job["reboot_required"] is True)

    r = client.get(f"/job/{quid}")
    check("job page 200", r.status_code == 200)
    check("qnap job verified (deferred)", "✓ verified" in r.get_data(as_text=True))

    # v0.75.0: "Update all" applies exactly what the last check listed —
    # a check that finds firmware current stores updatable=False, so the
    # expansion leaves it out even if a release landed after the check
    qnap_mod._fetch = lambda url, timeout=15: FW_XML.replace("5.2.12", "5.2.10")
    r = client.post("/h/qnap1/check")
    for _ in range(50):
        r = client.get("/api/host/qnap1/active")
        if r.get_json()["job"] is None:
            break
        time.sleep(0.05)
    r = client.post("/h/qnap1/upgrade", json={"all": True})
    check("expansion upgrade submitted", r.status_code == 200, str(r.status_code))
    guid = r.get_json()["job"]["id"]
    for _ in range(50):
        r = client.get(f"/api/jobs/{guid}")
        job = r.get_json()["job"]
        if job["status"] != "running":
            break
        time.sleep(0.1)
    texts_g = [l["text"] for l in job["log"]]
    check("expansion: listed items applied",
          any("applying" in t and "listed item" in t for t in texts_g),
          str(texts_g)[:300])
    check("expansion: firmware not listed -> skipped",
          not any("QNAP firmware update" in t for t in texts_g), str(texts_g)[:300])
    qnap_mod._fetch = lambda url, timeout=15: QNAP_XML  # restore

    # -- proxmox-aware: pvebox (labels: pve) --
    r = client.post("/h/pvebox/check")
    check("pvebox check submitted", r.status_code == 200)
    for _ in range(50):
        r = client.get("/api/host/pvebox/active")
        if r.get_json()["job"] is None:
            break
        time.sleep(0.1)
    r = client.get("/h/pvebox")
    body = r.get_data(as_text=True)
    check("pve info on host page", "8.2.7" in body
          and "6.8.12-11-pve" in body, body[:200])
    check("pve repos on host page", "enterprise + no-subscription" in body)
    check("PVE version badge above the update list",
          "pve-badge" in body and "8.3.0" in body, body[:200])
    check("proxmox-ve row highlighted", "pve-row" in body)
    check("grouped kernel checkbox", 'value="pve-kernel"' in body)
    r = client.post("/h/pvebox/upgrade", json={"packages": ["pve-kernel"]})
    check("pvebox upgrade submitted", r.status_code == 200)
    pbid = r.get_json()["job"]["id"]
    for _ in range(50):
        r = client.get(f"/api/jobs/{pbid}")
        job = r.get_json()["job"]
        if job["status"] != "running":
            break
        time.sleep(0.1)
    check("pvebox upgrade done", job["status"] == "done", job["status"])
    check("expansion logged in job",
          any("expanding" in l["text"] for l in job["log"]),
          str([l["text"] for l in job["log"]][:4]))
    check("pvebox upgrade verified", job["verified"] is True, str(job["verified"]))
    # re-check: the grouped item is gone (members upgraded)
    r = client.post("/h/pvebox/check")
    for _ in range(50):
        r = client.get("/api/host/pvebox/active")
        if r.get_json()["job"] is None:
            break
        time.sleep(0.1)
    r = client.get("/h/pvebox")
    check("kernel group gone after upgrade",
          'value="pve-kernel"' not in r.get_data(as_text=True))

    # -- discord notifications: qnap findings + dedupe --
    titles = [e.get("title") for e in sent_embeds]
    check("discord notified (qnap1)", "updata — qnap1" in titles, str(titles))
    qnap_emb = next(e for e in sent_embeds if e.get("title") == "updata — qnap1")
    check("qnap embed content", "1 firmware" in qnap_emb["description"]
          and "2 qpkg" in qnap_emb["description"]
          and "1 plex" in qnap_emb["description"],
          qnap_emb["description"][:120])
    # fake's high-priority set changed (bash upgraded, reboot done) -> re-notify;
    # an identical set right after -> silent
    n0 = len(sent_embeds)
    r = client.post("/h/fake/check")
    for _ in range(50):
        r = client.get("/api/host/fake/active")
        if r.get_json()["job"] is None:
            break
        time.sleep(0.1)
    n1 = len(sent_embeds)
    check("changed set re-notifies", n1 == n0 + 1, f"{n0} -> {n1}")
    r = client.post("/h/fake/check")
    for _ in range(50):
        r = client.get("/api/host/fake/active")
        if r.get_json()["job"] is None:
            break
        time.sleep(0.1)
    check("identical set deduped", len(sent_embeds) == n1, str(len(sent_embeds)))

    # expansion on an apt host: Update all = the listed packages, not a
    # fresh dist-upgrade — the backend logs "N selected", not "ALL
    # pending". (Runs after the discord section above: the upgrade marks
    # fake's packages upgraded in FakeSSH, which would drain the list the
    # re-notify checks rely on.)
    r = client.post("/h/fake/upgrade", json={"all": True})
    check("fake expansion submitted", r.status_code == 200, str(r.status_code))
    fid = r.get_json()["job"]["id"]
    for _ in range(50):
        r = client.get(f"/api/jobs/{fid}")
        job = r.get_json()["job"]
        if job["status"] != "running":
            break
        time.sleep(0.1)
    texts_f = [l["text"] for l in job["log"]]
    check("expansion: apt host applies listed items",
          any("applying" in t and "listed item" in t for t in texts_f),
          str(texts_f)[:300])
    check("expansion: backend got names, not all-mode",
          any("3 selected" in t for t in texts_f), str(texts_f)[:300])

    # degenerate: state exists but nothing listed as updatable — the job
    # says so instead of falling back to a re-derivation
    _stf = app.extensions["states"]["fake"]
    _old_items = _stf.items
    from updata.backends import UpdateItem
    _stf.items = [UpdateItem("bash", "1", "2", "jammy", updatable=False)]
    r = client.post("/h/fake/upgrade", json={"all": True})
    check("degenerate upgrade submitted", r.status_code == 200, str(r.status_code))
    did = r.get_json()["job"]["id"]
    for _ in range(50):
        r = client.get(f"/api/jobs/{did}")
        job = r.get_json()["job"]
        if job["status"] != "running":
            break
        time.sleep(0.1)
    texts_d = [l["text"] for l in job["log"]]
    check("degenerate: nothing listed -> nothing to do",
          any("listed nothing updatable" in t for t in texts_d), str(texts_d)[:300])
    check("degenerate: rc 0", job["rc"] == 0, str(job["rc"]))
    _stf.items = _old_items

    # sampler exposed on the app + system alert embed (thread's first pass:
    # fixture root disk is 71% >= the 70% test threshold)
    sampler = app.extensions["sampler"]
    fake_host = next(h for h in load_hosts(tmp.name) if h.name == "fake")
    snap = sampler.sample(fake_host)
    check("sampler via FakeSSH", snap is not None and snap["cpu_pct"] == 21.2,
          str(snap))

    # activity gate: requests keep the sampler running; idle pauses it
    act = app.extensions["activity"]
    ts_before = act["ts"]
    client.get("/")
    check("activity updated on request", act["ts"] >= ts_before)
    act["ts"] = time.time() - 300
    check("gate: idle after grace", app_mod.stats_idle(act))
    act["ts"] = time.time()
    check("gate: active again", not app_mod.stats_idle(act))
    check("system alert embed",
          any("⚠ system" in (e.get("title") or "") for e in sent_embeds),
          str([e.get("title") for e in sent_embeds]))

    # headless alerts: stats + violations run always (even when idle)
    cycle = app.extensions["stats_cycle"]
    st = app.extensions["states"]
    act["ts"] = time.time()
    cycle()
    check("cycle active: system sampled",
          st["fake"].system is not None,
          str(st["fake"].system))
    act["ts"] = time.time() - 300  # idle: no requests within the grace
    cycle()
    check("cycle idle: system still sampled",
          st["fake"].system is not None,
          str(st["fake"].system))

    # offline detection rides the same cycle: a host that stops answering
    # raises one alert past the threshold, and a recovery note when it
    # answers again (the outage clock is exposed for this)
    off_since = app.extensions["offline_since"]
    real_sample = sampler.sample
    sampler.sample = lambda h: None  # every sampled host unreachable
    off_since["fake"] = time.time() - 400  # outage already past 5 minutes
    act["ts"] = time.time()
    n_before = len(sent_embeds)
    cycle()
    check("cycle: offline alert fired",
          any("⚠ offline" in (e.get("title") or "")
              for e in sent_embeds[n_before:]),
          str([e.get("title") for e in sent_embeds[n_before:]]))
    n_off = len(sent_embeds)
    cycle()  # still down — deduped, no second alert
    check("cycle: offline deduped", len(sent_embeds) == n_off,
          f"+{len(sent_embeds) - n_off}")
    sampler.sample = real_sample  # the host answers again
    cycle()
    check("cycle: recovery note on return",
          any("back online" in (e.get("title") or "")
              for e in sent_embeds[n_off:]),
          str([e.get("title") for e in sent_embeds[n_off:]]))
    check("cycle: outage clock cleared", "fake" not in off_since,
          str(list(off_since)))

    # reboot-aware offline alerts (v0.57): a host updata rebooted stays
    # quiet inside the grace window; past it, one "still offline after
    # reboot" alert fires instead, and the recovery note says so
    marks = app.extensions["reboot_marks"]
    sampler.sample = lambda h: None  # unreachable again
    off_since["fake"] = time.time() - 400  # past the 5-minute threshold
    marks["fake"] = {"started_at": time.time() - 400}  # rebooted 400s ago
    act["ts"] = time.time()
    n_before = len(sent_embeds)
    cycle()
    check("cycle: offline deferred inside reboot grace",
          not any("offline" in (e.get("title") or "")
                  for e in sent_embeds[n_before:]),
          str([e.get("title") for e in sent_embeds[n_before:]]))
    marks["fake"]["started_at"] = time.time() - 1000  # grace (15m) elapsed
    cycle()
    check("cycle: offline escalates past reboot grace",
          any("offline after reboot" in (e.get("title") or "")
              for e in sent_embeds[n_before:]),
          str([e.get("title") for e in sent_embeds[n_before:]]))
    sampler.sample = real_sample  # back online
    cycle()
    check("cycle: recovery note mentions the reboot",
          any("back online" in (e.get("title") or "")
              and "after a reboot" in (e.get("description") or "")
              for e in sent_embeds[n_before:]),
          str([e.get("title") for e in sent_embeds[n_before:]]))
    check("cycle: reboot marker cleared on recovery", "fake" not in marks,
          str(list(marks)))

    # -- ha hosts ride the same cycle, but only when they also carry SSH
    # credentials: a token-only ha host is skipped (and stays out of the
    # offline clock), an ha host with a key or password is sampled like
    # any other --
    ha_box = app.extensions["store"].get("ha-box")
    act["ts"] = time.time()
    cycle()
    check("ha host without SSH: stats skipped",
          st["ha-box"].system is None, str(st["ha-box"].system))
    ha_box.key_file = "/fake/updata_ed25519"
    cycle()
    check("ha host with SSH: stats sampled",
          st["ha-box"].system is not None, str(st["ha-box"].system))
    ha_box.key_file = None
    st["ha-box"].system = None  # the skip leaves the last snapshot in place
    cycle()
    check("ha host SSH removed: stats skipped again",
          st["ha-box"].system is None, str(st["ha-box"].system))

    # -- updates-table order: a per-host preference applied at render time --
    from updata.backends import UpdateItem
    st["fake"].items = [
        UpdateItem("zlib1g", "1.2", "1.3", "noble", security=False, kind="package"),
        UpdateItem("openssl", "3.0", "3.1", "noble-security", security=True, kind="package"),
        UpdateItem("acl", "2.3", "2.4", "noble", security=False, kind="package"),
    ]
    fake = app.extensions["store"].get("fake")
    import re as _re
    def pkg_rows(html):
        m = _re.search(r'id="pkg-table".*?</table>', html, _re.S)
        return _re.findall(r'data-name="([^"]+)"', m.group(0)) if m else []
    check("render sort: default is security first",
          pkg_rows(client.get("/h/fake").get_data(as_text=True))
          == ["openssl", "acl", "zlib1g"])
    fake.sort = "alpha"
    check("render sort: alphabetical",
          pkg_rows(client.get("/h/fake").get_data(as_text=True))
          == ["acl", "openssl", "zlib1g"])
    fake.sort = "security"
    check("render sort: back to security first",
          pkg_rows(client.get("/h/fake").get_data(as_text=True))
          == ["openssl", "acl", "zlib1g"])

    # -- dashboard card ordering: custom drag order + name/type auto-sort --
    def card_order(html):
        m = _re.search(r'<div class="cards">(.*?)<div class="card runner-card"',
                       html, _re.S)
        return _re.findall(r'data-host="([^"]+)"', m.group(1)) if m else []
    check("dashboard default order: yaml",
          card_order(client.get("/").get_data(as_text=True))
          == ["fake", "slow", "qnap1", "ha-box", "pvebox"])
    client.post("/api/dashboard/sort", json={"sort": "name"})
    check("dashboard sort: name",
          card_order(client.get("/").get_data(as_text=True))
          == ["fake", "ha-box", "pvebox", "qnap1", "slow"])
    client.post("/api/dashboard/sort", json={"sort": "type"})
    check("dashboard sort: type",
          card_order(client.get("/").get_data(as_text=True))
          == ["fake", "pvebox", "slow", "ha-box", "qnap1"])
    r = client.post("/api/dashboard/sort", json={"sort": "bogus"})
    check("dashboard sort: invalid rejected", r.status_code == 400,
          str(r.status_code))
    client.post("/api/dashboard/order",
                json={"order": ["slow", "fake", "qnap1", "ha-box", "pvebox"]})
    check("dashboard order: custom applied",
          card_order(client.get("/").get_data(as_text=True))
          == ["slow", "fake", "qnap1", "ha-box", "pvebox"])
    check("dashboard order: switches to custom mode",
          _json.loads((Path(authdir) / "settings.json").read_text())
          .get("dashboard_sort") == "custom")
    client.post("/api/dashboard/order",
                json={"order": ["gone", "qnap1", "ha-box"]})
    check("dashboard order: unknown dropped, new appended",
          card_order(client.get("/").get_data(as_text=True))
          == ["qnap1", "ha-box", "fake", "slow", "pvebox"])
    body_dash = client.get("/").get_data(as_text=True)
    check("dashboard: sort control + drag grips",
          'id="dash-sort"' in body_dash and "drag-grip" in body_dash
          and "card-id" in body_dash)
    client.post("/api/dashboard/sort", json={"sort": "custom"})

    # v0.67.4: label/auto-update tags render inside the card head beside
    # the name (the row wraps so they drop below only when they don't
    # fit) — not on their own row under the conn line
    client.application.extensions["store"].get("fake").labels = ["vm"]
    _tb = client.get("/").get_data(as_text=True)
    _fi2 = _tb.index('data-host="fake"')
    _fh = _tb.index('<div class="card-head">', _fi2)
    _fhe = _tb.index('</div>', _fh)
    _fconn = _tb.index('<div class="card-conn">', _fi2)
    _fstats = _tb.index('<div class="card-stats">', _fi2)
    check("label tag sits in the card head beside the name",
          '<span class="tag">vm</span>' in _tb[_fh:_fhe],
          _tb[_fh:_fhe][:120])
    check("no bare tag row between conn and stats",
          'class="tag"' not in _tb[_fconn:_fstats],
          _tb[_fconn:_fstats][:120])
    _css = (ROOT / "updata" / "static" / "style.css").read_text()
    check("card-head wraps; health pill pinned right",
          "flex-wrap: wrap" in _css and ".card-head > .pill" in _css)
    # v0.76.8: the runner card spans the full grid width — no max-width
    # cap (the selfupdate-panel keeps its 760px: space-between would
    # stretch the text and button ~1200px apart at full width)
    _rc = _css.split(".runner-card {")[1].split("}")[0]
    check("runner card spans the grid width", "max-width" not in _rc)

    # notifications live in the settings page now — /notifications redirects
    # there, and the save round-trip still posts to /notifications
    r = client.get("/notifications", follow_redirects=False)
    check("notifications redirects to settings", r.status_code == 302
          and "/settings" in r.headers.get("Location", ""), str(r.status_code))
    r = client.get("/settings")
    check("settings page 200", r.status_code == 200)
    body = r.get_data(as_text=True)
    check("notifications form in settings", "Discord webhook URL" in body
          and "Send test message" in body and "Offline alerts" in body)
    # the interval fields explain their behavior inline (v0.56.0)
    check("interval fields carry behavior hints",
          "Sampling is two-tier" in body
          and "heartbeat every 30s" in body
          and "Checks run at this rate around the clock" in body)
    check("last-notified listed", "fake" in body and "qnap1" in body)
    r = client.post("/notifications", data={
        "webhook_url": "https://discord.example.test/hook2",
        "enabled": "on", "interval_hours": "12", "stats_interval": "30",
        "cat_security": "on", "cat_kernel": "on", "cat_reboot": "on",
        "cat_firmware": "on", "cat_qpkg": "on",
    }, follow_redirects=True)
    check("notifications saved", "saved" in r.get_data(as_text=True))
    r = client.get("/settings")
    check("config round-trip via UI",
          "hook2" in r.get_data(as_text=True)
          and 'value="12' in r.get_data(as_text=True))
    check("stats interval round-trip", 'value="30' in r.get_data(as_text=True))

    # -- scheduled checks (v0.85.0): day/time mode -------------------------
    # unit-level: day patterns and slot matching
    import types
    import datetime as _dt
    lt_tue = types.SimpleNamespace(tm_wday=1, tm_year=2026, tm_mon=12, tm_mday=29)
    lt_sat = types.SimpleNamespace(tm_wday=5, tm_year=2026, tm_mon=12, tm_mday=26)
    check("sched: daily matches any day",
          app_mod._sched_day_ok({"pattern": "daily"}, lt_tue))
    check("sched: weekdays gate",
          app_mod._sched_day_ok({"pattern": "weekdays"}, lt_tue)
          and not app_mod._sched_day_ok({"pattern": "weekdays"}, lt_sat))
    check("sched: weekends gate",
          app_mod._sched_day_ok({"pattern": "weekends"}, lt_sat)
          and not app_mod._sched_day_ok({"pattern": "weekends"}, lt_tue))
    check("sched: custom day set",
          app_mod._sched_day_ok({"pattern": "custom", "days": [1, 3]}, lt_tue)
          and not app_mod._sched_day_ok({"pattern": "custom", "days": [2, 4]}, lt_tue))
    _ord = _dt.date(2026, 12, 29).toordinal()
    check("sched: every2 parity",
          app_mod._sched_day_ok({"pattern": "every2", "anchor": _ord}, lt_tue)
          and not app_mod._sched_day_ok({"pattern": "every2", "anchor": _ord - 1}, lt_tue))
    # slot matching: fake the clock at local 06:00:30
    _e600 = time.mktime((2026, 12, 29, 6, 0, 30, 0, 0, -1))
    _e610 = time.mktime((2026, 12, 29, 6, 1, 30, 0, 0, -1))
    _e600d2 = time.mktime((2026, 12, 30, 6, 0, 30, 0, 0, -1))
    _orig_time = app_mod.time
    try:
        _clock = [_e600]
        app_mod.time = types.SimpleNamespace(
            time=lambda: _clock[0],
            localtime=lambda t=None: time.localtime(_clock[0]))
        _lf = {}
        _sch = {"mode": "schedule", "times": ["06:00"], "pattern": "daily"}
        # _sched_due reports due slots; the loop marks them fired only
        # when a check was actually submitted
        _due = app_mod._sched_due(_sch, _lf)
        check("sched: slot fires at the time", bool(_due))
        for _slot in _due:
            _lf[_slot] = _clock[0]
        check("sched: no double-fire within the minute",
              not app_mod._sched_due(_sch, _lf))
        _clock[0] = _e610
        check("sched: other minute doesn't match",
              not app_mod._sched_due(_sch, _lf))
        _clock[0] = _e600d2
        check("sched: next day fires again", app_mod._sched_due(_sch, _lf))
    finally:
        app_mod.time = _orig_time
    # save round-trip through the UI — junk times filtered, days stored
    r = client.post("/notifications", data={
        "webhook_url": "https://discord.example.test/hook2",
        "enabled": "on", "interval_hours": "12", "stats_interval": "30",
        "cat_security": "on", "cat_kernel": "on", "cat_reboot": "on",
        "cat_firmware": "on", "cat_qpkg": "on",
        "sched_mode": "schedule",
        "sched_times": ["06:00", "18:30", "25:99", ""],
        "sched_pattern": "weekdays",
        "sched_days": ["1", "3"],
    }, follow_redirects=True)
    check("schedule saved", "saved" in r.get_data(as_text=True))
    _sc = _json.loads(Path(notifyfile.name).read_text()).get("schedule", {})
    check("schedule: stored spec",
          _sc.get("mode") == "schedule" and _sc.get("times") == ["06:00", "18:30"]
          and _sc.get("pattern") == "weekdays" and _sc.get("days") == [1, 3],
          str(_sc))
    body = client.get("/settings").get_data(as_text=True)
    check("schedule: UI round-trip",
          'value="schedule" selected' in body
          and 'name="sched_times" value="06:00"' in body
          and 'name="sched_times" value="18:30"' in body
          and 'value="weekdays" selected' in body
          and re.search(r'name="sched_days" value="1"\s+checked', body) is not None,
          "—")
    # every2 stamps a parity anchor on save
    r = client.post("/notifications", data={
        "webhook_url": "https://discord.example.test/hook2",
        "enabled": "on", "interval_hours": "12", "stats_interval": "30",
        "cat_security": "on", "cat_kernel": "on", "cat_reboot": "on",
        "cat_firmware": "on", "cat_qpkg": "on",
        "sched_mode": "schedule", "sched_times": ["06:00"],
        "sched_pattern": "every2",
    }, follow_redirects=True)
    check("every2 save", "saved" in r.get_data(as_text=True))
    _sc2 = _json.loads(Path(notifyfile.name).read_text()).get("schedule", {})
    check("every2: anchor stamped on save",
          _sc2.get("pattern") == "every2"
          and _sc2.get("anchor") == _dt.date.today().toordinal(), str(_sc2))

    # stats interval clamps into 15..3600
    r = client.post("/notifications", data={
        "webhook_url": "https://discord.example.test/hook2",
        "enabled": "on", "interval_hours": "12", "stats_interval": "5",
        "cat_security": "on", "cat_kernel": "on", "cat_reboot": "on",
        "cat_firmware": "on", "cat_qpkg": "on",
    }, follow_redirects=True)
    check("stats interval clamp save", "saved" in r.get_data(as_text=True))
    r = client.get("/settings")
    check("stats interval clamped to 15",
          'value="15' in r.get_data(as_text=True))

    # offline alert config round-trips through the UI
    r = client.post("/notifications", data={
        "webhook_url": "https://discord.example.test/hook2",
        "enabled": "on", "interval_hours": "12", "stats_interval": "30",
        "cat_security": "on", "cat_kernel": "on", "cat_reboot": "on",
        "cat_firmware": "on", "cat_qpkg": "on",
        "offline_enabled": "on", "offline_after": "7",
    }, follow_redirects=True)
    check("offline config saved", "saved" in r.get_data(as_text=True))
    r = client.get("/settings")
    body = r.get_data(as_text=True)
    check("offline alerts round-trip",
          'value="7' in body
          and 'name="offline_enabled" checked' in body)

    # reboot grace (v0.57): renders with the fleet default, round-trips
    check("reboot grace field renders",
          '<input name="offline_grace" type="number" min="1" max="1440" value="15">' in body,
          "—")
    r = client.post("/notifications", data={
        "webhook_url": "https://discord.example.test/hook2",
        "enabled": "on", "interval_hours": "12", "stats_interval": "30",
        "cat_security": "on", "cat_kernel": "on", "cat_reboot": "on",
        "cat_firmware": "on", "cat_qpkg": "on",
        "offline_enabled": "on", "offline_after": "7",
        "offline_grace": "20",
    }, follow_redirects=True)
    check("reboot grace saved", "saved" in r.get_data(as_text=True))
    body = client.get("/settings").get_data(as_text=True)
    check("reboot grace round-trip",
          '<input name="offline_grace" type="number" min="1" max="1440" value="20">' in body,
          "—")

    # -- per-host notification tabs: every host gets a tab after the enabled
    #    checkbox, overriding the fleet defaults for that host alone --
    r = client.get("/settings")
    body = r.get_data(as_text=True)
    check("notifications: per-host tab strip renders",
          "notify-tabs" in body and 'data-tab="fleet"' in body
          and 'data-tab="host-fake"' in body and 'data-tab="host-qnap1"' in body)
    check("notifications: per-host fields + submitted marker",
          'name="h_fake_cat_security"' in body
          and 'name="h_fake_submitted"' in body
          and 'name="h_qnap1_sys_disk"' in body)
    # category checkboxes filtered per host type (v0.58): qnap1 carries
    # firmware/qpkg/plex/reboot only, ha-box only ha, apt hosts security/
    # kernel/reboot — the fleet tab keeps all seven
    check("host tabs filter categories by type",
          'name="h_qnap1_cat_qpkg"' in body
          and 'name="h_qnap1_cat_plex"' in body
          and 'name="h_qnap1_cat_firmware"' in body
          and 'name="h_qnap1_cat_reboot"' in body
          and 'name="h_qnap1_cat_security"' not in body
          and 'name="h_qnap1_cat_ha"' not in body
          and 'name="h_ha-box_cat_ha"' in body
          and 'name="h_ha-box_cat_security"' not in body
          and 'name="h_ha-box_cat_qpkg"' not in body
          and 'name="h_fake_cat_qpkg"' not in body
          and 'name="cat_ha"' in body)
    # a per-host override: fake's disk threshold differs from the fleet's 90;
    # everything else stays at the fleet effective values, so only the
    # system_alerts group should be stored for fake
    r = client.post("/notifications", data={
        "webhook_url": "https://discord.example.test/hook2",
        "enabled": "on", "interval_hours": "12", "stats_interval": "30",
        "cat_security": "on", "cat_kernel": "on", "cat_reboot": "on",
        "cat_firmware": "on", "cat_qpkg": "on",
        "offline_enabled": "on", "offline_after": "7",
        "h_fake_submitted": "1",
        "h_fake_cat_security": "on", "h_fake_cat_kernel": "on",
        "h_fake_cat_reboot": "on", "h_fake_cat_firmware": "on",
        "h_fake_cat_qpkg": "on",
        "h_fake_sys_disk": "42",
        "h_fake_sys_mem": "90", "h_fake_sys_cpu": "85",
        "h_fake_sys_cpu_min": "5",
        "h_fake_offline_enabled": "on", "h_fake_offline_after": "7",
    }, follow_redirects=True)
    check("per-host override saved", "saved" in r.get_data(as_text=True))
    hosts_cfg = _json.loads(Path(notifyfile.name).read_text()).get("hosts", {})
    check("per-host: only the changed group is stored",
          hosts_cfg.get("fake") == {"system_alerts": {
              "enabled": False, "disk_pct": 42, "cpu_pct": 85,
              "cpu_minutes": 5, "mem_pct": 90}}, str(hosts_cfg.get("fake")))

    # toggling a relevant category on a host tab stores the full set with
    # the irrelevant ones inherited (v0.58) — qnap1's tab carries only
    # firmware/qpkg/reboot; qpkg flips off, the rest inherit the fleet's
    r = client.post("/notifications", data={
        "webhook_url": "https://discord.example.test/hook2",
        "enabled": "on", "interval_hours": "12", "stats_interval": "30",
        "cat_security": "on", "cat_kernel": "on", "cat_reboot": "on",
        "cat_firmware": "on", "cat_qpkg": "on",
        "h_qnap1_submitted": "1",
        "h_qnap1_cat_firmware": "on", "h_qnap1_cat_qpkg": "off",
        "h_qnap1_cat_reboot": "on",
    }, follow_redirects=True)
    check("per-host category toggle saved",
          "saved" in r.get_data(as_text=True))
    hosts_cfg = _json.loads(Path(notifyfile.name).read_text()).get("hosts", {})
    check("per-host: category toggle stores the inherited set",
          hosts_cfg.get("qnap1", {}).get("categories") == {
              "security": True, "kernel": True, "reboot": True,
              "firmware": True, "qpkg": False, "plex": False, "ha": False,
              "agh": False},
          str(hosts_cfg.get("qnap1")))

    # /api/ping: the open-page heartbeat (gated like the other /api routes)
    r = client.get("/api/ping")
    check("ping authenticated", r.status_code == 200
          and r.get_json().get("ok") is True, str(r.status_code))
    # v0.76.7: the ping carries the state revision (newest checked_at)
    check("ping carries the state revision",
          isinstance(r.get_json().get("rev"), (int, float)),
          str(r.get_json()))
    dbody = client.get("/").get_data(as_text=True)
    check("dashboard embeds a real revision",
          "const RENDERED_REV =" in dbody
          and "RENDERED_REV = null" not in dbody, dbody[:200])
    cping = app.test_client()
    r = cping.get("/api/ping")
    check("ping unauthenticated 401", r.status_code == 401, str(r.status_code))
    # the ping's 401 branch (v0.76.2): an idle-expired session on a
    # restored/frozen view must send the user to login without waiting
    # for an interaction — and skip the check on /login itself, which
    # pings unauthenticated by design (it would loop)
    r = cping.get("/login")
    body = r.get_data(as_text=True)
    check("ping 401 branch in the base template",
          'r.status === 401' in body
          and 'location.pathname.startsWith("/login")' in body
          and 'location.replace("/login")' in body
          and "next=" not in body, body[:200])
    # v0.86.0: signing in always lands on the dashboard — the gate and the
    # ping-401 branch carry no next param, and neither login redirect
    # honours one. Order matters: sessions.issue() revokes every other
    # sid, so the authenticated check and the unauthenticated gate check
    # run BEFORE the cping login, and client re-logs in after it.
    r = client.get("/login?next=/settings", follow_redirects=False)
    check("authenticated /login ignores next", r.status_code == 302
          and r.headers.get("Location") == "/",
          r.headers.get("Location", "?"))
    r = cping.get("/settings", follow_redirects=False)
    check("gate redirect carries no next", r.status_code == 302
          and r.headers.get("Location") == "/login",
          r.headers.get("Location", "?"))
    r = cping.post("/login", data={"username": "admin", "password": "smoke-test-pass"},
                   follow_redirects=False)
    check("sign-in lands on the dashboard", r.status_code == 302
          and r.headers.get("Location") == "/",
          r.headers.get("Location", "?"))
    client.post("/login", data={"username": "admin", "password": "smoke-test-pass"})  # restore
    # v0.76.7: the ping compares the revision and reloads a view older
    # than the state; pages that don't show check state get null and
    # never compare (the login page is one)
    check("ping compares the state revision",
          "const RENDERED_REV =" in body
          and "d.rev > RENDERED_REV" in body
          and "RENDERED_REV = null" in body, body[:200])

    # /api/stats (v0.79.0, token gate v0.95.0): the local box's own
    # snapshot (STATS_CMD read locally, no SSH) + the sampler's latest
    # per-host snapshots. Session-gated like the rest of the API; the
    # homepage's Pi card polls it stateless with a shared stats token.
    _sp = Path(authdir) / "settings.json"
    _scfg = _json.loads(_sp.read_text()) if _sp.exists() else {}
    _scfg["stats_token"] = "stats-token-123"
    _sp.write_text(_json.dumps(_scfg))
    r = client.get("/api/stats")
    check("api_stats authenticated 200", r.status_code == 200,
          str(r.status_code))
    jstats = r.get_json()
    check("api_stats shape", isinstance(jstats, dict)
          and "local" in jstats and isinstance(jstats.get("hosts"), dict),
          str(jstats)[:120])
    loc = (jstats or {}).get("local") or {}
    check("api_stats local snapshot parsed",
          isinstance(loc.get("cpu_pct"), (int, float))
          and isinstance(loc.get("mem_total_kb"), int)
          and isinstance(loc.get("uptime_s"), (int, float)), str(loc)[:160])
    cstats = app.test_client()
    r = cstats.get("/api/stats")
    check("api_stats gated (session required)", r.status_code == 401,
          str(r.status_code))
    r = cstats.get("/api/stats",
                   headers={"X-Updata-Stats-Key": "stats-token-123"})
    check("api_stats stats-token 200", r.status_code == 200,
          str(r.status_code))
    r = cstats.get("/api/stats",
                   headers={"X-Updata-Stats-Key": "wrong-token"})
    check("api_stats wrong stats-token 401", r.status_code == 401,
          str(r.status_code))
    r = client.get("/settings")
    check("settings page carries the stats token",
          'value="stats-token-123"' in r.get_data(as_text=True),
          "token field missing")

    # -- auth gate (fresh clients) --
    c2 = app.test_client()
    r = c2.get("/")
    check("gate redirects", r.status_code == 302
          and "/login" in r.headers.get("Location", ""), str(r.status_code))
    r = c2.get("/login")
    check("login page (configured)", "Sign in" in r.get_data(as_text=True)
          and 'value="admin"' not in r.get_data(as_text=True))
    r = c2.post("/login", data={"username": "admin", "password": "wrong"})
    check("wrong password 401", r.status_code == 401, str(r.status_code))
    r = c2.post("/login", data={"username": "admin", "password": "smoke-test-pass"}, follow_redirects=True)
    check("login ok", "Dashboard" in r.get_data(as_text=True))
    r = c2.post("/account", data={"old": "wrong-old", "new": "newpass-123",
                                  "new2": "newpass-123"})
    check("wrong current rejected", r.status_code == 401, str(r.status_code))
    r = c2.post("/account", data={"old": "smoke-test-pass", "new": "newpass-123",
                                  "new2": "newpass-123"})
    check("password changed", "password changed" in r.get_data(as_text=True))
    r = c2.get("/logout")
    check("logout redirects", r.status_code == 302)
    c3 = app.test_client()
    r = c3.post("/login", data={"username": "admin", "password": "newpass-123"}, follow_redirects=True)
    check("login with new password", "Dashboard" in r.get_data(as_text=True))
    r = c3.get("/api/host/fake/active")
    check("api works when authenticated", r.status_code == 200)

    # -- session management --
    # c2's login revoked the main client's session (single-session policy);
    # the password change revoked c2's session
    r = client.get("/")
    check("duplicate login killed old session", r.status_code == 302
          and "/login" in r.headers.get("Location", ""), str(r.status_code))
    r = c2.get("/")
    check("password change killed sessions", r.status_code == 302
          and "/login" in r.headers.get("Location", ""), str(r.status_code))
    r = c3.get("/")
    check("current session alive", r.status_code == 200)
    # main client re-logins for the MFA block (its session was revoked)
    mfa_pw = "newpass-123"
    r = client.post("/login", data={"username": "admin", "password": mfa_pw}, follow_redirects=True)
    check("re-login after session kill", "Dashboard" in r.get_data(as_text=True))

    # -- MFA: enroll via settings, verify a code, re-login with 2FA --
    # (live password is "newpass-123" — changed by the c2 section above)
    import importlib.util

    from updata.auth import totp_code as _totp_code
    r = client.post("/settings", data={"action": "mfa_setup",
                                       "password": mfa_pw},
                    follow_redirects=True)
    body = r.get_data(as_text=True)
    check("mfa setup page", "Two-factor" in body and "2FAS" in body)
    rec = _json.loads((Path(authdir) / "auth.json").read_text())
    check("pending secret", bool(rec.get("totp_pending")), str(list(rec)))
    if importlib.util.find_spec("qrcode"):
        check("mfa qr rendered", "<svg" in body)
    code = _totp_code(rec["totp_pending"])
    r = client.post("/settings/mfa", data={"code": code})
    check("confirm redirects to recovery", r.status_code == 302
          and "mfa/recovery" in r.headers.get("Location", ""),
          r.headers.get("Location", ""))
    rec = _json.loads((Path(authdir) / "auth.json").read_text())
    check("secret promoted", rec.get("totp_secret")
          and not rec.get("totp_pending"))
    check("recovery hashes stored", len(rec.get("recovery_codes", [])) == 10)
    check("recovery pending set", len(rec.get("recovery_pending", [])) == 10)
    r = client.get("/settings/mfa/recovery")  # takes pending, one-time display
    body = r.get_data(as_text=True)
    check("mfa enabled", "Two-factor authentication is enabled" in body)
    import re as _re
    shown = _re.findall(r'recovcode mono">([A-Z0-9-]{11})<', body)
    check("recovery codes shown", len(shown) == 10, str(len(shown)))
    r = client.get("/settings/mfa/recovery")
    check("recovery shown once",
          "recovcode" not in r.get_data(as_text=True))
    client.get("/logout")
    r = client.get("/login")
    check("login shows totp field",
          'name="totp_code"' in r.get_data(as_text=True))
    cur = _totp_code(rec["totp_secret"])
    bad = "000000" if cur != "000000" else "111111"
    r = client.post("/login", data={"username": "admin", "password": mfa_pw, "totp_code": bad})
    check("wrong code 401", r.status_code == 401
          and "invalid 2FA code" in r.get_data(as_text=True),
          str(r.status_code))
    # a recovery code stands in for a 2FA code (and is consumed)
    r = client.post("/login", data={"username": "admin", "password": mfa_pw,
                                    "totp_code": shown[0]},
                    follow_redirects=True)
    check("recovery code login", r.status_code == 200
          and "Dashboard" in r.get_data(as_text=True))
    client.get("/logout")
    r = client.post("/login", data={"username": "admin", "password": mfa_pw,
                                    "totp_code": shown[0]})
    check("recovery code consumed", r.status_code == 401, str(r.status_code))
    r = client.post("/login", data={"username": "admin", "password": mfa_pw, "totp_code": cur},
                    follow_redirects=True)
    check("correct code logs in", r.status_code == 200
          and "Dashboard" in r.get_data(as_text=True))

    # -- fleet dashboard: summary widgets + fleet toolbar + fleet routes --
    r = client.get("/")
    fbody = r.get_data(as_text=True)
    check("fleet summary widgets", "fleet-summary" in fbody
          and "fwidget" in fbody and "upgrades" in fbody)
    check("fleet summary: security badge (6th widget)",
          fbody.count('class="fwidget"') == 6 and ">security<" in fbody)
    # the security badge counts security-flagged updatable items across the
    # fleet grid (store hosts minus the self host) — mirror the route's filter
    # and self-validate against the live states rather than a fixed number
    import re as _re
    _store = client.application.extensions["store"]
    _states = client.application.extensions["states"]
    exp_sec = sum(1 for h in _store.all()
                  if not getattr(h, "self", False)
                  for i in _states[h.name].items
                  if i.security and i.updatable)
    m = _re.search(r'<span class="num[^"]*">(\d+)</span>'
                   r'<span class="lbl">security</span>', fbody)
    check("fleet summary: security badge counts security updates",
          m is not None and int(m.group(1)) == exp_sec,
          f"rendered={m.group(1) if m else '?'} expected={exp_sec}")
    check("fleet toolbar", 'id="btn-upgrade-all"' in fbody
          and 'id="btn-reboot-flagged"' in fbody
          and 'btn-autoremove-all' not in fbody)
    check("reboot-flagged card accent", "reboot-flagged" in fbody)
    r = client.post("/api/fleet/upgrade")
    check("fleet upgrade route", r.status_code == 200
          and isinstance(r.get_json().get("jobs"), list), str(r.status_code))
    # the fleet-upgrade jobs hold the per-host locks — let them settle
    for _ in range(100):
        act = client.get("/api/host/fake/active").get_json() or {}
        if act.get("job") is None:
            break
        time.sleep(0.1)
    # v0.68.5: the fleet autoremove button is gone — autoremove rides the
    # upgrade job now (apt hosts, best-effort), so it shows up in the same
    # FakeSSH stream, sudo-wrapped
    for _ in range(50):
        ar = [c for c in FakeSSH.calls if "autoremove" in c[0]]
        if ar:
            break
        time.sleep(0.1)
    check("autoremove tagged sudo=True",
          bool(ar) and all(c[1] is True for c in ar), str(ar))
    r = client.post("/api/fleet/reboot")
    check("fleet reboot route", r.status_code == 200
          and isinstance(r.get_json().get("jobs"), list), str(r.status_code))

    # -- two-badge card split: health pill (ok/offline/error/working) +
    # pending pill (reboot or N updates) --
    from updata.backends import UpdateItem
    _states = client.application.extensions["states"]
    _off = client.application.extensions["offline_since"]
    # settle any in-flight jobs on the two hosts we control
    for _hn in ("fake", "qnap1"):
        for _ in range(100):
            act = client.get("/api/host/%s/active" % _hn).get_json() or {}
            if act.get("job") is None:
                break
            time.sleep(0.1)
    # fake: seen, no error, 2 updatable -> ok + a "2 updates" pending pill
    _states["fake"].items = [
        UpdateItem("bash", "1", "2", "jammy-security", security=True),
        UpdateItem("acl", "1", "2", "jammy", security=False),
    ]
    _states["fake"].checked_at = time.time()
    _states["fake"].error = None
    # qnap1: outage clock set -> offline pill
    _off["qnap1"] = time.time()
    _states["qnap1"].error = None
    r = client.get("/")
    two_body = r.get_data(as_text=True)
    check("card health pill: ok for a seen, idle host", "pill-ok" in two_body)
    check("card health pill: offline when the outage clock is set",
          "pill-off" in two_body and ">offline<" in two_body)
    check("card drops the updates pill (the upgradable chip carries the count)",
          "pill-pend" not in two_body and "2 updates" not in two_body)
    # v0.76.0: the card's Open → is gone (the name links to the page) —
    # a pending card carries an Update all button; ha-box was never
    # checked, so it carries none
    check("card Update all button on a pending card",
          'data-upgrade="fake"' in two_body and 'data-items="2"' in two_body)
    check("never-checked card has no Update all",
          'data-upgrade="ha-box"' not in two_body)
    check("Open → gone from the fleet cards",
          "Open →" not in two_body.split("runner-card")[0])
    # v0.76.5: security is a subset of upgradable, so a second bold count
    # read as additive ("1 upgradable + 1 security" = two updates?). The
    # security chip is now a numberless amber flag; the count lives in the
    # tooltip
    check("security chip is a numberless flag",
          'stat-chip sec" title="1 security update(s) among the listed items">security<' in two_body)
    # v0.80.0: a QNAP card whose listed items include an updatable
    # firmware update gets a red firmware chip — the significant update
    # is visible at a glance, before clicking Update all
    _q_items = _states["qnap1"].items
    _q_checked = _states["qnap1"].checked_at
    _states["qnap1"].items = [
        UpdateItem("QTS firmware", "5.2.10", "5.2.12", "qnap firmware",
                   kind="firmware"),
        UpdateItem("Plex Media Server", "1.41", "1.42", "app center",
                   kind="qpkg"),
    ]
    _states["qnap1"].checked_at = time.time()
    r = client.get("/")
    fw_body = r.get_data(as_text=True)
    _qi = fw_body.index('data-host="qnap1"')
    _qj = fw_body.find('data-host=', _qi + 1)
    _qseg = fw_body[_qi:_qj if _qj > 0 else len(fw_body)]
    check("qnap card: firmware chip renders",
          'stat-chip fw" title="QTS firmware update pending (5.2.10 → 5.2.12)">firmware<' in _qseg,
          _qseg[-260:])
    check("firmware chip appears once fleet-wide",
          fw_body.count('stat-chip fw') == 1, str(fw_body.count('stat-chip fw')))
    _fi2 = fw_body.index('data-host="fake"')
    _fj = fw_body.find('data-host=', _fi2 + 1)
    _fseg = fw_body[_fi2:_fj if _fj > 0 else len(fw_body)]
    check("apt card: no firmware chip", 'stat-chip fw' not in _fseg)
    # a firmware item that is not updatable (already current) stays silent
    _states["qnap1"].items = [
        UpdateItem("QTS firmware", "5.2.12", "5.2.12", "qnap firmware",
                   kind="firmware", updatable=False),
    ]
    r = client.get("/")
    check("current firmware: no chip",
          'stat-chip fw' not in r.get_data(as_text=True))
    _states["qnap1"].items = _q_items
    _states["qnap1"].checked_at = _q_checked
    # v0.51.0: the updates pill is gone; the conn row carries only the address
    _fi = two_body.index('data-host="fake"')
    _cci = two_body.index('<div class="card-conn">', _fi)
    _cce = two_body.index('</div>', _cci)
    _conn = two_body[_cci:_cce]
    check("card conn row carries no updates pill",
          "pill-pend" not in _conn and "2 updates" not in _conn, _conn[:100])
    # v0.68.0: upgrades are the headline — fake carries 2 updatable, so its
    # card opens with updates-pending and the chip gets the hero treatment
    _ci2 = two_body.rindex('<div class="card', 0, _fi)
    _card_open = two_body[_ci2:two_body.index('>', _ci2) + 1]
    check("pending-updates card opens with updates-pending",
          "updates-pending" in _card_open, _card_open)
    _fs = two_body.index('<div class="card-stats">', _fi)
    _fse = two_body.index('</div>', _fs)
    check("upgradable chip carries the hero treatment",
          'stat-chip pending' in two_body[_fs:_fse], two_body[_fs:_fse][-120:])
    _hci = two_body.rindex('<div class="card-head">', _fi, _cci)
    _hce = two_body.index('</div>', _hci)
    _head = two_body[_hci:_hce]
    check("card head keeps only the health pill",
          "pill-ok" in _head and "pill-pend" not in _head
          and "pill-reboot" not in _head, _head[:100])
    # v0.48.2: the sudo marker leaves the card conn line, stays on the host page
    _ri = two_body.index('data-host="updata"')
    _rci = two_body.index('<div class="card-conn">', _ri)
    _rce = two_body.index('</div>', _rci)
    _rconn = two_body[_rci:_rce]
    check("runner card conn line drops the sudo marker",
          "sudo" not in _rconn and "localhost" in _rconn, _rconn[:120])
    client.application.extensions["store"].get("fake").sudo = True
    r = client.get("/")
    _fb = r.get_data(as_text=True)
    _gi = _fb.index('data-host="fake"')
    _gci = _fb.index('<div class="card-conn">', _gi)
    _gce = _fb.index('</div>', _gci)
    check("fleet card conn line drops the sudo marker",
          "sudo" not in _fb[_gci:_gce], _fb[_gci:_gce][:120])
    check("host page keeps the sudo marker",
          "· sudo" in client.get("/h/fake").get_data(as_text=True))
    _off.pop("qnap1", None)

    # -- PWA: manifest, icons, service worker, base.html wiring --
    import json as _json
    import struct as _struct

    def _png_size(p):
        head = Path(p).read_bytes()[:24]
        if head[:8] != b"\x89PNG\r\n\x1a\n":
            return None
        return _struct.unpack(">II", head[16:24])

    r = client.get("/static/manifest.webmanifest")
    man = _json.loads(r.get_data(as_text=True)) if r.status_code == 200 else {}
    check("pwa manifest: application/manifest+json + install fields",
          r.status_code == 200
          and r.headers.get("Content-Type", "").startswith("application/manifest+json")
          and man.get("name") == "updata"
          and man.get("start_url") == "/"
          and man.get("scope") == "/"
          and man.get("display") == "standalone",
          r.headers.get("Content-Type", "?"))
    _icons = {(i.get("sizes"), i.get("purpose", "any"))
              for i in man.get("icons", [])}
    check("pwa manifest: 192 + 512 + maskable icons declared",
          ("192x192", "any") in _icons and ("512x512", "any") in _icons
          and ("512x512", "maskable") in _icons, str(sorted(_icons)))
    _sdir = Path(app.static_folder) / "icons"
    for _fn, _want in (("icon-192.png", (192, 192)),
                       ("icon-512.png", (512, 512)),
                       ("apple-touch-icon.png", (180, 180))):
        check(f"pwa icon: {_fn} is a {_want[0]}px PNG",
              _png_size(_sdir / _fn) == _want, str(_png_size(_sdir / _fn)))
    r = client.get("/sw.js")
    check("pwa service worker: served at the root as JS",
          r.status_code == 200
          and "javascript" in r.headers.get("Content-Type", "")
          and "addEventListener" in r.get_data(as_text=True),
          str(r.status_code))
    anon = app.test_client()
    check("pwa service worker: public (no login wall)",
          anon.get("/sw.js").status_code == 200)
    r = client.get("/")
    pwa_body = r.get_data(as_text=True)
    check("pwa wiring: base.html links manifest + theme-color + apple-touch-icon + SW",
          'rel="manifest"' in pwa_body
          and 'name="theme-color"' in pwa_body
          and "apple-touch-icon" in pwa_body
          and 'serviceWorker.register("/sw.js")' in pwa_body)

    Path(tmp.name).unlink()
    Path(db.name).unlink()
    import shutil as _shutil
    _shutil.rmtree(keysdir, ignore_errors=True)
    _shutil.rmtree(authdir, ignore_errors=True)
    Path(notifyfile.name).unlink()


def test_hosts():
    print("host management:")
    import os
    import tempfile

    from updata.store import HostStore, host_to_dict

    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    tmp.write(
        "hosts:\n"
        "  - name: alpha\n"
        "    host: 10.9.9.1\n"
        "  - name: slowy\n"
        "    host: 10.9.9.2\n"
    )
    tmp.close()
    db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db.close()
    os.unlink(db.name)
    os.environ["UPDATA_HOSTS"] = tmp.name
    os.environ["UPDATA_DB"] = db.name
    os.environ["UPDATA_DATA"] = tempfile.mkdtemp()
    os.environ["UPDATA_PASSWORD"] = "smoke-test-pass"

    # store unit: defaults omitted, round-trip
    h = Host(name="x", host="10.0.0.1")
    d = host_to_dict(h)
    check("dict omits defaults", d == {"name": "x", "host": "10.0.0.1"}, str(d))
    h2 = Host(name="y", host="10.0.0.2", port=2222, user="u", sudo=True,
              labels=["a"], type="qnap", password="sec")
    d2 = host_to_dict(h2)
    check("dict keeps extras", d2.get("port") == 2222 and d2.get("type") == "qnap"
          and d2.get("password") == "sec" and d2.get("sudo") is True, str(d2))

    # sort preference: omitted at the default, serialized when set
    check("sort omitted when default",
          host_to_dict(Host(name="s", host="10.0.0.4")).get("sort") is None)
    check("sort serialized when set",
          host_to_dict(Host(name="z", host="10.0.0.3", sort="alpha")).get("sort")
          == "alpha")
    from updata.app import parse_host_form
    hh, herrs = parse_host_form({"name": "t", "host": "10.0.0.9", "sort": "alpha"})
    check("form parses sort=alpha", hh is not None and hh.sort == "alpha", str(herrs))
    hh2, _ = parse_host_form({"name": "t2", "host": "10.0.0.10"})
    check("form sort defaults to security",
          hh2 is not None and hh2.sort == "security", hh2.sort if hh2 else "?")
    hh3, _ = parse_host_form({"name": "t3", "host": "10.0.0.11", "sort": "bogus"})
    check("form sort normalizes invalid",
          hh3 is not None and hh3.sort == "security", hh3.sort if hh3 else "?")

    store = HostStore(tmp.name)
    check("store loads", set(store.hosts) == {"alpha", "slowy"})
    store.add(Host(name="beta", host="10.9.9.9"))
    reloaded = {h.name for h in load_hosts(tmp.name)}
    check("persisted to yaml", "beta" in reloaded, str(reloaded))
    store.remove("beta")
    reloaded = {h.name for h in load_hosts(tmp.name)}
    check("remove persisted", reloaded == {"alpha", "slowy"}, str(reloaded))

    # sort round-trips through hosts.yaml
    store.add(Host(name="sorted", host="10.9.9.8", sort="alpha"))
    rl = {h.name: h for h in load_hosts(tmp.name)}
    check("sort round-trips through yaml", rl["sorted"].sort == "alpha",
          rl["sorted"].sort)
    store.remove("sorted")
    import stat as _stat
    ymode = _stat.S_IMODE(Path(tmp.name).stat().st_mode)
    check("hosts.yaml 0600", ymode == 0o600, oct(ymode))

    # app-level CRUD
    ssh_mod.SSHHost = FakeSSH
    orig_init = FakeSSH.__init__

    def delayed_init(self, host):
        orig_init(self, host)
        if host.name == "slowy":
            self.delay = 1.5

    FakeSSH.__init__ = delayed_init

    import updata.app as app_mod
    app = app_mod.create_app()
    app.testing = True
    client = app.test_client()
    # auth: password bootstrapped from UPDATA_PASSWORD
    client.post("/login", data={"username": "admin", "password": "smoke-test-pass"})

    r = client.get("/hosts/new")
    check("host form has the update-order select",
          'name="sort"' in r.get_data(as_text=True)
          and "security first" in r.get_data(as_text=True))

    r = client.get("/hosts")
    check("hosts page 200", r.status_code == 200)
    body = r.get_data(as_text=True)
    check("hosts page lists", "alpha" in body and "slowy" in body)
    check("add form present", "Add host" in body)

    r = client.get("/hosts/new")
    check("new form 200", r.status_code == 200)
    check("new form styled (base layout)",
          "up to data" in r.get_data(as_text=True)
          and "← hosts" in r.get_data(as_text=True))

    # create
    r = client.post("/hosts", data={
        "name": "beta", "host": "10.9.9.9", "port": "22", "user": "root",
        "type": "apt", "labels": "test, vm", "sudo": "on",
        "key_file": "~/.ssh/id_ed25519", "password": "sec",
    }, follow_redirects=True)
    check("create redirects", r.status_code in (302, 200), str(r.status_code))
    body = r.get_data(as_text=True)
    check("create flash", "added beta" in body)
    beta = next(h for h in load_hosts(tmp.name) if h.name == "beta")
    check("beta persisted fields", beta.sudo and beta.password == "sec"
          and beta.labels == ["test", "vm"] and beta.key_file == "~/.ssh/id_ed25519")

    # duplicate name
    r = client.post("/hosts", data={"name": "beta", "host": "10.9.9.9"})
    check("duplicate 400", r.status_code == 400, str(r.status_code))
    check("duplicate error shown", "already exists" in r.get_data(as_text=True))
    check("duplicate error styled", "up to data" in r.get_data(as_text=True))

    # invalid port
    r = client.post("/hosts", data={"name": "gamma", "port": "99999"})
    check("bad port 400", r.status_code == 400, str(r.status_code))

    # bad name
    r = client.post("/hosts", data={"name": "has space", "port": "22"})
    check("bad name 400", r.status_code == 400, str(r.status_code))

    # name is immutable on edit — error re-renders the styled edit page
    r = client.post("/hosts/beta", data={
        "name": "beta2", "host": "10.9.9.9", "port": "22", "user": "root",
    })
    check("rename rejected 400", r.status_code == 400, str(r.status_code))
    body = r.get_data(as_text=True)
    check("rename error shown", "immutable" in body)
    check("rename error styled (edit layout)",
          "Edit host" in body and "up to data" in body)

    # edit: change user/port, blank password = keep
    r = client.post("/hosts/beta", data={
        "name": "beta", "host": "10.9.9.9", "port": "2222", "user": "youruser",
        "type": "apt", "sudo": "on", "password": "",
    }, follow_redirects=True)
    check("edit redirects", r.status_code in (302, 200), str(r.status_code))
    beta = next(h for h in load_hosts(tmp.name) if h.name == "beta")
    check("edit applied", beta.user == "youruser" and beta.port == 2222)
    check("password kept on blank", beta.password == "sec", str(beta.password))

    r = client.get("/hosts/beta/edit")
    check("edit page 200", r.status_code == 200)
    check("edit page prefilled", 'value="youruser"' in r.get_data(as_text=True))

    # delete while a job is running -> 409
    r = client.post("/h/slowy/check")
    check("slowy check submitted", r.status_code == 200)
    r = client.post("/hosts/slowy/delete")
    check("delete 409 while running", r.status_code == 409, str(r.status_code))

    # delete beta
    r = client.post("/hosts/beta/delete", follow_redirects=True)
    check("delete redirects", r.status_code in (302, 200), str(r.status_code))
    check("removed flash", "removed beta" in r.get_data(as_text=True))
    names = {h.name for h in load_hosts(tmp.name)}
    check("beta gone from yaml", names == {"alpha", "slowy"}, str(names))

    # dashboard reflects removal
    r = client.get("/")
    check("dashboard drops beta", 'data-host="beta"' not in r.get_data(as_text=True))

    # type-conditional fields: qnap shows sudo (not the ha token); ha shows
    # the token + optional SSH (user/key/password) for stats, not sudo —
    # the port relabels client-side; no form carries a firmware field
    # anymore (v0.75.0: auto-download is the only firmware method)
    client.post("/hosts", data={"name": "qn", "host": "10.9.9.7",
                                "type": "qnap"})
    hah_tok = "ha-…"
    client.post("/hosts", data={"name": "hah", "host": "10.9.9.8",
                                "type": "ha", "token": hah_tok})
    qb = client.get("/hosts/qn/edit").get_data(as_text=True)
    check("qnap form: sudo shown, ha token hidden, no firmware field",
          'name="firmware_image"' not in qb
          and 'data-types="apt qnap">' in qb
          and 'data-types="ha" hidden' in qb)
    hb = client.get("/hosts/hah/edit").get_data(as_text=True)
    check("ha form: token + optional ssh (user/key/password) shown, "
          "sudo hidden, no firmware field",
          'data-types="ha">' in hb and 'name="firmware_image"' not in hb
          and 'data-types="apt qnap ha">' in hb
          and 'data-types="apt qnap" hidden' in hb)
    check("ha token field is masked", 'type="password" name="token"' in hb)
    # a saved token survives a re-save with the field left blank
    client.post("/hosts/hah", data={"name": "hah", "host": "10.9.9.8",
                                    "type": "ha", "token": ""},
                follow_redirects=True)
    hah2 = next(h for h in load_hosts(tmp.name) if h.name == "hah")
    check("ha token preserved on blank re-save", hah2.token == hah_tok)

    Path(tmp.name).unlink()
    Path(db.name).unlink()


def test_auto_update():
    print("auto-update:")
    import os
    import tempfile

    from updata.app import auto_update_targets, parse_host_form
    from updata.backends import CheckResult, UpdateItem
    from updata.hosts import Host, load_hosts
    from updata.store import host_to_dict

    # -- unit: target selection (sources = origin labels) -----------------
    res = CheckResult(items=[
        UpdateItem("bash", "1", "2", "noble-security"),
        UpdateItem("acl", "1", "2", "noble-updates"),
        UpdateItem("libssl3", "1", "2", "noble-updates", updatable=False),
    ])
    ah = Host(name="a", host="10.9.9.1", auto_update=True)
    check("apt: blank sources = all updatable",
          auto_update_targets(ah, res) == ["bash", "acl"],
          str(auto_update_targets(ah, res)))
    ah2 = Host(name="a2", host="10.9.9.2", auto_update=True,
               auto_sources=["noble-security"])
    check("apt: selected source only",
          auto_update_targets(ah2, res) == ["bash"],
          str(auto_update_targets(ah2, res)))
    check("apt: non-updatable excluded",
          "libssl3" not in auto_update_targets(ah, res))
    # comma-joined multi-origin items match any of their origins
    res_multi = CheckResult(items=[
        UpdateItem("curl", "1", "2", "noble-updates,noble-security"),
    ])
    ah3 = Host(name="a3", host="10.9.9.3", auto_update=True,
               auto_sources=["noble-security"])
    check("apt: multi-origin item matches a selected origin",
          auto_update_targets(ah3, res_multi) == ["curl"],
          str(auto_update_targets(ah3, res_multi)))
    # the sources field: tick-boxes submit several values under one name;
    # a plain dict (unit callers) may carry a list
    from werkzeug.datastructures import MultiDict
    h_cb, _e_cb = parse_host_form(MultiDict([
        ("name", "x"), ("auto_sources", "noble-security"),
        ("auto_sources", "noble-updates")]))
    check("sources parsed from checkboxes",
          h_cb.auto_sources == ["noble-security", "noble-updates"],
          str(h_cb.auto_sources))
    h_lst, _e_lst = parse_host_form({"name": "x",
                                     "auto_sources": ["noble-security"]})
    check("sources parsed from a list",
          h_lst.auto_sources == ["noble-security"], str(h_lst.auto_sources))

    qres = CheckResult(items=[
        UpdateItem("QTS firmware", "5.2.10", "5.2.12", "qnap firmware",
                   kind="firmware"),
        UpdateItem("Plex Media Server", "1.41", "1.42", "app center",
                   kind="qpkg"),
        UpdateItem("HBS 3", "5.2.2", "5.2.3", "plex feed", kind="qpkg"),
    ])
    qh = Host(name="q", host="10.9.9.4", type="qnap", auto_update=True)
    check("qnap: firmware stays manual (source unticked)",
          auto_update_targets(qh, qres) == ["Plex Media Server", "HBS 3"],
          str(auto_update_targets(qh, qres)))
    qh2 = Host(name="q2", host="10.9.9.5", type="qnap", auto_update=True,
               auto_sources=["plex feed"])
    check("qnap: selected source only",
          auto_update_targets(qh2, qres) == ["HBS 3"],
          str(auto_update_targets(qh2, qres)))
    qh3 = Host(name="q3", host="10.9.9.6", type="qnap", auto_update=True,
               auto_sources=["app center", "qnap firmware"])
    check("qnap: firmware source ticked -> it applies",
          auto_update_targets(qh3, qres)
          == ["QTS firmware", "Plex Media Server"],
          str(auto_update_targets(qh3, qres)))
    # an app-center origin can carry an "— no <arch> build" suffix
    res_suffix = CheckResult(items=[
        UpdateItem("HBS 3", "5.2.2", "5.2.3", "app center — no i64 build",
                   kind="qpkg"),
    ])
    qh4 = Host(name="q4", host="10.9.9.7", type="qnap", auto_update=True,
               auto_sources=["app center"])
    check("qnap: suffixed origin matches its source",
          auto_update_targets(qh4, res_suffix) == ["HBS 3"],
          str(auto_update_targets(qh4, res_suffix)))

    # -- unit: store round-trip ------------------------------------------
    h = Host(name="au", host="10.9.9.8", auto_update=True, auto_reboot=True,
             auto_sources=["noble-security", "noble-updates"])
    d = host_to_dict(h)
    check("store: auto fields serialized",
          d.get("auto_update") is True and d.get("auto_reboot") is True
          and d.get("auto_sources") == ["noble-security", "noble-updates"],
          str(d))
    dp = host_to_dict(Host(name="p", host="10.9.9.9"))
    check("store: auto fields omitted when default",
          "auto_update" not in dp and "auto_reboot" not in dp
          and "auto_sources" not in dp, str(dp))
    # a legacy auto_items key still loads (into the same field)
    leg = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    leg.write("hosts:\n  - name: legacy\n    host: 10.9.9.10\n"
              "    auto_items: [bash]\n")
    leg.close()
    lg = next(x for x in load_hosts(leg.name) if x.name == "legacy")
    check("store: legacy auto_items key loads as sources",
          lg.auto_sources == ["bash"], str(lg.auto_sources))
    Path(leg.name).unlink()

    # -- app level: check chains an upgrade; auto_reboot chains a reboot --
    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    tmp.write(
        "hosts:\n"
        "  - name: autohost\n"
        "    host: 10.9.9.30\n"
        "    user: root\n"
        "    auto_update: true\n"
        "    auto_reboot: true\n"
    )
    tmp.close()
    pw = "smoke-test-pass"
    os.environ["UPDATA_HOSTS"] = tmp.name
    os.environ["UPDATA_DB"] = tempfile.mkdtemp() + "/h.db"
    os.environ["UPDATA_KEYS"] = tempfile.mkdtemp()
    os.environ["UPDATA_DATA"] = tempfile.mkdtemp()
    os.environ["UPDATA_PASSWORD"] = pw
    ssh_mod.SSHHost = FakeSSH
    FakeSSH.rebooted.clear()
    FakeSSH.upgraded.clear()
    FakeSSH.dist_done.clear()
    FakeSSH.qpkg_upgraded.clear()
    import updata.app as app_mod
    app = app_mod.create_app()
    app.testing = True
    client = app.test_client()
    client.post("/login", data={"username": "admin", "password": pw})

    autohost = next(h for h in load_hosts(tmp.name) if h.name == "autohost")
    check("yaml: auto flags loaded",
          autohost.auto_update and autohost.auto_reboot,
          str((autohost.auto_update, autohost.auto_reboot)))
    body = client.get("/hosts/autohost/edit").get_data(as_text=True)
    check("edit form: auto checkboxes checked + sources picker",
          'name="auto_update" checked' in body
          and 'name="auto_reboot" checked' in body
          and "Auto-update sources" in body
          and "Only reboots when an installed update requires" in body)
    # the source picker: origins of the current items + seen memory —
    # an origin from an EARLIER check (in seen, not in items) still shows
    st_ah = app.extensions["states"].setdefault(
        "autohost", app_mod.HostState())
    st_ah.items = [
        UpdateItem("bash", "1", "2", "noble-security"),
        UpdateItem("acl", "1", "2", "noble-updates"),
    ]
    st_ah.seen = [["coreutils", "package", "noble-updates"]]
    body_dl = client.get("/hosts/autohost/edit").get_data(as_text=True)
    check("edit form: source picker (items + seen memory)",
          'value="noble-security"' in body_dl
          and 'value="noble-updates"' in body_dl,
          "—")
    body_new = client.get("/hosts/new").get_data(as_text=True)
    check("add form: options block, threshold fields gone, sources note",
          'class="hostopts"' in body_new
          and 'name="sudo"' in body_new
          and 'name="disk_pct"' not in body_new
          and "Source options appear after the host's" in body_new
          and "first check" in body_new)

    # a check chains the upgrade; the upgrade flags a reboot; auto_reboot
    # chains the reboot — wait for the whole chain to settle
    r = client.post("/h/autohost/check")
    check("auto: check submitted", r.status_code == 200)
    cid = r.get_json()["job"]["id"]
    for _ in range(150):
        if "autohost" in FakeSSH.rebooted:
            break
        time.sleep(0.1)
    clog = [l["text"] for l in
            client.get(f"/api/jobs/{cid}").get_json()["job"]["log"]]
    check("auto: check queued an upgrade",
          any("queuing upgrade" in t for t in clog), str(clog[-5:]))
    check("auto: upgrade applied packages",
          bool(FakeSSH.upgraded.get("autohost")),
          str(FakeSSH.upgraded.get("autohost")))
    check("auto: reboot chained after upgrade",
          "autohost" in FakeSSH.rebooted, str(FakeSSH.rebooted))

    # the picker's memory: the chain's check origins are in state.seen
    st_ah2 = app.extensions["states"]["autohost"]
    check("seen memory accumulates across checks",
          {i.name for i in st_ah2.items}
          <= {p[0] for p in st_ah2.seen}, str(st_ah2.seen)[:120])

    # the ⟳ auto-update tag marks the host on its page
    hbody = client.get("/h/autohost").get_data(as_text=True)
    check("auto: host page shows the auto-update tag",
          "⟳ auto-update" in hbody, "tag missing")

    # multi-select round-trip: two ticked sources land in hosts.yaml
    r = client.post("/hosts/autohost", data={
        "name": "autohost", "host": "10.9.9.30", "user": "root",
        "type": "apt", "port": "22", "sort": "security",
        "auto_update": "on", "auto_reboot": "on",
        "auto_sources": ["noble-security", "noble-updates"],
    }, follow_redirects=True)
    ah = next(h for h in load_hosts(tmp.name) if h.name == "autohost")
    check("sources multi-select round-trip", r.status_code == 200
          and ah.auto_sources == ["noble-security", "noble-updates"],
          str(ah.auto_sources))

    # a validation-error re-render keeps the ticked sources checked
    r_err = client.post("/hosts", data={
        "host": "10.9.9.30", "type": "apt", "port": "22",
        "auto_sources": ["noble-security", "noble-updates"]})
    body_err = r_err.get_data(as_text=True)
    seg_b = (body_err.split('value="noble-security"')[1][:60]
             if 'value="noble-security"' in body_err else "")
    check("sources survive an add-form error re-render",
          r_err.status_code == 400 and "checked" in seg_b, seg_b[:40])

    Path(tmp.name).unlink()



def test_container_card():
    print("container-mode updata host card:")
    import os
    import tempfile

    import updata.app as app_mod
    import updata.ssh as ssh_mod

    pw = "smoke-test-pass"
    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    tmp.write("hosts:\n  - name: fleetbox\n    host: 10.9.9.40\n")
    tmp.close()
    os.environ["UPDATA_HOSTS"] = tmp.name
    os.environ["UPDATA_DB"] = tempfile.mkdtemp() + "/h.db"
    os.environ["UPDATA_KEYS"] = tempfile.mkdtemp()
    os.environ["UPDATA_DATA"] = tempfile.mkdtemp()
    os.environ["UPDATA_NOTIFY"] = tempfile.mkdtemp() + "/notify.json"
    os.environ["UPDATA_PASSWORD"] = pw
    ssh_mod.SSHHost = FakeSSH

    # detection: the env override short-circuits; auto-detect reads the
    # container markers (/.dockerenv, cgroup)
    os.environ["UPDATA_CONTAINER"] = "1"
    check("detection: UPDATA_CONTAINER=1 forces container mode",
          app_mod._in_container() is True)
    os.environ["UPDATA_CONTAINER"] = "0"
    check("detection: UPDATA_CONTAINER=0 forces bare metal",
          app_mod._in_container() is False)
    os.environ.pop("UPDATA_CONTAINER")
    cg = ""
    try:
        cg = Path("/proc/1/cgroup").read_text()
    except OSError:
        pass
    expect = (Path("/.dockerenv").exists()
              or any(m in cg for m in ("docker", "containerd", "kubepods",
                                       "libpod")))
    check("detection: auto-detect matches the markers",
          app_mod._in_container() == expect)

    def build(flag):
        # UPDATA_CONTAINER drives the mode end to end
        os.environ["UPDATA_CONTAINER"] = "1" if flag else "0"
        app = app_mod.create_app()
        # v0.76.6: the Update updata button is gated on "behind
        # origin/main" — pin it behind so the button-presence assertions
        # below are deterministic regardless of the fetch
        app.extensions["selfupdate_state"]["behind"] = True
        app.testing = True
        client = app.test_client()
        client.post("/login", data={"username": "admin", "password": pw})
        return client

    # bare metal: the card keeps Check + Update updata + the chips
    c = build(False)
    body = c.get("/").get_data(as_text=True)
    runner = body.split("runner-card")[1]
    check("bare metal: self card has Check + Update updata",
          'data-check="updata"' in body and 'id="btn-selfupdate"' in body)
    check("bare metal: no docker tag", "docker</span>" not in body)
    check("bare metal: self card keeps the chips", "stat-chip" in runner)

    # v0.76.9: uptime chip + the "checked for updates" line
    uf = c.application.jinja_env.filters["uptime"]
    check("uptime filter formats",
          (uf(442800), uf(12720), uf(754), uf(45), uf(None))
          == ("5d 3h", "3h 32m", "12m", "0m", ""),
          str((uf(442800), uf(12720))))
    _st = c.application.extensions["states"]["updata"]
    _st.system = {"uptime_s": 442800.0, "cpu_pct": None,
                  "mem_used_pct": None, "disks": [], "ts": time.time()}
    body = c.get("/").get_data(as_text=True)
    check("card shows the uptime chip", "up 5d 3h" in body, body[:200])
    check("checked line says for updates",
          "never checked for updates" in body
          or "checked for updates" in body, body[:200])

    # v0.76.6: the button only appears when the checkout is behind
    # origin/main (fail-open: shown unless proven current)
    sus = c.application.extensions["selfupdate_state"]
    sus["behind"] = False
    body = c.get("/").get_data(as_text=True)
    check("self card: no Update updata when current",
          'id="btn-selfupdate"' not in body)
    hbody = c.get("/h/updata").get_data(as_text=True)
    check("host page: button hidden + up to date label when current",
          'id="btn-selfupdate"' not in hbody and "up to date" in hbody)
    sus["behind"] = True
    body = c.get("/").get_data(as_text=True)
    check("self card: Update updata when behind",
          'id="btn-selfupdate"' in body)

    # container mode: the affordances drop, the note + tag take over
    c = build(True)
    body = c.get("/").get_data(as_text=True)
    runner = body.split("runner-card")[1]
    check("container: docker tag on the runner title", "docker</span>" in body)
    check("container: card drops Check + Update updata",
          'data-check="updata"' not in body
          and 'id="btn-selfupdate"' not in body)
    check("container: card notes the image pull route",
          "image pull/rebuild" in runner)
    check("container: self card drops the chips", "stat-chip" not in runner)
    hbody = c.get("/h/updata").get_data(as_text=True)
    check("container: host page swaps the self-update panel",
          "self-update is off" in hbody
          and 'id="btn-selfupdate"' not in hbody)
    seg_r = (hbody.split('id="btn-reboot"')[1][:80]
             if 'id="btn-reboot"' in hbody else "")
    check("container: Reboot host hidden for the self host",
          "hidden" in seg_r, seg_r[:40])
    r = c.post("/h/updata/selfupdate")
    check("container: selfupdate route guards", r.status_code == 400,
          str(r.status_code))

    os.environ.pop("UPDATA_CONTAINER", None)
    Path(tmp.name).unlink()


def test_selfreboot():
    print("self-reboot verification:")
    import json
    import os
    import tempfile
    import time
    from pathlib import Path

    from updata.history import History
    import updata.app as app_mod
    import updata.ssh as ssh_mod

    pw = "smoke-test-pass"
    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    tmp.write("hosts:\n  - name: selfbox\n    host: 127.0.0.1\n")
    tmp.close()
    db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db.close()
    os.unlink(db.name)
    datadir = tempfile.mkdtemp()
    os.environ["UPDATA_HOSTS"] = tmp.name
    os.environ["UPDATA_DB"] = db.name
    os.environ["UPDATA_DATA"] = datadir
    os.environ["UPDATA_PASSWORD"] = pw

    ssh_mod.SSHHost = FakeSSH
    FakeSSH.rebooted = set()
    FakeSSH.upgraded = {}
    FakeSSH.dist_done = set()
    FakeSSH.qpkg_upgraded = set()

    marker = app_mod._selfreboot_marker()
    orig_local = app_mod._local_boot_id
    try:
        # -- self-detection: the SSH-read boot id equals the local one --
        app_mod._local_boot_id = lambda: "bootid-before-111"
        app = app_mod.create_app()
        app.testing = True
        client = app.test_client()
        client.post("/login", data={"username": "admin", "password": pw})

        r = client.post("/h/selfbox/reboot")
        rid = r.get_json()["job"]["id"]
        job = {}
        for _ in range(50):
            job = client.get(f"/api/jobs/{rid}").get_json()["job"]
            if job["status"] != "running":
                break
            time.sleep(0.1)
        texts = [l["text"] for l in job.get("log", [])]
        check("self detected", any("target is this host" in t for t in texts),
              str(texts[-3:]))
        check("marker written", marker.exists())
        rec = json.loads(marker.read_text()) if marker.exists() else {}
        check("marker boot id",
              rec.get("boot_id_before") == "bootid-before-111", str(rec))
        check("marker host", rec.get("host") == "selfbox")

        # -- startup verify: marker + changed boot id -> verified --
        app_mod._local_boot_id = lambda: "bootid-new-333"
        app_mod.create_app()  # startup check consumes the marker + records
        check("marker consumed", not marker.exists())
        rb = [r for r in History(db.name).recent("selfbox")
              if r["kind"] == "reboot"]
        check("verified across restart",
              any(r["detail"].get("verified") is True
                  and r["detail"].get("reason") == "self-reboot" for r in rb),
              str([r["summary"] for r in rb]))

        # -- startup, no reboot: unchanged boot id -> unverified --
        marker.write_text(json.dumps({
            "host": "selfbox", "boot_id_before": "bootid-same", "ts": 0}))
        app_mod._local_boot_id = lambda: "bootid-same"
        app_mod.create_app()
        check("marker consumed 2", not marker.exists())
        rb = [r for r in History(db.name).recent("selfbox")
              if r["kind"] == "reboot"]
        check("unchanged -> unverified",
              any(r["detail"].get("verified") is False
                  and r["detail"].get("reason") == "self-reboot" for r in rb),
              str([r["summary"] for r in rb]))
    finally:
        app_mod._local_boot_id = orig_local
        Path(tmp.name).unlink(missing_ok=True)
        Path(db.name).unlink(missing_ok=True)


def test_selfupdate():
    print("self-update (updata host):")
    import json
    import os
    import shutil
    import subprocess
    import tempfile
    import time
    from pathlib import Path

    from updata.history import History
    from updata.hosts import Host
    from updata.store import host_to_dict
    import updata.app as app_mod
    import updata.ssh as ssh_mod

    pw = "smoke-test-pass"

    # -- unit: the self field -------------------------------------------------
    check("host.self defaults false", Host(name="x", host="y").self is False)
    check("host.self set", Host(name="x", host="y", self=True).self is True)
    check("host_to_dict writes self",
          host_to_dict(Host(name="x", host="y", self=True)).get("self") is True)
    check("host_to_dict omits self when false",
          "self" not in host_to_dict(Host(name="x", host="y")))

    # -- unit: self is preserved on form edit, not toggled from the form ------
    _sh_edit, _sh_err = app_mod.parse_host_form(
        {"name": "x", "host": "y"}, existing=Host(name="x", host="y", self=True))
    check("parse_host_form preserves self on edit",
          _sh_edit is not None and _sh_edit.self is True, str(_sh_err))
    _sh_new, _sh_err2 = app_mod.parse_host_form({"name": "z", "host": "w"})
    check("parse_host_form self false on new host",
          _sh_new is not None and _sh_new.self is False, str(_sh_err2))

    # -- unit: SSHHost local dispatch (sudo=False so no sudo wrap) ------------
    real_ssh = REAL_SSHHOST
    loc = real_ssh(Host(name="updata", host="localhost", self=True))
    check("sshhost.local flag", loc.local is True)
    rc, out, err = loc._run_local("echo hello-self", 30)
    check("local run rc/stdout", rc == 0 and out.strip() == "hello-self",
          f"rc={rc} out={out!r} err={err!r}")
    lines = []
    rc2 = loc._stream_local("echo a; echo b; echo c", lines.append)
    check("local stream", rc2 == 0 and lines == ["a", "b", "c"], str(lines))
    check("sshhost not local by default",
          real_ssh(Host(name="x", host="y")).local is False)

    # -- temp git repo: bare origin + work clone ------------------------------
    base = tempfile.mkdtemp()
    origin = os.path.join(base, "origin.git")
    work = os.path.join(base, "work")

    def g(*a):
        return subprocess.run(["git", *a], check=True,
                              capture_output=True, text=True)

    g("init", "-q", "-b", "main", "--bare", origin)
    g("init", "-q", "-b", "main", work)
    g("-C", work, "config", "user.email", "t@t.local")
    g("-C", work, "config", "user.name", "test")
    (Path(work) / "f.txt").write_text("v1")
    g("-C", work, "add", "f.txt")
    g("-C", work, "commit", "-qm", "v1")
    g("-C", work, "remote", "add", "origin", origin)
    g("-C", work, "push", "-q", "-u", "origin", "main")
    v1 = subprocess.run(["git", "-C", work, "rev-parse", "--short", "HEAD"],
                        capture_output=True, text=True).stdout.strip()

    # -- app: synthesized self host -------------------------------------------
    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    tmp.write("hosts:\n  - name: fleetbox\n    host: 10.9.9.9\n")
    tmp.close()
    tmp2 = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    tmp2.write(
        "hosts:\n"
        "  - name: fleetbox\n    host: 10.9.9.9\n"
        "  - name: updata\n    host: localhost\n"
        "    user: runner\n    sudo: true\n    self: true\n")
    tmp2.close()
    db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db.close()
    os.unlink(db.name)
    datadir = tempfile.mkdtemp()
    os.environ["UPDATA_HOSTS"] = tmp.name
    os.environ["UPDATA_DB"] = db.name
    os.environ["UPDATA_DATA"] = datadir
    os.environ["UPDATA_PASSWORD"] = pw
    os.environ["UPDATA_SELF_REPO"] = work
    os.environ["UPDATA_CONTAINER"] = "0"  # pin bare metal for the git path
    ssh_mod.SSHHost = FakeSSH
    FakeSSH.rebooted = set()
    FakeSSH.upgraded = {}
    FakeSSH.dist_done = set()
    FakeSSH.qpkg_upgraded = set()
    FakeSSH.restart_rc = 0
    FakeSSH.restart_err = ""

    marker = app_mod._selfupdate_marker()
    orig_git_head = app_mod._git_head
    try:
        app = app_mod.create_app()
        app.testing = True
        client = app.test_client()
        client.post("/login", data={"username": "admin", "password": pw})

        # -- dashboard: runner panel, self host off the grid --
        # v0.81.0: pin "behind" like the other selfupdate tests — the slot
        # is gated on it, and a live refresh against this test's synced work
        # repo would otherwise compute behind=False and hide it (the pass
        # before this pin rode on a leaked True from an earlier test)
        app.extensions["selfupdate_state"]["behind"] = True
        body = client.get("/").get_data(as_text=True)
        check("dashboard runner panel", "runner-card" in body
              and "btn-selfupdate" in body, body[:120])
        check("self host not a grid card",
              body.count('data-host="updata"') == 1,
              str(body.count('data-host="updata"')))
        check("fleet card still present", 'data-host="fleetbox"' in body)
        check("selfupdate button in its own slot", "selfupdate-slot" in body)

        # -- case A: already up to date --
        r = client.post("/h/updata/selfupdate")
        rid = r.get_json()["job"]["id"]
        job = {}
        for _ in range(60):
            job = client.get(f"/api/jobs/{rid}").get_json()["job"]
            if job["status"] != "running":
                break
            time.sleep(0.1)
        texts = [l["text"] for l in job.get("log", [])]
        check("up-to-date path", any("already up to date" in t for t in texts),
              str(texts[-3:]))
        check("up-to-date verified, no marker",
              job["verified"] is True and not marker.exists())

        # -- advance origin, rewind work so origin is ahead --
        (Path(work) / "f.txt").write_text("v2")
        g("-C", work, "add", "f.txt")
        g("-C", work, "commit", "-qm", "v2")
        g("-C", work, "push", "-q", "origin", "main")
        g("-C", work, "reset", "--hard", v1)

        # -- case B: update + restart refused --
        FakeSSH.restart_rc = 1
        FakeSSH.restart_err = "sudo: a password is required"
        r = client.post("/h/updata/selfupdate")
        rid = r.get_json()["job"]["id"]
        job = {}
        for _ in range(60):
            job = client.get(f"/api/jobs/{rid}").get_json()["job"]
            if job["status"] != "running":
                break
            time.sleep(0.1)
        texts = [l["text"] for l in job.get("log", [])]
        check("reset path logged", any("resetting" in t for t in texts),
              str(texts[-4:]))
        check("restart refused logged",
              any("restart failed" in t for t in texts), str(texts[-3:]))
        check("marker written old->new", marker.exists())
        rec = json.loads(marker.read_text()) if marker.exists() else {}
        check("marker old/new differ",
              rec.get("old") == v1 and rec.get("new") not in (None, v1),
              str(rec))

        # -- case C: startup verification across restart --
        marker.write_text(json.dumps(
            {"host": "updata", "old": "aaa111", "new": "bbb222", "ts": 0}))
        app_mod._git_head = lambda repo=None: "bbb222"
        app_mod.create_app()  # consumes the marker, records verified
        check("selfupdate marker consumed", not marker.exists())
        su = [r for r in History(db.name).recent("updata")
              if r["kind"] == "selfupdate"]
        check("verified across restart",
              any(r["detail"].get("verified") is True for r in su),
              str([r["summary"] for r in su]))

        marker.write_text(json.dumps(
            {"host": "updata", "old": "ccc333", "new": "ddd444", "ts": 0}))
        app_mod._git_head = lambda repo=None: "ccc333"
        app_mod.create_app()
        su = [r for r in History(db.name).recent("updata")
              if r["kind"] == "selfupdate"]
        check("mismatch -> unverified",
              any(r["detail"].get("verified") is False for r in su),
              str([r["summary"] for r in su]))

        # -- store-self: a self:true entry is skipped by check-all/fleet --
        os.environ["UPDATA_HOSTS"] = tmp2.name
        app2 = app_mod.create_app()
        app2.testing = True
        c2 = app2.test_client()
        c2.post("/login", data={"username": "admin", "password": pw})
        jobs = c2.post("/api/check-all").get_json()["jobs"]
        check("check-all skips self host",
              all(j["host"] != "updata" for j in jobs),
              str([j["host"] for j in jobs]))
        for _ in range(60):  # let fleetbox's check finish (non-vacuous next)
            if c2.get("/api/host/fleetbox/active").get_json()["job"] is None:
                break
            time.sleep(0.1)
        jobs = c2.post("/api/fleet/upgrade").get_json()["jobs"]
        check("fleet upgrade skips self host",
              all(j["host"] != "updata" for j in jobs)
              and any(j["host"] == "fleetbox" for j in jobs),
              str([j["host"] for j in jobs]))
        body2 = c2.get("/").get_data(as_text=True)
        check("store-self off the grid",
              body2.count('data-host="updata"') == 1
              and "runner-card" in body2)
    finally:
        app_mod._git_head = orig_git_head
        ssh_mod.SSHHost = real_ssh
        FakeSSH.restart_rc = 0
        FakeSSH.restart_err = ""
        os.environ.pop("UPDATA_SELF_REPO", None)
        Path(tmp.name).unlink(missing_ok=True)
        Path(tmp2.name).unlink(missing_ok=True)
        Path(db.name).unlink(missing_ok=True)
        shutil.rmtree(base, ignore_errors=True)


def test_state():
    print("state persistence:")
    import json
    import os
    import tempfile

    from updata.backends import UpdateItem
    from updata.state import StateStore

    # unit: round-trip
    d = tempfile.mkdtemp()
    ss = StateStore(d + "/state.json")
    check("load absent -> {}", ss.load() == {})

    class ST:
        def __init__(self, **kw):
            self.items = kw.get("items", [])
            self.info = kw.get("info", {})
            self.checked_at = kw.get("checked_at")
            self.error = kw.get("error")
            self.reboot_required = kw.get("reboot_required", False)
            self.reboot_pkgs = kw.get("reboot_pkgs", [])
            self.restart_pending = kw.get("restart_pending", False)
            self.restart_kind = kw.get("restart_kind", "host")
            self.restart_flagged_at = kw.get("restart_flagged_at")
            self.seen = kw.get("seen", [])
            self.system = {"cpu_pct": 99}  # must NOT be persisted

    ss.save({"h1": ST(
        items=[UpdateItem(name="bash", old_version="1", new_version="2",
                          origin="jammy")],
        info={"kernel": "6.8"}, checked_at=123.0,
        reboot_required=True, reboot_pkgs=["linux-image"],
        restart_pending=True, restart_kind="core",
        restart_flagged_at=456.0,
        seen=[["bash", "package"]])})
    raw = json.loads(Path(d + "/state.json").read_text())
    check("items serialized", raw["h1"]["items"][0]["name"] == "bash")
    check("checked_at persisted", raw["h1"]["checked_at"] == 123.0)
    check("reboot flag persisted", raw["h1"]["reboot_required"] is True)
    check("reboot pkgs persisted", raw["h1"]["reboot_pkgs"] == ["linux-image"])
    check("restart flag persisted", raw["h1"]["restart_pending"] is True
          and raw["h1"]["restart_kind"] == "core")
    check("flag raise time persisted", raw["h1"]["restart_flagged_at"] == 456.0)
    check("seen memory persisted", raw["h1"]["seen"] == [["bash", "package"]])
    check("system snapshot not persisted", "system" not in raw["h1"])
    ss2 = StateStore(d + "/state.json")
    loaded = ss2.load()
    check("round-trip", loaded["h1"]["checked_at"] == 123.0
          and loaded["h1"]["items"][0]["new_version"] == "2")
    Path(d + "/state.json").write_text("{not json")
    check("corrupt -> {}", StateStore(d + "/state.json").load() == {})

    # -- restart: the check state survives a fresh create_app --
    import updata.app as app_mod
    import updata.ssh as ssh_mod

    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    tmp.write("hosts:\n  - name: persist\n    host: 10.9.9.9\n")
    tmp.close()
    db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db.close()
    os.unlink(db.name)
    datadir = tempfile.mkdtemp()
    os.environ["UPDATA_HOSTS"] = tmp.name
    os.environ["UPDATA_DB"] = db.name
    os.environ["UPDATA_DATA"] = datadir
    pw = "smoke-test-pass"
    os.environ["UPDATA_PASSWORD"] = pw
    ssh_mod.SSHHost = FakeSSH
    FakeSSH.rebooted = set()
    FakeSSH.upgraded = {}
    FakeSSH.dist_done = set()
    FakeSSH.qpkg_upgraded = set()

    app = app_mod.create_app()
    app.testing = True
    client = app.test_client()
    client.post("/login", data={"username": "admin", "password": pw})
    client.post("/h/persist/check")
    for _ in range(50):
        r = client.get("/api/host/persist/active")
        if r.get_json()["job"] is None:
            break
        time.sleep(0.1)
    spath = Path(datadir) / "state.json"
    check("state.json written", spath.exists())
    saved = json.loads(spath.read_text()) if spath.exists() else {}
    check("persist: items saved",
          len(saved.get("persist", {}).get("items", [])) == 5,
          str(len(saved.get("persist", {}).get("items", []))))
    check("persist: reboot flag saved",
          saved.get("persist", {}).get("reboot_required") is True)
    check("persist: checked_at saved",
          saved.get("persist", {}).get("checked_at") is not None)

    # restart: a fresh app restores the state from state.json
    app2 = app_mod.create_app()
    app2.testing = True
    st2 = app2.extensions["states"]
    check("restart: checked_at restored",
          st2["persist"].checked_at is not None)
    check("restart: items restored",
          len(st2["persist"].items) == 5, str(len(st2["persist"].items)))
    check("restart: reboot flag restored",
          st2["persist"].reboot_required is True)
    check("restart: items are UpdateItems",
          all(isinstance(i, UpdateItem) for i in st2["persist"].items))
    c2 = app2.test_client()
    c2.post("/login", data={"username": "admin", "password": pw})
    body = c2.get("/h/persist").get_data(as_text=True)
    check("restart: host page shows items", "libssl3" in body)
    check("restart: reboot banner", "Reboot required" in body)

    Path(tmp.name).unlink(missing_ok=True)
    Path(db.name).unlink(missing_ok=True)


def test_ha():
    print("home assistant backend:")
    import json

    import updata.backends.ha as ha_mod
    from updata.app import parse_host_form
    from updata.hosts import Host
    from updata.notify import NotifyManager

    check("vkey orders", ha_mod._vkey("2026.12.4") > ha_mod._vkey("2026.12.3"))
    check("vkey equal", ha_mod._vkey("2026.12.3") == ha_mod._vkey("2026.12.3"))
    check("vkey major", ha_mod._vkey("2027.1.0") > ha_mod._vkey("2026.12.9"))

    h22 = Host(name="x", host="1.2.3.4", type="ha")
    check("port default 8123", ha_mod.ha_port(h22) == 8123)
    hset = Host(name="x", host="1.2.3.4", type="ha", port=9582)
    check("port explicit", ha_mod.ha_port(hset) == 9582)

    # address: the conn line reflects how each host is actually reached
    check("address: apt defaults",
          Host(name="a", host="10.0.0.9").address == "root@10.0.0.9:22")
    check("address: qnap with port",
          Host(name="q", host="10.0.0.8", user="admin", type="qnap",
               port=2022).address == "admin@10.0.0.8:2022")
    check("address: ha token-only shows the API port",
          Host(name="h", host="10.0.0.7", type="ha",
               token="tok").address == "10.0.0.7:8123 · token")
    check("address: ha token + ssh user",
          Host(name="h", host="10.0.0.7", user="youruser", type="ha",
               token="tok").address == "youruser@10.0.0.7 · token")
    check("address: ha no token keeps the ssh form",
          Host(name="h", host="10.0.0.7", type="ha").address
          == "root@10.0.0.7:22")
    check("address: ha token + key shows the ssh user",
          Host(name="h", host="10.0.0.7", type="ha", token="tok",
               key_file="/k").address == "root@10.0.0.7 · token")
    check("ha_token_only: token alone has no reboot path",
          Host(name="h", host="1.2.3.4", type="ha", token="t").ha_token_only
          and Host(name="h", host="1.2.3.4", type="ha", token="t",
                   user="ops").ha_token_only
          and not Host(name="h", host="1.2.3.4", type="ha", token="t",
                       key_file="/k").ha_token_only
          and not Host(name="h", host="1.2.3.4", type="ha", token="t",
                       password="p").ha_token_only
          and not Host(name="h", host="1.2.3.4", type="ha").ha_token_only
          and not Host(name="h", host="1.2.3.4", type="apt", token="t").ha_token_only)

    tkn = "tok-123"
    host, errs = parse_host_form({
        "name": "ha-box", "host": "10.0.0.50", "type": "ha", "token": tkn})
    check("parse ha type", host is not None and host.type == "ha", str(errs))
    check("parse ha token", host is not None and host.token == tkn,
          str(getattr(host, "token", None)))
    _, errs2 = parse_host_form({"name": "x", "type": "bogus"})
    check("bogus type rejected", "type" in errs2, str(errs2))

    orig_get, orig_post = ha_mod._http_get, ha_mod._http_post

    class J:
        def __init__(self):
            self.lines = []

        def line(self, t):
            self.lines.append(t)

    from updata.backends.ha import HaBackend

    posted: list = []

    def _st(eid, state, iv, lv, last_changed=None, **attrs):
        a = {"installed_version": iv, "latest_version": lv}
        a.update(attrs)
        s = {"entity_id": eid, "state": state, "attributes": a}
        if last_changed:
            s["last_changed"] = last_changed
        return s

    # the update.* entity set: core + addon + marketplace + firmware pending,
    # with supervisor / os / garage-lights and an integration-provided
    # update entity up to date alongside them
    PENDING = [
        _st("update.home_assistant_core_update", "on", "2026.12.3", "2026.12.4",
            last_changed="2026-12-29T02:57:25.206614+00:00",
            release_url="https://www.home-assistant.io/blog/2026-12-04/"),
        _st("update.home_assistant_supervisor_update", "off",
            "2026.12.4", "2026.12.4"),
        _st("update.home_assistant_operating_system_update", "off",
            "18.4", "18.4"),
        _st("update.samba_share_update", "on", "12.11.0", "12.12.0",
            title="Samba share", release_url=None),
        _st("update.power_flow_card_plus_update", "on", "v0.6.2", "v0.6.3",
            release_url="https://github.com/pp/latest"),
        _st("update.front_door_light_firmware", "on", "2.2.0", "2.2.2",
            device_class="firmware"),
        _st("update.garage_lights_firmware", "off", "2.2.2", "2.2.2",
            device_class="firmware"),
        # integration-provided (no title, no release_url) — e.g. the Plex
        # server's update entity; up to date, so it counts but never lists
        _st("update.stitchbox_update", "off", "1.43.6", "1.43.6"),
    ]

    def fake_states(url, token=None, timeout=12):
        if "/api/states" in url:
            return json.dumps(PENDING)
        if url.rstrip("/").endswith("/api"):
            return json.dumps({"manifest": {"version": "2026.12.3"}})
        return json.dumps({})

    def fake_uptodate(url, token=None, timeout=12):
        if "/api/states" in url:
            return json.dumps([
                _st("update.home_assistant_core_update", "off",
                    "2026.12.3", "2026.12.3"),
                _st("update.home_assistant_supervisor_update", "off",
                    "2026.12.4", "2026.12.4"),
            ])
        if url.rstrip("/").endswith("/api"):
            return json.dumps({"manifest": {"version": "2026.12.3"}})
        return json.dumps({})

    def fake_down(url, token=None, timeout=12):
        raise OSError("connection refused")

    def fake_post(url, token=None, timeout=12, body=None):
        posted.append((url, body))
        return json.dumps({"result": "ok"})

    try:
        # helper: the running version still comes from /api/
        ha_mod._http_get = fake_states
        check("current version", ha_mod.ha_current_version(h22) == "2026.12.3")

        # check: the update.* entities route
        res = HaBackend(h22).check(J())
        check("states: no error", res.error is None, str(res.error))
        check("states: 4 items", len(res.items) == 4, str(len(res.items)))
        # v0.84.0: the core entity's last_changed is the boot evidence —
        # 2026-12-29T02:57:25.206614+00:00 = epoch 1798513045.206614
        check("states: core boot evidence",
              res.core_booted_at is not None
              and abs(res.core_booted_at - 1798513045.206614) < 1e-4,
              str(res.core_booted_at))
        names = [i.name for i in res.items]
        check("states: core item",
              "update.home_assistant_core_update" in names, str(names))
        check("states: addon item",
              "update.samba_share_update" in names, str(names))
        check("states: marketplace item",
              "update.power_flow_card_plus_update" in names, str(names))
        check("states: firmware item",
              "update.front_door_light_firmware" in names, str(names))
        check("states: versions carried",
              any(i.old_version == "2.2.0" and i.new_version == "2.2.2"
                  for i in res.items),
              str([(i.old_version, i.new_version) for i in res.items]))
        check("states: kinds ha", all(i.kind == "ha" for i in res.items))
        check("states: origins",
              {i.origin for i in res.items} == {"home assistant", "haos add-on",
                                                "marketplace", "device firmware"},
              str({i.origin for i in res.items}))
        # changelog links (v0.83.0): the entity's release_url rides on the
        # item — core carries one, the addon's None becomes "", the
        # marketplace one carries its GitHub url; to_dict round-trips it
        by_name = {i.name: i for i in res.items}
        check("states: core carries release_url",
              by_name["update.home_assistant_core_update"].url
              == "https://www.home-assistant.io/blog/2026-12-04/",
              by_name["update.home_assistant_core_update"].url)
        check("states: addon release_url None -> empty",
              by_name["update.samba_share_update"].url == "",
              repr(by_name["update.samba_share_update"].url))
        check("states: marketplace carries release_url",
              by_name["update.power_flow_card_plus_update"].url
              == "https://github.com/pp/latest",
              by_name["update.power_flow_card_plus_update"].url)
        check("UpdateItem url round-trip",
              UpdateItem(**by_name["update.home_assistant_core_update"]
                         .to_dict()).url
              == "https://www.home-assistant.io/blog/2026-12-04/")
        # v0.84.1: items carry their canonical category — drop detection
        # keys on it (addon/firmware drops need no restart)
        check("states: categories",
              {i.name: i.cat for i in res.items} == {
                  "update.home_assistant_core_update": "core",
                  "update.samba_share_update": "addon",
                  "update.power_flow_card_plus_update": "marketplace",
                  "update.front_door_light_firmware": "firmware"},
              str({i.name: i.cat for i in res.items}))
        check("UpdateItem cat round-trip",
              UpdateItem(**by_name["update.samba_share_update"]
                         .to_dict()).cat == "addon")
        check("states: info version", res.info.get("HA version") == "2026.12.3")
        check("states: info counts",
              res.info.get("Add-ons") == "1"
              and res.info.get("Device firmware") == "2"
              and res.info.get("Core/Supervisor/OS") == "3"
              and res.info.get("Marketplace") == "1"
              and res.info.get("Integrations") == "1",
              str(res.info))

        # categorize unit
        check("categorize core",
              ha_mod._categorize("update.home_assistant_core_update", {}) == "core")
        check("categorize firmware",
              ha_mod._categorize("x", {"device_class": "firmware"}) == "firmware")
        check("categorize addon",
              ha_mod._categorize("x", {"title": "T", "release_url": None}) == "addon")
        check("categorize marketplace",
              ha_mod._categorize("x", {"release_url": "https://x"})
              == "marketplace")
        check("categorize title+release_url -> marketplace",
              ha_mod._categorize("x", {"title": "T",
                                       "release_url": "https://x"})
              == "marketplace")
        check("categorize integration",
              ha_mod._categorize("x", {}) == "integration")

        # classify (notifications)
        findings = NotifyManager.classify(res, {"ha": True})
        check("states: classify ha", len(findings.get("ha", [])) == 4,
              str(findings))

        # up to date (nothing pending)
        ha_mod._http_get = fake_uptodate
        res3 = HaBackend(h22).check(J())
        check("states: up to date -> no items", len(res3.items) == 0,
              str(len(res3.items)))

        # totally unreachable -> error
        ha_mod._http_get = fake_down
        res4 = HaBackend(h22).check(J())
        check("unreachable -> error", res4.error is not None, str(res4.error))

        # upgrade: two phases (v0.82.0) — a mixed selection fires the
        # non-core group first, waits for it to clear, then fires core
        # alone. The flip fake answers /api/states with PENDING on the
        # first read (target resolution) and CLEARED afterwards (the wait
        # loop sees the phase-1 entities applied).
        flip = {"n": 0}
        CLEARED = []
        for s in PENDING:
            c = dict(s)
            if c["entity_id"] not in ha_mod.CORE_ENTITIES:
                a = dict(c.get("attributes") or {})
                a["installed_version"] = a.get("latest_version")
                c["attributes"] = a
                c["state"] = "off"
            CLEARED.append(c)

        def fake_flip(url, token=None, timeout=12):
            if "/api/states" in url:
                flip["n"] += 1
                return json.dumps(PENDING if flip["n"] == 1 else CLEARED)
            if url.rstrip("/").endswith("/api"):
                return json.dumps({"manifest": {"version": "2026.12.3"}})
            return json.dumps({})

        ha_mod._http_post = fake_post
        ha_mod._http_get = fake_flip
        posted.clear()
        jb = J()
        b = HaBackend(h22)
        b.wait_timeout, b.wait_interval = 0.3, 0.01
        b.upgrade(jb, ["update.home_assistant_core_update",
                       "update.samba_share_update"])
        check("two-phase: two posts", len(posted) == 2
              and all(u.endswith("/api/services/update/install")
                      for u, _ in posted), str(posted))
        check("two-phase: phase 1 is the non-core group",
              "update.samba_share_update" in posted[0][1]
              and "home_assistant_core_update" not in posted[0][1],
              str(posted))
        check("two-phase: phase 2 is core alone",
              "home_assistant_core_update" in posted[1][1]
              and "samba_share" not in posted[1][1], str(posted))
        check("two-phase: wait logged + applied",
              any(l.startswith("waiting for 1 non-core") for l in jb.lines)
              and any("non-core updates applied" in l for l in jb.lines),
              str(jb.lines))
        check("two-phase: rc 0", jb.rc == 0, str(jb.rc))

        # upgrade: core-only selection — one post, no wait
        posted.clear()
        jb_c = J()
        b2 = HaBackend(h22)
        b2.wait_timeout, b2.wait_interval = 0.3, 0.01
        flip["n"] = 0
        b2.upgrade(jb_c, ["update.home_assistant_core_update"])
        check("core-only: one post, no wait", len(posted) == 1
              and "home_assistant_core_update" in posted[0][1]
              and not any("waiting" in l for l in jb_c.lines), str(posted))

        # upgrade: marketplace-only selection — one post, no phase 2
        posted.clear()
        jb_m = J()
        b3 = HaBackend(h22)
        b3.wait_timeout, b3.wait_interval = 0.3, 0.01
        flip["n"] = 0
        b3.upgrade(jb_m, ["update.samba_share_update"])
        check("non-core-only: one post, no wait", len(posted) == 1
              and "samba_share" in posted[0][1]
              and not any("waiting" in l for l in jb_m.lines), str(posted))

        # upgrade: a straggler at the timeout proceeds anyway
        ha_mod._http_get = fake_states  # static PENDING — never clears
        posted.clear()
        jb_t = J()
        b4 = HaBackend(h22)
        b4.wait_timeout, b4.wait_interval = 0.2, 0.05
        b4.upgrade(jb_t, ["update.home_assistant_core_update",
                          "update.samba_share_update"])
        check("straggler: proceeds after timeout", len(posted) == 2
              and "home_assistant_core_update" in posted[1][1]
              and any("still pending" in l for l in jb_t.lines),
              str(jb_t.lines))

        # upgrade: all-mode (fleet upgrade) — empty names applies everything,
        # still two-phase
        ha_mod._http_get = fake_flip
        flip["n"] = 0
        posted.clear()
        jb_all = J()
        b5 = HaBackend(h22)
        b5.wait_timeout, b5.wait_interval = 0.3, 0.01
        b5.upgrade(jb_all, [])
        check("all-mode: two posts", len(posted) == 2, str(posted))
        check("all-mode: phase 1 carries the three non-core",
              all(e in posted[0][1] for e in (
                  "update.samba_share_update",
                  "update.power_flow_card_plus_update",
                  "update.front_door_light_firmware"))
              and "home_assistant_core_update" not in posted[0][1],
              str(posted))
        check("all-mode: phase 2 is core alone",
              "home_assistant_core_update" in posted[1][1], str(posted))

        # upgrade: nothing selected/matching
        posted.clear()
        jb2 = J()
        HaBackend(h22).upgrade(jb2, ["update.nope"])
        check("upgrade: no match", len(posted) == 0
              and any("no matching" in l for l in jb2.lines), str(jb2.lines))

        # upgrade: unreachable -> apply-in-HA message
        ha_mod._http_get = fake_down
        jb3 = J()
        HaBackend(h22).upgrade(jb3, ["update.home_assistant_core_update"])
        check("upgrade: unreachable", jb3.rc == 0
              and any("apply" in l for l in jb3.lines), str(jb3.lines))
    finally:
        ha_mod._http_get = orig_get
        ha_mod._http_post = orig_post


def test_qpkg_feeds():
    print("qpkg feeds:")
    import updata.qpkg_feeds as qf
    from updata.qpkg_feeds import PLEX_BUILD_FOR_ARCH

    check("arch->slug i64", PLEX_BUILD_FOR_ARCH["i64"] == "linux-x86_64")
    check("arch->slug a64", PLEX_BUILD_FOR_ARCH["a64"] == "linux-aarch64")
    check("arch->slug a31", PLEX_BUILD_FOR_ARCH["a31"] == "linux-armv7hf")
    check("arch->slug a41", PLEX_BUILD_FOR_ARCH["a41"] == "linux-armv7neon")

    calls: list = []

    def fake_fetch(url, timeout=15):
        calls.append(url)
        return PLEX_FEED_DATA

    orig = qf._fetch_json
    qf._fetch_json = fake_fetch
    qf.reset_cache()

    src = qf.plex_release("i64")
    check("plex_release version",
          src and src["version"] == "1.43.6.11212-fa660d0cd", src and src["version"])
    check("plex_release url",
          src and src["url"].endswith("-x86_64.qpkg") and "downloads.plex.tv" in src["url"],
          src and src["url"])
    check("plex_release checksum", src and len(src["checksum"]) == 40)
    check("feed fetched once", len(calls) == 1, str(calls))
    qf.plex_release("i64")
    check("feed cached", len(calls) == 1, str(calls))

    src2 = qf.plex_release("a64")
    check("a64 picks aarch64 build",
          src2 and src2["url"].endswith("-aarch64.qpkg"), src2 and src2["url"])
    check("unknown arch -> None", qf.plex_release("i86") is None)

    check("feed_source plex (internal)",
          qf.feed_source("PlexMediaServer", "Plex Media Server", "i64") is not None)
    check("feed_source plex (display)",
          qf.feed_source("Whatever", "Plex Media Server", "i64") is not None)
    check("feed_source other -> None",
          qf.feed_source("HBS3", "Hybrid Backup Sync", "i64") is None)

    # fetch failure -> graceful None
    qf.reset_cache()

    def boom(url, timeout=15):
        raise OSError("feed down")

    qf._fetch_json = boom
    check("fetch failure graceful", qf.plex_release("i64") is None)

    qf._fetch_json = orig
    qf.reset_cache()


def test_host_alerts():
    print("per-host alert thresholds:")
    import tempfile
    from pathlib import Path

    from updata.app import parse_host_form
    from updata.hosts import Host, load_hosts
    from updata.stats import StatsSampler, alert_thresholds
    from updata.store import host_to_dict

    # v0.59: the form no longer carries the threshold fields — the
    # Notifications section's per-host tab owns them. An edit keeps the
    # host's stored set; a new host inherits the global one.
    existing = Host(name="qnap", host="10.0.0.5", type="qnap",
                    alerts={"disk_pct": 95.0, "cpu_pct": 90.0,
                            "cpu_minutes": 10.0})
    host, errs = parse_host_form({"name": "qnap", "host": "10.0.0.5",
                                  "type": "qnap"}, existing=existing)
    check("alerts preserved on edit", host is not None and host.alerts == {
        "disk_pct": 95.0, "cpu_pct": 90.0, "cpu_minutes": 10.0},
        str(getattr(host, "alerts", None)) + " / " + str(errs))
    fresh, _errs_f = parse_host_form({"name": "x"})
    check("new host inherits (no alerts of its own)",
          fresh is not None and fresh.alerts == {},
          str(getattr(fresh, "alerts", None)))

    d = host_to_dict(host)
    check("alerts serialized",
          d.get("alerts") == {"disk_pct": 95.0, "cpu_pct": 90.0,
                              "cpu_minutes": 10.0}, str(d.get("alerts")))

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "hosts.yaml"
        p.write_text(
            "hosts:\n"
            "  - name: qnap\n"
            "    host: 10.0.0.5\n"
            "    type: qnap\n"
            "    alerts:\n"
            "      disk_pct: 95\n"
            "      cpu_pct: 90\n")
        loaded = load_hosts(str(p))
        check("alerts loaded from yaml",
              bool(loaded) and loaded[0].alerts == {"disk_pct": 95,
                                                    "cpu_pct": 90},
              str(getattr(loaded[0], "alerts", None) if loaded else None))

    g = {"disk_pct": 90, "cpu_pct": 85, "cpu_minutes": 5, "mem_pct": 90}
    merged = alert_thresholds(host, g)
    check("merge: override wins",
          merged["disk_pct"] == 95.0 and merged["cpu_pct"] == 90.0,
          str(merged))
    check("merge: fallthrough",
          merged["mem_pct"] == 90 and merged["cpu_minutes"] == 10.0,
          str(merged))
    plain = Host(name="x", host="1.2.3.4")
    check("merge: no overrides", alert_thresholds(plain, g) == g)

    # the override actually changes a violation
    s = StatsSampler(lambda h: None, interval=60)
    snap = {"disks": [{"mount": "/", "used_pct": 92.0, "size_h": "10G"}],
            "mem_used_pct": 50.0}
    v_global = s.violations("qnap", snap, g)
    v_host = s.violations("qnap", snap, alert_thresholds(host, g))
    check("violation: global fires",
          any(x.startswith("disk") for x in v_global), str(v_global))
    check("violation: override suppresses",
          not any(x.startswith("disk") for x in v_host), str(v_host))


def test_agh():
    print("agh backend:")
    import json as _json
    import os
    import tempfile

    import updata.app as app_mod
    import updata.backends.agh as agh_mod
    from updata.backends.agh import ITEM_NAME, AghBackend, _vkey
    from updata.hosts import agh_port

    # port + address + version key
    check("agh_port: default 80",
          agh_port(Host(name="x", host="10.9.8.7")) == 80)
    check("agh_port: explicit",
          agh_port(Host(name="x", host="10.9.8.7", port=8080)) == 8080)
    ah = Host(name="agh-box", host="10.9.8.7", port=80, type="agh",
              user="updata", password="agh-pw")
    check("agh address", ah.address == "10.9.8.7:80 · API", ah.address)
    check("vkey", _vkey("v1.0.3") > _vkey("v1.0.2")
          and _vkey("v1.0.2") == _vkey("1.0.2"))

    # registry + form
    check("registry picks agh", get_backend(ah).type_name == "agh")
    host, errs = app_mod.parse_host_form(
        {"name": "agh-box", "host": "10.9.8.7", "port": "80",
         "type": "agh", "user": "updata", "password": "agh-pw"})
    check("parse agh type", host is not None and host.type == "agh",
          str(errs))

    class J:
        def __init__(self):
            self.lines = []
            self.rc = None

        def line(self, t):
            self.lines.append(t)

    STATE = {"version": "v1.0.2"}
    posted = []

    def fake_get(url, auth=None, timeout=12):
        assert "/control/status" in url, url
        assert auth == ("updata", "agh-pw"), auth
        return _json.dumps(STATE)

    def fake_post(url, auth=None, timeout=12, body=None):
        posted.append((url, body))
        if url.endswith("/version.json"):
            return _json.dumps({"new_version": "v1.0.3",
                                "can_autoupdate": True,
                                "announcement_url": "https://example.test/n"})
        if url.endswith("/update"):
            STATE["version"] = "v1.0.3"  # the upgrade lands
            return "{}"
        return "{}"

    orig_get, orig_post = agh_mod._http_get, agh_mod._http_post
    b = AghBackend(ah)
    try:
        agh_mod._http_get = fake_get
        agh_mod._http_post = fake_post
        # check: v1.0.2 installed, v1.0.3 available
        j = J()
        res = b.check(j)
        check("agh check: no error", res.error is None, str(res.error))
        check("agh check: 1 item", len(res.items) == 1, str(len(res.items)))
        it = res.items[0]
        check("agh check: item shape",
              it.name == ITEM_NAME and it.old_version == "v1.0.2"
              and it.new_version == "v1.0.3" and it.kind == "agh", str(it))
        check("agh check: version info",
              res.info.get("AGH version") == "v1.0.2", str(res.info))
        # upgrade: POST /update, poll until the version moves
        STATE["version"] = "v1.0.2"
        posted.clear()
        j2 = J()
        b.upgrade(j2, [ITEM_NAME])
        check("agh upgrade: rc 0", j2.rc == 0, str(j2.rc))
        check("agh upgrade: update posted",
              any(u.endswith("/update") for u, _ in posted), str(posted))
        check("agh upgrade: version landed", STATE["version"] == "v1.0.3")
        # verify: item gone from the refreshed listing
        ok, detail = b.verify(J(), [ITEM_NAME], [])
        check("agh verify: ok", ok and "v1.0.3" in detail, detail)
        ok2, detail2 = b.verify(
            J(), [ITEM_NAME],
            [UpdateItem(name=ITEM_NAME, old_version="v1.0.2",
                        new_version="v1.0.3", origin="AdGuard Home")])
        check("agh verify: straggler", not ok2 and "pending" in detail2,
              detail2)
        # up to date
        j3 = J()
        res3 = b.check(j3)
        check("agh check: up to date", len(res3.items) == 0,
              str([i.name for i in res3.items]))
        # all-mode upgrade with nothing pending -> no POST /update
        posted.clear()
        j4 = J()
        b.upgrade(j4, [])
        check("agh all-mode: skipped when current",
              j4.rc == 0
              and not any(u.endswith("/update") for u, _ in posted),
              str(posted))
        # selection without the item -> nothing to apply
        j5 = J()
        b.upgrade(j5, ["something-else"])
        check("agh upgrade: foreign selection", j5.rc == 0
              and any("no matching" in l for l in j5.lines), str(j5.lines))
        # disabled version check
        agh_mod._http_post = lambda url, auth=None, timeout=12, body=None: (
            _json.dumps({"disabled": True})
            if url.endswith("/version.json") else "{}")
        j6 = J()
        res6 = b.check(j6)
        check("agh check: disabled", len(res6.items) == 0
              and res6.error is None, str(res6.info))

        # unreachable
        def down(url, auth=None, timeout=12):
            raise OSError("connection refused")

        agh_mod._http_get = down
        j7 = J()
        res7 = b.check(j7)
        check("agh check: unreachable -> error", res7.error is not None,
              str(res7))
    finally:
        agh_mod._http_get, agh_mod._http_post = orig_get, orig_post

    # -- app level: card renders, reboot route refuses, stats skip --------
    hosts_tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    hosts_tmp.write(
        "hosts:\n"
        "  - name: agh-box\n"
        "    host: 10.9.8.7\n"
        "    port: 80\n"
        "    type: agh\n"
        "    user: updata\n"
        "    password: agh-pw\n")
    hosts_tmp.close()
    os.environ["UPDATA_HOSTS"] = hosts_tmp.name
    os.environ["UPDATA_DB"] = tempfile.mkdtemp() + "/h.db"
    os.environ["UPDATA_KEYS"] = tempfile.mkdtemp()
    os.environ["UPDATA_DATA"] = tempfile.mkdtemp()
    os.environ["UPDATA_PASSWORD"] = "agh-smoke-pass"
    app3 = app_mod.create_app()
    app3.testing = True
    c = app3.test_client()
    c.post("/login", data={"username": "admin", "password": "agh-smoke-pass"})
    r = c.get("/")
    body = r.get_data(as_text=True)
    check("agh card renders", r.status_code == 200 and "agh-box" in body
          and "10.9.8.7:80 · API" in body, body[:200])
    hbox = c.get("/h/agh-box").get_data(as_text=True)
    check("agh host page: reboot disabled with its reason",
          'id="btn-reboot" disabled' in hbox
          and "the update restarts AGH itself" in hbox)
    r = c.post("/h/agh-box/reboot")
    check("agh reboot route refuses", r.status_code == 400, str(r.status_code))
    check("host form offers agh",
          'value="agh"' in c.get("/hosts/new").get_data(as_text=True))
    # stats cycle: API-monitored — no SSH sampling at all
    ssh_calls = []

    class NoSSH:
        def __init__(self, h):
            ssh_calls.append(h.name)

    orig_sshhost = ssh_mod.SSHHost
    ssh_mod.SSHHost = NoSSH
    try:
        app3.extensions["stats_cycle"]()
    finally:
        ssh_mod.SSHHost = orig_sshhost
    check("agh stats cycle skips SSH", "agh-box" not in ssh_calls,
          str(ssh_calls))
    Path(hosts_tmp.name).unlink()


def test_core_restart():
    print("core restart + restart-pending detection:")
    import json
    import os
    import tempfile
    import time
    import types
    from pathlib import Path

    import updata.app as app_mod
    import updata.backends.ha as ha_mod
    from updata.backends import CheckResult, UpdateItem
    from updata.backends.ha import HaBackend

    pw = "smoke-test-pass"
    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    tmp.write(
        "hosts:\n"
        "  - name: ha-box\n"
        "    host: 10.0.0.50\n"
        "    type: ha\n"
        "    token: tok\n"
        "  - name: apt-box\n"
        "    host: 10.0.0.51\n"
    )
    tmp.close()
    db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db.close()
    os.unlink(db.name)
    datadir = tempfile.mkdtemp()
    os.environ["UPDATA_HOSTS"] = tmp.name
    os.environ["UPDATA_DB"] = db.name
    os.environ["UPDATA_DATA"] = datadir
    os.environ["UPDATA_PASSWORD"] = pw

    app = app_mod.create_app()
    app.testing = True
    app.extensions["selfupdate_state"]["behind"] = True
    c = app.test_client()
    c.post("/login", data={"username": "admin", "password": pw})

    states = app.extensions["states"]
    store = app.extensions["store"]
    sr = app.extensions["store_result"]
    ha_host = store.get("ha-box")
    apt_host = store.get("apt-box")

    class J:
        def __init__(self):
            self.lines = []
            self.rc = None
            self.reboot_required = False
            self.verified = None

        def line(self, t):
            self.lines.append(t)

    def item(name):
        return UpdateItem(name=name, old_version="1", new_version="2",
                          origin="integration", kind="ha", updatable=True)

    # -- drop detection (store_result) ------------------------------------
    # an item the last check listed updatable that is now gone was applied
    # between checks -> a core restart is pending
    states["ha-box"].items = [item("update.foo")]
    states["ha-box"].restart_pending = False
    states["ha-box"].restart_kind = "host"
    sr(J(), ha_host, CheckResult(items=[]))
    check("drop: applied item -> core restart pending",
          states["ha-box"].restart_pending is True
          and states["ha-box"].restart_kind == "core",
          str((states["ha-box"].restart_pending,
               states["ha-box"].restart_kind)))

    # the OS update is the host-reboot case
    states["ha-box"].items = [
        item("update.home_assistant_operating_system_update")]
    states["ha-box"].restart_pending = False
    states["ha-box"].restart_kind = "host"
    sr(J(), ha_host, CheckResult(items=[]))
    check("drop: OS update -> host reboot",
          states["ha-box"].restart_pending is True
          and states["ha-box"].restart_kind == "host",
          str(states["ha-box"].restart_kind))

    # still listed -> nothing applied -> no flag
    states["ha-box"].items = [item("update.foo")]
    states["ha-box"].restart_pending = False
    states["ha-box"].restart_kind = "host"
    sr(J(), ha_host, CheckResult(items=[item("update.foo")]))
    check("drop: still listed -> no flag",
          states["ha-box"].restart_pending is False,
          str(states["ha-box"].restart_pending))

    # an apt host with the same drop -> ha only, no flag
    states["apt-box"].items = [item("update.foo")]
    states["apt-box"].restart_pending = False
    sr(J(), apt_host, CheckResult(items=[]))
    check("drop: apt host skipped",
          states["apt-box"].restart_pending is False,
          str(states["apt-box"].restart_pending))

    # -- v0.84.0: a check clears a stale core-restart flag ---------------
    # the core entity is recreated when Core boots; a boot newer than the
    # flag's raise time proves the restart happened outside updata
    states["ha-box"].items = []
    states["ha-box"].restart_pending = True
    states["ha-box"].restart_kind = "core"
    states["ha-box"].restart_flagged_at = 1000.0
    sr(J(), ha_host, CheckResult(items=[], core_booted_at=2000.0))
    check("flag: core booted after raise -> cleared",
          states["ha-box"].restart_pending is False,
          str(states["ha-box"].restart_pending))

    # boot older than the raise -> the restart is still owed
    states["ha-box"].restart_pending = True
    states["ha-box"].restart_kind = "core"
    states["ha-box"].restart_flagged_at = 3000.0
    sr(J(), ha_host, CheckResult(items=[], core_booted_at=2000.0))
    check("flag: boot before raise -> stays",
          states["ha-box"].restart_pending is True,
          str(states["ha-box"].restart_pending))

    # legacy flag (raised before tracking existed) -> cleared when the
    # boot time is readable
    states["ha-box"].restart_pending = True
    states["ha-box"].restart_kind = "core"
    states["ha-box"].restart_flagged_at = None
    sr(J(), ha_host, CheckResult(items=[], core_booted_at=2000.0))
    check("flag: legacy flag -> cleared by check",
          states["ha-box"].restart_pending is False,
          str(states["ha-box"].restart_pending))

    # legacy flag, no boot evidence -> stays (the dismiss button's job)
    states["ha-box"].restart_pending = True
    states["ha-box"].restart_kind = "core"
    states["ha-box"].restart_flagged_at = None
    sr(J(), ha_host, CheckResult(items=[]))
    check("flag: legacy, no evidence -> stays",
          states["ha-box"].restart_pending is True,
          str(states["ha-box"].restart_pending))

    # host-kind flag -> the reboot job / dismiss button own it
    states["ha-box"].restart_pending = True
    states["ha-box"].restart_kind = "host"
    states["ha-box"].restart_flagged_at = 1000.0
    sr(J(), ha_host, CheckResult(items=[], core_booted_at=2000.0))
    check("flag: host kind -> check leaves it",
          states["ha-box"].restart_pending is True,
          str(states["ha-box"].restart_pending))

    # drop detection stamps the raise time with the previous check
    states["ha-box"].items = [item("update.foo")]
    states["ha-box"].restart_pending = False
    states["ha-box"].restart_kind = "host"
    states["ha-box"].restart_flagged_at = None
    states["ha-box"].checked_at = 500.0
    sr(J(), ha_host, CheckResult(items=[]))
    check("flag: drop stamps raise time",
          states["ha-box"].restart_flagged_at == 500.0,
          str(states["ha-box"].restart_flagged_at))

    # -- v0.84.1: only restart-worthy drops raise the flag ---------------
    # an add-on update lands in its own container (the Supervisor restarts
    # it on install); device firmware lands on the device — Core never
    # loads either, so neither drop may leave "core restart required" stuck
    def item2(name, cat):
        return UpdateItem(name=name, old_version="1", new_version="2",
                          origin="integration", kind="ha", updatable=True,
                          cat=cat)

    states["ha-box"].items = [item2("update.esphome_device_builder_update",
                                    "addon")]
    states["ha-box"].restart_pending = False
    states["ha-box"].restart_kind = "host"
    states["ha-box"].restart_flagged_at = None
    j = J()
    sr(j, ha_host, CheckResult(items=[]))
    check("drop: addon -> no flag",
          states["ha-box"].restart_pending is False,
          str(states["ha-box"].restart_pending))
    check("drop: addon -> logged as no restart needed",
          any("no restart needed" in l for l in j.lines), str(j.lines))

    states["ha-box"].items = [item2("update.front_door_light_firmware",
                                    "firmware")]
    states["ha-box"].restart_pending = False
    sr(J(), ha_host, CheckResult(items=[]))
    check("drop: firmware -> no flag",
          states["ha-box"].restart_pending is False,
          str(states["ha-box"].restart_pending))

    # marketplace + integration drops still raise — code Core loads at boot
    states["ha-box"].items = [item2("update.power_flow_card_plus_update",
                                    "marketplace")]
    states["ha-box"].restart_pending = False
    states["ha-box"].restart_kind = "host"
    sr(J(), ha_host, CheckResult(items=[]))
    check("drop: marketplace -> core restart pending",
          states["ha-box"].restart_pending is True
          and states["ha-box"].restart_kind == "core",
          str(states["ha-box"].restart_kind))

    # legacy item (no cat — listed before the field existed): a missed
    # restart is worse than a dismissable chip, so it still flags
    states["ha-box"].items = [item("update.foo")]
    states["ha-box"].restart_pending = False
    sr(J(), ha_host, CheckResult(items=[]))
    check("drop: legacy item (no cat) -> still flags",
          states["ha-box"].restart_pending is True,
          str(states["ha-box"].restart_pending))

    # mixed drop: the core drop raises even with an addon drop alongside
    states["ha-box"].items = [
        item2("update.esphome_device_builder_update", "addon"),
        item2("update.home_assistant_core_update", "core")]
    states["ha-box"].restart_pending = False
    states["ha-box"].restart_kind = "host"
    sr(J(), ha_host, CheckResult(items=[]))
    check("drop: addon + core -> flags core",
          states["ha-box"].restart_pending is True
          and states["ha-box"].restart_kind == "core",
          str(states["ha-box"].restart_kind))

    # -- core_restart backend method -------------------------------------
    orig_get, orig_post = ha_mod._http_get, ha_mod._http_post
    orig_time = ha_mod.time
    posted: list = []

    def fake_post(url, token=None, timeout=12, body=None):
        posted.append(url)
        return json.dumps({"result": "ok"})

    try:
        ha_mod.time = types.SimpleNamespace(sleep=lambda s: None)
        # success: POST ok, the API goes down once then comes back
        calls = {"n": 0}

        def fake_get(url, token=None, timeout=12):
            calls["n"] += 1
            if calls["n"] == 1:
                raise OSError("down")
            return json.dumps({})

        ha_mod._http_get = fake_get
        ha_mod._http_post = fake_post
        ok, detail = HaBackend(ha_host).core_restart(J())
        check("core_restart: verified", ok is True, detail)
        check("core_restart: posted the service call",
              any(u.endswith("/api/services/homeassistant/restart")
                  for u in posted), str(posted))

        # request fails -> not verified
        def bad_post(url, token=None, timeout=12, body=None):
            raise OSError("refused")

        ha_mod._http_post = bad_post
        ok, detail = HaBackend(ha_host).core_restart(J())
        check("core_restart: request failure", ok is False
              and "restart request failed" in detail, detail)

        # never goes down -> not verified
        ha_mod._http_post = fake_post
        ha_mod._http_get = lambda url, token=None, timeout=12: json.dumps({})
        ok, detail = HaBackend(ha_host).core_restart(J())
        check("core_restart: never cycled down", ok is False
              and "never went down" in detail, detail)
    finally:
        ha_mod._http_get = orig_get
        ha_mod._http_post = orig_post
        ha_mod.time = orig_time

    # -- host page rendering ----------------------------------------------
    states["ha-box"].restart_pending = True
    states["ha-box"].restart_kind = "core"
    hbody = c.get("/h/ha-box").get_data(as_text=True)
    check("host page: core restart chip", "core restart required" in hbody)
    check("host page: banner offers both paths",
          "Core restart required" in hbody
          and 'id="btn-core-restart-banner"' in hbody
          and 'id="btn-reboot-banner"' in hbody)
    check("host page: toolbar Restart core on ha hosts",
          'id="btn-core-restart"' in hbody)
    abody = c.get("/h/apt-box").get_data(as_text=True)
    check("host page: no Restart core on apt hosts",
          'id="btn-core-restart"' not in abody)

    # -- dashboard card flag ----------------------------------------------
    body = c.get("/").get_data(as_text=True)
    seg = body.split('data-host="ha-box"')[0][-300:]
    check("dashboard: card flagged for restart", "reboot-flagged" in seg,
          seg[-120:])

    # -- route + the job clears the flag ----------------------------------
    states["ha-box"].restart_pending = True
    states["ha-box"].restart_kind = "core"
    ha_mod.time = types.SimpleNamespace(sleep=lambda s: None)
    calls = {"n": 0}

    def fake_get2(url, token=None, timeout=12):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("down")
        return json.dumps({})

    ha_mod._http_get = fake_get2
    ha_mod._http_post = fake_post
    r = c.post("/h/ha-box/core-restart")
    check("core-restart route: ha host submits", r.status_code == 200,
          str(r.status_code))
    jid = r.get_json()["job"]["id"]
    jr = {}
    for _ in range(200):
        jr = c.get(f"/api/jobs/{jid}").get_json()["job"]
        if jr.get("finished") is not None:
            break
        time.sleep(0.05)
    check("core-restart job: verified", jr.get("verified") is True,
          str(jr.get("verified")))
    check("core-restart job: cleared the flag",
          states["ha-box"].restart_pending is False,
          str(states["ha-box"].restart_pending))
    ha_mod._http_get = orig_get
    ha_mod._http_post = orig_post
    ha_mod.time = orig_time

    r = c.post("/h/apt-box/core-restart")
    check("core-restart route: apt host refused", r.status_code == 400,
          str(r.status_code))

    # -- fleet reboot is kind-aware ---------------------------------------
    # the fleet "Reboot flagged" button uses the same split as the auto
    # chain: a core-flagged HA host gets core_restart (the light path,
    # token-friendly), a reboot-required apt host still gets the SSH reboot
    states["ha-box"].restart_pending = True
    states["ha-box"].restart_kind = "core"
    states["apt-box"].restart_pending = False
    states["apt-box"].reboot_required = True
    ha_mod.time = types.SimpleNamespace(sleep=lambda s: None)
    ha_mod._http_get = fake_get2
    ha_mod._http_post = fake_post
    r = c.post("/api/fleet/reboot")
    fj = {j.get("host"): j.get("kind") for j in r.get_json().get("jobs", [])}
    check("fleet reboot: core-flagged HA host -> core_restart",
          fj.get("ha-box") == "core_restart", str(fj))
    check("fleet reboot: reboot-required apt host -> reboot",
          fj.get("apt-box") == "reboot", str(fj))
    ha_mod.time = orig_time
    ha_mod._http_get = orig_get
    ha_mod._http_post = orig_post
    states["apt-box"].reboot_required = False

    # -- state round-trip: the flag survives a save ------------------------
    states["ha-box"].items = []
    states["ha-box"].restart_pending = True
    # -- the dismiss route: clear a stale flag -----------------------------
    states["ha-box"].restart_pending = True
    states["ha-box"].restart_kind = "core"
    r = c.post("/h/ha-box/restart-cleared")
    check("restart-cleared: ok",
          r.status_code == 200 and r.get_json().get("ok") is True,
          str(r.status_code))
    check("restart-cleared: flag cleared",
          states["ha-box"].restart_pending is False
          and states["ha-box"].restart_kind == "host",
          str((states["ha-box"].restart_pending,
               states["ha-box"].restart_kind)))
    r = c.post("/h/apt-box/restart-cleared")
    check("restart-cleared: apt host refused", r.status_code == 400,
          str(r.status_code))
    r = c.post("/h/ha-box/restart-cleared")
    check("restart-cleared: nothing pending -> 409", r.status_code == 409,
          str(r.status_code))
    states["ha-box"].restart_pending = True
    states["ha-box"].restart_kind = "core"
    hbody2 = c.get("/h/ha-box").get_data(as_text=True)
    check("host page: dismiss button on the core banner",
          'id="btn-restart-cleared"' in hbody2
          and "Restarted — clear" in hbody2)

    # -- changelog link (v0.83.0): an item carrying a url renders one,
    # an item without one renders none --
    states["ha-box"].items = [
        UpdateItem(name="update.home_assistant_core_update",
                   old_version="2026.12.3", new_version="2026.12.4",
                   origin="home assistant", kind="ha",
                   url="https://www.home-assistant.io/blog/2026-12-04/"),
        UpdateItem(name="update.samba_share_update", old_version="12.11.0",
                   new_version="12.12.0", origin="marketplace", kind="ha"),
    ]
    hbody3 = c.get("/h/ha-box").get_data(as_text=True)
    check("host page: changelog link on the url item",
          'href="https://www.home-assistant.io/blog/2026-12-04/"' in hbody3
          and hbody3.count("changelog") == 1,
          str(hbody3.count("changelog")))
    states["ha-box"].items = []

    states["ha-box"].restart_kind = "core"
    sr(J(), ha_host, CheckResult(items=[]))  # persists
    saved = json.loads((Path(datadir) / "state.json").read_text())
    check("state round-trip: restart flag saved",
          saved["ha-box"]["restart_pending"] is True
          and saved["ha-box"]["restart_kind"] == "core",
          str(saved.get("ha-box", {}).get("restart_pending")))

    Path(tmp.name).unlink()


def test_auto_restart():
    print("auto-restart chain:")
    import json
    import os
    import tempfile
    import time
    import types
    from pathlib import Path

    import updata.app as app_mod
    import updata.backends.ha as ha_mod
    from updata.jobs import Job

    pw = "smoke-test-pass"
    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    tmp.write(
        "hosts:\n"
        "  - name: ha-auto\n"
        "    host: 10.0.0.60\n"
        "    type: ha\n"
        "    token: tok\n"
        "    auto_update: true\n"
        "    auto_reboot: true\n"
        "  - name: apt-auto\n"
        "    host: 10.0.0.61\n"
        "    auto_update: true\n"
        "    auto_reboot: true\n"
        "  - name: ha-manual\n"
        "    host: 10.0.0.62\n"
        "    type: ha\n"
        "    token: tok\n"
        "    auto_update: true\n"
    )
    tmp.close()
    db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db.close()
    os.unlink(db.name)
    datadir = tempfile.mkdtemp()
    os.environ["UPDATA_HOSTS"] = tmp.name
    os.environ["UPDATA_DB"] = db.name
    os.environ["UPDATA_DATA"] = datadir
    os.environ["UPDATA_PASSWORD"] = pw

    app = app_mod.create_app()
    app.testing = True
    app.extensions["selfupdate_state"]["behind"] = True
    c = app.test_client()
    c.post("/login", data={"username": "admin", "password": pw})

    arc = app.extensions["auto_restart_chain"]
    states = app.extensions["states"]
    store = app.extensions["store"]
    ha_auto = store.get("ha-auto")
    apt_auto = store.get("apt-auto")
    ha_manual = store.get("ha-manual")

    # fakes: record the core_restart POST, cycle /api/ down once then up,
    # and stub ha's poll sleeps so a chained job finishes fast
    orig_get, orig_post = ha_mod._http_get, ha_mod._http_post
    orig_time = ha_mod.time
    posted: list = []

    def fake_post(url, token=None, timeout=12, body=None):
        posted.append(url)
        return json.dumps({"result": "ok"})

    calls = {"n": 0}

    def fake_get(url, token=None, timeout=12):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("down")
        return json.dumps({})

    ha_mod._http_get = fake_get
    ha_mod._http_post = fake_post
    ha_mod.time = types.SimpleNamespace(sleep=lambda s: None)

    try:
        # -- the helper's decision, read off the job it logs on -----------
        # a pending core restart chains a core restart, and the chained
        # job really runs: the service call lands on the wire
        states["ha-auto"].restart_pending = True
        states["ha-auto"].restart_kind = "core"
        j = Job("t-core", "ha-auto", "upgrade", host_obj=ha_auto)
        arc(j)
        logs = [l["text"] for l in j.log]
        check("helper: core pending -> core restart",
              any("core restart pending" in t for t in logs), str(logs))
        for _ in range(200):
            if any(u.endswith("/api/services/homeassistant/restart")
                   for u in posted):
                break
            time.sleep(0.05)
        check("helper: the chained core restart ran",
              any(u.endswith("/api/services/homeassistant/restart")
                  for u in posted), str(posted))

        # a pending host reboot chains a host reboot
        states["ha-auto"].restart_pending = True
        states["ha-auto"].restart_kind = "host"
        j2 = Job("t-host", "ha-auto", "upgrade", host_obj=ha_auto)
        arc(j2)
        logs2 = [l["text"] for l in j2.log]
        check("helper: host pending -> host reboot",
              any("host reboot required" in t for t in logs2), str(logs2))

        # apt carries the kernel flag on job.reboot_required instead
        j3 = Job("t-apt", "apt-auto", "upgrade", host_obj=apt_auto)
        j3.reboot_required = True
        arc(j3)
        logs3 = [l["text"] for l in j3.log]
        check("helper: apt kernel flag -> host reboot",
              any("host reboot required" in t for t in logs3), str(logs3))

        # no opt-in -> nothing chained
        states["ha-manual"].restart_pending = True
        states["ha-manual"].restart_kind = "core"
        j4 = Job("t-manual", "ha-manual", "upgrade", host_obj=ha_manual)
        arc(j4)
        logs4 = [l["text"] for l in j4.log]
        check("helper: no auto_reboot -> nothing chained",
              not any("auto-restart" in t for t in logs4), str(logs4))

        # the guard: a second call on the same job doesn't double-chain
        states["ha-auto"].restart_pending = True
        states["ha-auto"].restart_kind = "core"
        j5 = Job("t-guard", "ha-auto", "upgrade", host_obj=ha_auto)
        arc(j5)
        arc(j5)
        n = sum(1 for l in j5.log if "auto-restart" in l["text"])
        check("helper: second call doesn't double-chain", n == 1, str(n))
    finally:
        ha_mod._http_get = orig_get
        ha_mod._http_post = orig_post
        ha_mod.time = orig_time

    Path(tmp.name).unlink()


test_parser()
test_cmds()
test_qnap_backend()
test_pve()
test_sudo_tagging()
test_docker_sock_guard()
test_history()
test_keys()
test_verify()
test_auth()
test_notify()
test_settings()
test_stats()
test_qnap_storage_filter()
test_idle_interval()
test_sessions()
def test_multi_backend():
    """Host with a second backend: parse, load, views, item tagging."""
    from updata.app import parse_host_form
    from updata.hosts import load_hosts
    from updata.backends import UpdateItem, get_backends
    from updata.store import host_to_dict
    import tempfile, os

    h, errs = parse_host_form({
        "name": "AdGuard-LXC", "host": "10.0.0.248", "type": "agh",
        "user": "shiznat", "backend2_type": "apt",
        "backend2_user": "root", "backend2_key_file": "~/.ssh/id_ed25519",
    })
    check("multi-backend: parse ok", not errs and h is not None, str(errs))
    check("multi-backend: two specs", h is not None and len(h.backends) == 2)
    if h is not None and len(h.backends) == 2:
        check("multi-backend: primary agh", h.backends[0]["type"] == "agh")
        check("multi-backend: second apt root key",
              h.backends[1]["type"] == "apt"
              and h.backends[1]["user"] == "root"
              and h.backends[1]["key_file"] == "~/.ssh/id_ed25519")
        views = [h.view_for(s) for s in h.backend_specs()]
        check("multi-backend: views carry own creds",
              views[0].type == "agh" and views[0].user == "shiznat"
              and views[1].type == "apt" and views[1].user == "root"
              and views[1].port == 22)
        bs = get_backends(h)
        check("multi-backend: get_backends order",
              [b.type_name for b in bs] == ["agh", "apt"],
              str([b.type_name for b in bs]))
        d = host_to_dict(h)
        check("multi-backend: serialized",
              len(d.get("backends") or []) == 2)
    h1, _ = parse_host_form({"name": "plain", "host": "10.0.0.1",
                             "type": "apt"})
    check("multi-backend: single stays single",
          h1 is not None and not h1.backends
          and len(get_backends(h1)) == 1)
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
        f.write("hosts:\n  - name: AdGuard-LXC\n    host: 10.0.0.248\n"
                "    port: 80\n    user: shiznat\n    type: agh\n"
                "    password: webpw\n    backends:\n"
                "      - type: agh\n        user: shiznat\n"
                "      - type: apt\n        user: root\n"
                "        key_file: ~/.ssh/id_ed25519\n")
        path = f.name
    try:
        loaded = load_hosts(path)
        lh = loaded[0] if loaded else None
        check("multi-backend: yaml load",
              lh is not None and lh.type == "agh" and len(lh.backends) == 2
              and lh.backends[1]["type"] == "apt")
        # the primary spec inherits the top-level port + password;
        # the apt spec (different type) defaults to SSH port 22
        check("multi-backend: primary inherits top-level",
              lh is not None and lh.port == 80 and lh.password == "webpw"
              and lh.backends[0]["port"] == 80
              and lh.backends[0]["password"] == "webpw"
              and lh.backends[1]["port"] == 22
              and lh.backends[1]["password"] is None)
    finally:
        os.unlink(path)
    i = UpdateItem(name="x", old_version="1", new_version="2", origin="o",
                   backend="apt")
    check("multi-backend: item backend tag",
          UpdateItem(**i.to_dict()).backend == "apt")



def test_reboot_kind():
    print("reboot-kind decisions (v0.95.1):")
    import os
    import tempfile

    import updata.app as app_mod
    from updata.backends import OS_ENTITY_ID, CheckResult, UpdateItem
    from updata.jobs import Job

    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    tmp.write(
        "hosts:\n"
        "  - name: ha-kind\n"
        "    host: 10.0.0.70\n"
        "    type: ha\n"
        "    token: tok\n"
        "    auto_reboot: true\n"
    )
    tmp.close()
    db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db.close()
    os.unlink(db.name)
    datadir = tempfile.mkdtemp()
    os.environ["UPDATA_HOSTS"] = tmp.name
    os.environ["UPDATA_DB"] = db.name
    os.environ["UPDATA_DATA"] = datadir
    os.environ["UPDATA_PASSWORD"] = "smoke-test-pass"

    app = app_mod.create_app()
    store_result = app.extensions["store_result"]
    states = app.extensions["states"]
    store = app.extensions["store"]
    host = store.get("ha-kind")
    st = states["ha-kind"]

    OS = OS_ENTITY_ID
    CORE = "update.home_assistant_core_update"

    def os_item(ver):
        return UpdateItem(name=OS, old_version=ver, new_version="19.0",
                          origin="home assistant", kind="ha", cat="core")

    def core_item(ver):
        return UpdateItem(name=CORE, old_version=ver,
                          new_version="2026.12.5",
                          origin="home assistant", kind="ha", cat="core")

    def j():
        return Job("t-kind", "ha-kind", "check", host_obj=host)

    # 1. the OS entity flickers out of the listing without a version
    #    change (transient off state) — no restart flagged
    st.items = [os_item("18.4")]
    st.restart_pending = False
    store_result(j(), host, CheckResult(items=[], os_installed="18.4"))
    check("flicker: no flag without a version change",
          not st.restart_pending, str(st.restart_pending))

    # 2. the OS update applied (installed version moved) — host flag
    st.items = [os_item("18.4")]
    st.restart_pending = False
    st.restart_flagged_at = None
    store_result(j(), host, CheckResult(items=[], os_installed="19.0"))
    check("applied OS: host flag",
          st.restart_pending and st.restart_kind == "host",
          f"{st.restart_pending}/{st.restart_kind}")

    # 3. the OS entity vanished entirely (version unknown) — the old
    #    conservative behaviour: still a host flag
    st.items = [os_item("18.4")]
    st.restart_pending = False
    st.restart_flagged_at = None
    store_result(j(), host, CheckResult(items=[], os_installed=None))
    check("unknown OS version: conservative host flag",
          st.restart_pending and st.restart_kind == "host",
          f"{st.restart_pending}/{st.restart_kind}")

    # 4. a stuck host flag plus a core-only drop, with Core booted after
    #    the flag was raised (the host rebooted outside updata) — the
    #    flag downgrades to core, and the boot evidence then clears it:
    #    the external reboot already loaded everything applied
    st.restart_pending = True
    st.restart_kind = "host"
    st.restart_flagged_at = 1000.0
    st.items = [core_item("2026.12.4")]
    j4 = j()
    store_result(j4, host,
                 CheckResult(items=[], core_booted_at=2000.0,
                             os_installed="19.0"))
    check("stuck host flag: downgraded then cleared by boot evidence",
          not st.restart_pending,
          f"{st.restart_pending}/{st.restart_kind}")
    check("downgrade logged before the clear",
          any("downgraded to core" in l["text"] for l in j4.log),
          str([l["text"] for l in j4.log]))

    # 5. no downgrade while the reboot is still genuinely pending (Core
    #    booted before the flag was raised)
    st.restart_pending = True
    st.restart_kind = "host"
    st.restart_flagged_at = 2000.0
    st.items = [core_item("2026.12.4")]
    store_result(j(), host,
                 CheckResult(items=[], core_booted_at=1000.0,
                             os_installed="19.0"))
    check("no downgrade: reboot still pending",
          st.restart_pending and st.restart_kind == "host",
          f"{st.restart_pending}/{st.restart_kind}")

    # 6. the auto chain marks its reboot job auto, so history records
    #    the real trigger instead of always "manual"
    states["ha-kind"].restart_pending = True
    states["ha-kind"].restart_kind = "host"
    arc = app.extensions["auto_restart_chain"]
    j2 = Job("t-auto", "ha-kind", "upgrade", host_obj=host)
    arc(j2)
    rj = [x for x in app.extensions["jobs"].jobs.values()
          if x.host == "ha-kind" and x.kind == "reboot"]
    check("auto chain marks the reboot job", bool(rj) and rj[0].auto,
          str([(x.id, x.kind, x.auto)
               for x in app.extensions["jobs"].jobs.values()]))

    os.unlink(tmp.name)


def test_multi_backend_reboot():
    """v0.95.2: a multi-backend host reboots over its SSH-capable spec —
    a primary-agh host's top-level creds are the web ones, useless for
    SSH, so the reboot job must pick the apt spec's credentials."""
    import os
    import tempfile
    from updata import app as app_mod
    hosts_yaml = tempfile.NamedTemporaryFile("w", suffix=".yaml",
                                             delete=False)
    hosts_yaml.write(
        "hosts:\n"
        "  - name: mixbox\n    host: 10.0.0.248\n    port: 80\n"
        "    user: shiznat\n    type: agh\n    password: webpw\n"
        "    backends:\n"
        "      - type: agh\n        user: shiznat\n"
        "      - type: apt\n        user: root\n"
        "        key_file: ~/.ssh/id_ed25519\n")
    hosts_yaml.close()
    old_env = {k: os.environ.get(k) for k in
               ("UPDATA_DATA", "UPDATA_HOSTS", "UPDATA_PASSWORD")}
    os.environ["UPDATA_DATA"] = tempfile.mkdtemp()
    os.environ["UPDATA_HOSTS"] = hosts_yaml.name
    os.environ["UPDATA_PASSWORD"] = "***"
    try:
        app = app_mod.create_app()
        app.testing = True
        c = app.test_client()
        c.post("/login", data={"username": "admin",
                               "password": "***"})
        # the reboot job's SSHHost must carry the apt spec's creds,
        # not the primary's web ones — spy installed BEFORE the submit
        # so the job thread's construction is captured
        seen = []
        orig_sshhost = ssh_mod.SSHHost

        class SpySSH(orig_sshhost):
            def __init__(self, h):
                seen.append((h.name, h.type, h.user, h.port))
                super().__init__(h)

        ssh_mod.SSHHost = SpySSH
        r = c.post("/h/mixbox/reboot")
        check("multi-backend reboot: route allows it",
              r.status_code == 200, str(r.status_code))
        rid = r.get_json()["job"]["id"]
        job = {}
        try:
            for _ in range(50):
                job = c.get(f"/api/jobs/{rid}").get_json()["job"]
                if job["status"] != "running":
                    break
                time.sleep(0.1)
        finally:
            ssh_mod.SSHHost = orig_sshhost
        check("multi-backend reboot: job done", job["status"] == "done",
              job["status"])
        check("multi-backend reboot: SSHHost got the apt spec",
              any(t == "apt" and u == "root" and p == 22
                  for (_, t, u, p) in seen), str(seen))
        check("multi-backend reboot: reboot recorded",
              "mixbox" in FakeSSH.rebooted)
    finally:
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        os.unlink(hosts_yaml.name)


test_mfa()
test_app()
test_hosts()
test_auto_update()
test_container_card()
test_selfreboot()
test_selfupdate()
test_state()
test_ha()
test_core_restart()
test_auto_restart()
test_reboot_kind()
test_qpkg_feeds()
test_host_alerts()
test_agh()
test_multi_backend()
test_multi_backend_reboot()

print()
if failures:
    print(f"FAILED: {len(failures)}: {failures}")
    sys.exit(1)
print("ALL PASS")