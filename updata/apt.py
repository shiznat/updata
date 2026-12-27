"""apt parsing + command builders."""

import re
import shlex
from dataclasses import dataclass

# apt list --upgradable output:
#   Listing...
#   bash/jammy-upgrade 5.1-6ubuntu1.1 amd64 [upgradable from: 5.1-6ubuntu1]
#   ^name  ^origin   ^candidate version   ^arch
PKG_RE = re.compile(
    r"^(?P<name>[^/\s]+)/(?P<origin>\S+)\s+(?P<version>\S+)\s+(?P<arch>\S+)"
    r"\s+\[upgradable from:\s*(?P<old>[^\]]+)\]"
)

APT_UPDATE = "apt-get update"
LIST_CMD = "apt list --upgradable 2>/dev/null"
REBOOT_CHECK = "cat /var/run/reboot-required 2>/dev/null || true"
REBOOT_PKGS = "cat /var/run/reboot-required.pkgs 2>/dev/null || true"
# changes on every boot — used to prove a reboot actually happened
BOOT_ID_CMD = (
    "cat /proc/sys/kernel/random/boot_id 2>/dev/null "
    "|| awk '/^btime/ {print $2}' /proc/stat"
)
# orphan cleanup, best-effort after every apt upgrade (v0.68.5)
AUTOREMOVE_CMD = "DEBIAN_FRONTEND=noninteractive apt-get -y autoremove"

# docker.sock staleness guard (v0.78.0): a docker-ce/containerd upgrade
# restarts dockerd, which recreates /var/run/docker.sock with a NEW inode;
# containers that bind-mounted the socket keep the dead old one (Caddy's
# caddy-docker-proxy loses its event stream and every route, Dockhand
# loses the API). The guard stats the socket before and after the upgrade
# and restarts the consumers when the identity changed.
SOCK_STAT_CMD = "stat -c '%d:%i' /var/run/docker.sock 2>/dev/null || true"
DOCKER_READY_CMD = "docker info >/dev/null 2>&1"
# one inspect per running container: name, hostname, and every bind/volume
# mount as Type:Source — the pipe means the command can't ride a
# `sudo -n <cmd>` wrap (no sh -c), so the guard runs it bare
DOCKER_CONSUMERS_CMD = (
    "docker ps -q | xargs -r docker inspect --format "
    "'{{.Name}} {{.Config.Hostname}}|{{range .Mounts}}{{.Type}}:{{.Source}};{{end}}'"
)
DOCKER_SOCK_PATHS = ("/var/run/docker.sock", "/run/docker.sock")

# Proxmox VE — auto-detected on apt hosts via pveversion
PVEVERSION_CMD = "pveversion 2>/dev/null || true"
PVE_REPO_CMD = (
    "grep -rEh 'pve-enterprise|pve-no-subscription' "
    "/etc/apt/sources.list.d/ /etc/apt/sources.list 2>/dev/null || true"
)
PVEVERSION_RE = re.compile(
    r"pve-manager/(?P<version>\S+?)/(?P<build>\S+?)\s*"
    r"\(running kernel:\s*(?P<kernel>[^)]+)\)"
)
# kernel packages that move together — grouped into one update item
KERNEL_PREFIXES = ("pve-kernel-", "pve-headers-")
KERNEL_GROUP_NAME = "pve-kernel"

_DPFOPTS = "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"


@dataclass
class Package:
    name: str
    origin: str
    version: str
    arch: str
    old_version: str

    @property
    def security(self) -> bool:
        return "security" in self.origin.lower()

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "origin": self.origin,
            "version": self.version,
            "arch": self.arch,
            "old_version": self.old_version,
            "security": self.security,
        }


def parse_upgradable(text: str) -> list[Package]:
    pkgs: list[Package] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("Listing"):
            continue
        m = PKG_RE.match(line)
        if m:
            pkgs.append(
                Package(
                    name=m["name"],
                    origin=m["origin"],
                    version=m["version"],
                    arch=m["arch"],
                    old_version=m["old"],
                )
            )
    # security updates first, then alphabetical — the priority order the
    # host view lists them in (deterministic within each group)
    pkgs.sort(key=lambda p: (not p.security, p.name.lower()))
    return pkgs


def parse_pveversion(text: str) -> dict | None:
    """pveversion output -> {version, build, kernel}, or None (not PVE)."""
    m = PVEVERSION_RE.search(text or "")
    if not m:
        return None
    return {"version": m["version"], "build": m["build"], "kernel": m["kernel"]}


def parse_pve_repos(text: str) -> dict:
    """PVE repo layout from a sources grep: enterprise / no-subscription."""
    low = (text or "").lower()
    return {"enterprise": "pve-enterprise" in low,
            "nosub": "pve-no-subscription" in low}


def is_kernel_pkg(name: str) -> bool:
    return name.startswith(KERNEL_PREFIXES)


def kernel_group_members(pkgs: list[Package]) -> list[str]:
    return [p.name for p in pkgs if is_kernel_pkg(p.name)]


def upgrade_cmd(packages: list[str] | None) -> str:
    """Build the apt-get upgrade command.

    - packages given  -> --only-upgrade install <pkgs...>
    - empty/None      -> full dist-upgrade (handles kernel/meta transitions)
    """
    base = f"DEBIAN_FRONTEND=noninteractive apt-get -y {_DPFOPTS}"
    if packages:
        quoted = " ".join(shlex.quote(p) for p in packages)
        return f"{base} --only-upgrade install {quoted}"
    return f"{base} dist-upgrade"


# apt's upgrade stream reports what it actually installs:
#   Unpacking foo (1.2) over (1.1) ...
#   Unpacking foo (1.2) ...            (fresh install / new dependency)
UNPACK_RE = re.compile(
    r"^Unpacking\s+(?P<name>[^\s:]+)(?::\S+)?\s+\((?P<new>[^)]+)\)"
    r"(?:\s+over\s+\((?P<old>[^)]+)\))?"
)


def parse_installed_line(line: str) -> dict | None:
    """An apt 'Unpacking' stream line -> {name, old, new}, or None."""
    m = UNPACK_RE.match(line.strip())
    if not m:
        return None
    return {"name": m["name"], "old": m["old"] or "", "new": m["new"]}


def parse_sock_consumers(out: str, self_names: tuple = ()) -> list[str]:
    """Names of running containers that bind-mount the host docker socket.

    Input lines look like '/Caddy caddy123|bind:/config;bind:
    /var/run/docker.sock;'. `self_names` (this process's hostname — a
    containerized updata's own name/hostname) are skipped: the guard must
    not restart its own container mid-job.
    """
    names: list[str] = []
    for line in out.splitlines():
        line = line.strip()
        if "|" not in line:
            continue
        head, mounts = line.split("|", 1)
        parts = head.split()
        name = parts[0].lstrip("/") if parts else ""
        chost = parts[1] if len(parts) > 1 else ""
        if not name or name in self_names or chost in self_names:
            continue
        for m in mounts.split(";"):
            typ, _, src = m.partition(":")
            if typ == "bind" and src in DOCKER_SOCK_PATHS:
                names.append(name)
                break
    return names