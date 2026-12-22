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
    pkgs.sort(key=lambda p: p.name.lower())
    return pkgs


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