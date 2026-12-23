"""Host inventory loading (hosts.yaml)."""

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

BASE_DIR = Path(__file__).resolve().parent.parent


def ha_port(host) -> int:
    """HA API port: the host's port unless it's the SSH default (22)."""
    p = getattr(host, "port", None)
    return p if p and p != 22 else 8123


def agh_port(host) -> int:
    """AGH web/API port: the host's port unless it's the SSH default (22)."""
    p = getattr(host, "port", None)
    return p if p and p != 22 else 80


@dataclass
class Host:
    name: str
    host: str
    port: int = 22
    user: str = "root"
    key_file: str | None = None
    password: str | None = None
    sudo: bool = False
    sudo_password: str | None = None
    labels: list[str] = field(default_factory=list)
    type: str = "apt"  # apt | qnap | ha | agh
    firmware_image: str | None = None  # qnap only: path to .img on the NAS
    token: str | None = None  # ha only: long-lived access token
    alerts: dict = field(default_factory=dict)  # per-host system-alert overrides
    self: bool = False  # the machine updata runs on — local exec, off the fleet list
    auto_update: bool = False  # chain an upgrade when a check finds targets
    auto_reboot: bool = False  # reboot after an auto-update applies
    auto_sources: list[str] = field(default_factory=list)  # origin labels; empty = all updatable
    sort: str = "security"  # updates-table order: security (priority) | alpha (alphabetical)

    @property
    def address(self) -> str:
        """How the host is actually reached — every card / header /
        access line renders this. SSH user@host:port for apt/qnap; a
        token-monitored ha host shows its Core API port + token (the
        root@host:22 defaults meant nothing there); an ha host that
        also carries SSH credentials (stats) shows the user beside
        the token; an agh host shows its web/API port (basic-auth web
        user, no SSH)."""
        if self.type == "agh":
            return f"{self.host}:{agh_port(self)} · API"
        if self.type == "ha" and self.token:
            if ((self.user and self.user != "root") or self.key_file
                    or self.password):
                return f"{self.user}@{self.host} · token"
            return f"{self.host}:{ha_port(self)} · token"
        return f"{self.user}@{self.host}:{self.port}"

    @property
    def ha_token_only(self) -> bool:
        """An ha host monitored by token alone — no SSH credentials, the
        same key-or-password convention ha_wants_stats uses (a bare user
        name proves nothing: paramiko would fall back to the runner's
        default keys). It has no reboot path: the reboot job issues
        `reboot` over SSH, and the Core API can restart Core but not
        the host."""
        return (self.type == "ha" and bool(self.token)
                and not self.key_file and not self.password)


def load_hosts(path: str | None = None) -> list[Host]:
    """Load hosts from YAML.

    Config shape::

        hosts:
          - name: proxmox1
            host: 10.0.0.11
            user: root
            key_file: ~/.ssh/id_ed25519
          - name: ubuntu-vm
            host: 10.0.0.20
            user: youruser
            sudo: true
            key_file: ~/.ssh/id_ed25519
          - name: qnap
            host: 10.0.0.250
            user: admin
            type: qnap
            key_file: ~/.ssh/id_ed25519
            firmware_image: /share/Public/TS-NAS.img
    """
    cfg_path = Path(
        path
        or os.environ.get("UPDATA_HOSTS")
        or BASE_DIR / "hosts.yaml"
    )
    if not cfg_path.exists():
        return []  # fresh clone: copy hosts.yaml.example first
    data = yaml.safe_load(cfg_path.read_text()) or {}
    hosts: list[Host] = []
    for h in data.get("hosts", []):
        hosts.append(
            Host(
                name=h["name"],
                host=h.get("host") or h.get("address") or h["name"],
                port=int(h.get("port", 22)),
                user=h.get("user", "root"),
                key_file=h.get("key_file"),
                password=h.get("password"),
                sudo=bool(h.get("sudo", False)),
                sudo_password=h.get("sudo_password"),
                labels=h.get("labels", []),
                type=h.get("type", "apt"),
                firmware_image=h.get("firmware_image"),
                token=h.get("token"),
                alerts=h.get("alerts") or {},
                self=bool(h.get("self", False)),
                auto_update=bool(h.get("auto_update", False)),
                auto_reboot=bool(h.get("auto_reboot", False)),
                auto_sources=[str(x).strip()
                              for x in (h.get("auto_sources")
                                        or h.get("auto_items") or [])
                              if str(x).strip()],
                sort=h.get("sort", "security"),
            )
        )
    if not hosts:
        raise RuntimeError(f"no hosts defined in {cfg_path}")
    return hosts