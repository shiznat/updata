"""Host inventory loading (hosts.yaml)."""

import os
from dataclasses import dataclass, field, replace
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
    token: str | None = None  # ha only: long-lived access token
    alerts: dict = field(default_factory=dict)  # per-host system-alert overrides
    self: bool = False  # the machine updata runs on — local exec, off the fleet list
    auto_update: bool = False  # chain an upgrade when a check finds targets
    auto_reboot: bool = False  # reboot after an auto-update applies
    auto_sources: list[str] = field(default_factory=list)  # origin labels; empty = all updatable
    sort: str = "security"  # updates-table order: security (priority) | alpha (alphabetical)
    # additional backends beyond the primary `type` (e.g. an agh host
    # that also runs apt for its LXC base). Each is a connection spec:
    # {type, user, key_file, password, port, sudo, sudo_password, token}.
    # Empty = just the primary type with the host's own connection fields.
    backends: list = field(default_factory=list)

    def backend_specs(self) -> list[dict]:
        """One connection spec per backend, primary first. An explicit
        `backends` list wins; otherwise the primary type with this
        host's own connection fields."""
        if self.backends:
            return list(self.backends)
        return [{"type": self.type, "user": self.user,
                 "key_file": self.key_file, "password": self.password,
                 "port": self.port, "sudo": self.sudo,
                 "sudo_password": self.sudo_password,
                 "token": self.token}]

    def view_for(self, spec: dict) -> "Host":
        """A Host copy carrying one backend's connection params, so a
        backend keeps reading self.host.* unchanged."""
        return replace(
            self,
            type=(spec.get("type") or self.type).lower(),
            user=spec.get("user") or "root",
            key_file=spec.get("key_file") or None,
            password=spec.get("password") or None,
            port=int(spec.get("port") or 22),
            sudo=bool(spec.get("sudo")),
            sudo_password=spec.get("sudo_password") or None,
            token=spec.get("token") or None,
            backends=[],
        )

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
    for idx, h in enumerate(data.get("hosts", [])):
        try:
            hosts.append(_host_from_entry(h))
        except Exception as exc:  # noqa: BLE001
            name = h.get("name") if isinstance(h, dict) else "?"
            raise RuntimeError(
                f"host entry {idx + 1} ({name or 'unnamed'}) in "
                f"{cfg_path} is malformed: {exc}") from exc
    if not hosts:
        raise RuntimeError(f"no hosts defined in {cfg_path}")
    return hosts


def _host_from_entry(h) -> Host:
    specs = []
    for b in h.get("backends") or []:
        if isinstance(b, dict) and b.get("type"):
            # a spec inherits the host's top-level credentials unless
            # it overrides them — but only when its type matches the
            # top-level type (the top-level port is the primary
            # backend's, e.g. agh's web port 80, not SSH's 22)
            same_type = str(b["type"]).strip().lower() == str(
                h.get("type", "apt")).strip().lower()
            specs.append({
                "type": str(b["type"]).strip().lower(),
                "user": b.get("user") or h.get("user", "root"),
                "key_file": b.get("key_file") or h.get("key_file"),
                "password": (b.get("password")
                             or (h.get("password") if same_type else None)),
                "port": int(b.get("port")
                            or (h.get("port") if same_type else None)
                            or 22),
                "sudo": bool(b.get("sudo", h.get("sudo", False))),
                "sudo_password": (b.get("sudo_password")
                                  or h.get("sudo_password")),
                "token": b.get("token") or h.get("token"),
            })
    primary = specs[0] if specs else {}
    return Host(
        name=h["name"],
        host=h.get("host") or h.get("address") or h["name"],
        port=int(primary.get("port", h.get("port", 22))),
        user=primary.get("user", h.get("user", "root")),
        key_file=primary.get("key_file", h.get("key_file")),
        password=primary.get("password", h.get("password")),
        sudo=bool(primary.get("sudo", h.get("sudo", False))),
        sudo_password=primary.get(
            "sudo_password", h.get("sudo_password")),
        labels=h.get("labels", []),
        type=primary.get("type", h.get("type", "apt")),
        token=primary.get("token", h.get("token")),
        alerts=h.get("alerts") or {},
        self=bool(h.get("self", False)),
        auto_update=bool(h.get("auto_update", False)),
        auto_reboot=bool(h.get("auto_reboot", False)),
        auto_sources=[str(x).strip()
                      for x in (h.get("auto_sources")
                                or h.get("auto_items") or [])
                      if str(x).strip()],
        sort=h.get("sort", "security"),
        backends=specs,
    )