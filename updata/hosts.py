"""Host inventory loading (hosts.yaml)."""

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

BASE_DIR = Path(__file__).resolve().parent.parent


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

    @property
    def address(self) -> str:
        return f"{self.user}@{self.host}:{self.port}"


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
    """
    cfg_path = Path(
        path
        or os.environ.get("UPDATA_HOSTS")
        or BASE_DIR / "hosts.yaml"
    )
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
            )
        )
    if not hosts:
        raise RuntimeError(f"no hosts defined in {cfg_path}")
    return hosts