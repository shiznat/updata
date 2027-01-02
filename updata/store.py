"""Host inventory store: in-memory registry + hosts.yaml persistence.

The store is the single source of truth at runtime. The web UI can add /
edit / remove hosts; every mutation writes hosts.yaml back atomically.
Because yaml.safe_dump drops comments, saves regenerate a fixed header
documenting the fields.
"""

import os
import re
import threading
from pathlib import Path

import yaml

from .hosts import Host, load_hosts

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")

HEADER = """\
# updata host inventory — managed from the web UI (/hosts) or by hand.
# Fields: name, host, port, user, key_file, password, sudo, sudo_password,
#         labels, type (apt|qnap|ha|agh),
#         token (ha only), alerts (per-host threshold overrides),
#         self (the machine updata runs on — off the fleet list),
#         auto_update / auto_reboot / auto_sources (auto-update opt-in;
#         sources are origin labels — blank = all updatable, qnap firmware
#         applies only when its source is ticked),
#         sort (updates-table order: security first | alphabetical).
# Saving from the UI rewrites this file (comments are not preserved).
"""


def host_to_dict(h: Host) -> dict:
    """Serialize a host, omitting defaults/empties."""
    d: dict = {"name": h.name, "host": h.host}
    if h.port != 22:
        d["port"] = h.port
    if h.user != "root":
        d["user"] = h.user
    if h.key_file:
        d["key_file"] = h.key_file
    if h.password:
        d["password"] = h.password
    if h.sudo:
        d["sudo"] = True
    if h.sudo_password:
        d["sudo_password"] = h.sudo_password
    if h.labels:
        d["labels"] = h.labels
    if h.type != "apt":
        d["type"] = h.type
    if h.token:
        d["token"] = h.token
    if h.alerts:
        d["alerts"] = h.alerts
    if h.self:
        d["self"] = True
    if h.auto_update:
        d["auto_update"] = True
    if h.auto_reboot:
        d["auto_reboot"] = True
    if h.auto_sources:
        d["auto_sources"] = list(h.auto_sources)
    if h.sort and h.sort != "security":
        d["sort"] = h.sort
    if len(h.backends) > 1:
        d["backends"] = [
            {k: v for k, v in b.items()
             if v not in (None, "", False, 22)}
            for b in h.backends]
    return d


class HostStore:
    def __init__(self, path: str | None = None):
        self.path = Path(
            path
            or os.environ.get("UPDATA_HOSTS")
            or Path(__file__).resolve().parent.parent / "hosts.yaml"
        )
        self._lock = threading.RLock()
        self.hosts: dict[str, Host] = {}
        self.reload()

    def reload(self) -> None:
        with self._lock:
            self.hosts = {h.name: h for h in load_hosts(str(self.path))}

    def all(self) -> list[Host]:
        with self._lock:
            return list(self.hosts.values())

    def get(self, name: str) -> Host | None:
        with self._lock:
            return self.hosts.get(name)

    def save(self) -> None:
        """Write hosts.yaml atomically (header + dumped inventory)."""
        with self._lock:
            data = {"hosts": [host_to_dict(h) for h in self.hosts.values()]}
            text = HEADER + yaml.safe_dump(
                data, sort_keys=False, default_flow_style=False
            )
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.write_text(text)
            os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)  # hosts.yaml can hold sudo passwords/tokens

    def add(self, host: Host) -> None:
        with self._lock:
            if host.name in self.hosts:
                raise ValueError(f"host '{host.name}' already exists")
            self.hosts[host.name] = host
            self.save()

    def update(self, name: str, host: Host) -> None:
        with self._lock:
            if name not in self.hosts:
                raise KeyError(name)
            host.name = name  # name is immutable through the UI
            self.hosts[name] = host
            self.save()

    def remove(self, name: str) -> Host:
        with self._lock:
            if name not in self.hosts:
                raise KeyError(name)
            h = self.hosts.pop(name)
            self.save()
            return h