"""Update backends: per-host-type check/upgrade implementations.

A backend turns a host into a list of UpdateItems and executes updates.
The UI is backend-agnostic: it renders items, lets you select the
updatable ones, and calls upgrade().
"""

import shlex
import socket
import time
from dataclasses import dataclass, field

from .. import apt as apt_mod


# The OS update entity's fixed id — drop detection keys the host-reboot
# case on it (v0.95.1).
OS_ENTITY_ID = "update.home_assistant_operating_system_update"


@dataclass
class UpdateItem:
    name: str
    old_version: str
    new_version: str
    origin: str
    security: bool = False
    kind: str = "package"  # package | firmware | qpkg | ha
    updatable: bool = True
    url: str = ""  # release notes / changelog link (HA's release_url)
    # HA category (core | addon | marketplace | firmware | integration) —
    # drop detection keys on it: only core/marketplace/integration drops
    # need a restart. "" for the other backends and items listed before
    # field existed (counted as restart-worthy — conservative).
    cat: str = ""
    # which backend listed this item ("" for single-backend hosts and
    # items listed before the field existed). job_upgrade groups by it.
    backend: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "old_version": self.old_version,
            "new_version": self.new_version,
            "origin": self.origin,
            "security": self.security,
            "kind": self.kind,
            "updatable": self.updatable,
            "url": self.url,
            "cat": self.cat,
            "backend": self.backend,
        }


@dataclass
class CheckResult:
    items: list[UpdateItem] = field(default_factory=list)
    info: dict[str, str] = field(default_factory=dict)  # label -> value
    error: str | None = None
    reboot_required: bool = False
    reboot_pkgs: list[str] = field(default_factory=list)
    # HA: epoch seconds the core update entity was (re)created — i.e. when
    # Core last booted. A check uses it to prove a core restart happened
    # after the restart-pending flag was raised (v0.84.0).
    core_booted_at: float | None = None
    # HA: the OS update entity's installed version, read regardless of its
    # state. Drop detection compares it against a dropped OS item's old
    # version: only a real version change counts as "OS applied" (v0.95.1)
    # — the check lists only state-on entities, so a transient off flicker
    # would otherwise read as an apply and flag a needless host reboot.
    os_installed: str | None = None


class Backend:
    type_name = "base"
    # can check() see a pending reboot? apt reads /var/run/reboot-required
    # and HA's OS-update item drives it; qnap's flag lives on the job
    # (update.sh), so a qnap check must not erase a flagged reboot
    detects_reboot: bool = True

    def __init__(self, host):
        self.host = host

    def check(self, job) -> CheckResult:
        """Enumerate pending updates. May raise on SSH failure."""
        raise NotImplementedError

    def upgrade(self, job, names: list[str]) -> None:
        """Apply updates. Sets job.rc, streams output via job.line()."""
        raise NotImplementedError

    def verify(self, job, names: list[str], remaining: list) -> tuple[bool, str]:
        """Post-upgrade verification against the refreshed listing.

        `remaining` is the list of items still pending after the upgrade.
        Returns (ok, detail) for the job log.
        """
        return (True, "no verification for this backend")


class DockerSockGuard:
    """docker.sock staleness guard for Docker hosts (v0.78.0).

    A docker-ce/containerd upgrade restarts dockerd, and dockerd recreates
    /var/run/docker.sock with a NEW inode — every container that
    bind-mounted the socket keeps the dead old one. Caddy's
    caddy-docker-proxy loses its event stream and every reverse-proxy
    route it built (the whole web-app fleet goes dark), Dockhand loses
    the API. Stat the socket before and after the upgrade; when the
    identity changed, wait for dockerd to answer and restart each
    consumer.

    Mixed into the backends that can move docker packages: apt (the
    docker-ce upgrade itself) and qnap (a Container Station qpkg). All
    guard commands run bare (sudo=False): the docker group is the natural
    permission, and the consumers scan has a pipe that a `sudo -n <cmd>`
    wrap (no sh -c — tight sudoers aliases allow apt directly, not sh)
    would only apply to its first leg. A host whose update user lacks the
    docker group degrades to detection: the job log and the history event
    still say the socket was recreated.
    """

    # docker-ready poll window (class attributes so tests can shrink it)
    wait_tries: int = 15
    wait_delay: float = 2.0

    def _sock_id(self, h) -> str:
        try:
            _, out, _ = h.run(apt_mod.SOCK_STAT_CMD, timeout=10, sudo=False)
            return out.strip()
        except Exception:  # noqa: BLE001
            return ""

    def _wait_docker(self, h, tries: int | None = None,
                     delay: float | None = None) -> bool:
        tries = self.wait_tries if tries is None else tries
        delay = self.wait_delay if delay is None else delay
        for _ in range(tries):
            try:
                rc, _, _ = h.run(apt_mod.DOCKER_READY_CMD, timeout=15,
                                 sudo=False)
                if rc == 0:
                    return True
            except Exception:  # noqa: BLE001
                pass
            time.sleep(delay)
        return False

    def _sock_consumers(self, h, job) -> list[str]:
        try:
            _, out, _ = h.run(apt_mod.DOCKER_CONSUMERS_CMD, timeout=30,
                              sudo=False)
        except Exception as exc:  # noqa: BLE001
            job.line(f"docker.sock guard: consumer scan failed: {exc}")
            return []
        return apt_mod.parse_sock_consumers(out, (socket.gethostname(),))

    def _sock_guard(self, job, h, before: str) -> None:
        after = self._sock_id(h)
        if not before or not after or before == after:
            return  # unchanged (or unmeasurable) — dockerd didn't restart
        job.line("docker.sock guard: the upgrade recreated "
                 "/var/run/docker.sock (dockerd restarted) — checking "
                 "consumers")
        ready = self._wait_docker(h)
        consumers = self._sock_consumers(h, job) if ready else []
        restarted: list[str] = []
        for name in consumers:
            job.line(f"docker.sock guard: restarting {name}")
            try:
                rrc, _, rerr = h.run(
                    f"docker restart {shlex.quote(name)}", timeout=180,
                    sudo=False)
                if rrc == 0:
                    restarted.append(name)
                else:
                    job.line(f"{name}: restart exited {rrr}"
                             + (f": {rerr.strip()[:120]}" if rerr.strip() else ""))
            except Exception as exc:  # noqa: BLE001
                job.line(f"{name}: restart failed: {exc}")
        if not ready:
            job.line("docker.sock guard: docker is not answering after 30s — "
                     "restart the consumers manually once it is back")
        elif not consumers:
            job.line("docker.sock guard: no running containers bind-mount "
                     "the socket — nothing to restart")
        else:
            job.line(f"docker.sock guard: restarted {len(restarted)}/"
                     f"{len(consumers)} consumer(s): "
                     f"{', '.join(restarted) if restarted else 'none'}")
        job.docker_socket = {
            "recreated": True,
            "ready": ready,
            "restarted": restarted,
            "consumers": consumers,
        }


def _make_backend(host) -> Backend:
    t = (getattr(host, "type", None) or "apt").lower()
    if t == "apt":
        from .apt import AptBackend

        return AptBackend(host)
    if t == "qnap":
        from .qnap import QnapBackend

        return QnapBackend(host)
    if t == "ha":
        from .ha import HaBackend

        return HaBackend(host)
    if t == "agh":
        from .agh import AghBackend

        return AghBackend(host)
    raise ValueError(f"unknown host type: {t!r} (host {host.name})")


def get_backend(host) -> Backend:
    """The primary backend (kept for single-backend callers)."""
    return _make_backend(host)


def get_backends(host) -> list[Backend]:
    """One backend per connection spec — primary first. A host with no
    explicit `backends` list gets exactly one (its primary type), so
    existing behaviour is unchanged."""
    specs = host.backend_specs() if hasattr(host, "backend_specs") else [
        {"type": getattr(host, "type", "apt") or "apt"}]
    return [_make_backend(host.view_for(spec)) for spec in specs]