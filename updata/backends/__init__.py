"""Update backends: per-host-type check/upgrade implementations.

A backend turns a host into a list of UpdateItems and executes updates.
The UI is backend-agnostic: it renders items, lets you select the
updatable ones, and calls upgrade().
"""

from dataclasses import dataclass, field


@dataclass
class UpdateItem:
    name: str
    old_version: str
    new_version: str
    origin: str
    security: bool = False
    kind: str = "package"  # package | firmware | qpkg | ha
    updatable: bool = True

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "old_version": self.old_version,
            "new_version": self.new_version,
            "origin": self.origin,
            "security": self.security,
            "kind": self.kind,
            "updatable": self.updatable,
        }


@dataclass
class CheckResult:
    items: list[UpdateItem] = field(default_factory=list)
    info: dict[str, str] = field(default_factory=dict)  # label -> value
    error: str | None = None
    reboot_required: bool = False
    reboot_pkgs: list[str] = field(default_factory=list)


class Backend:
    type_name = "base"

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


def get_backend(host) -> Backend:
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