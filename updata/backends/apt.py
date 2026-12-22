"""apt backend — Debian / Ubuntu / Proxmox VE."""

from .. import apt, ssh as ssh_mod
from . import Backend, CheckResult, UpdateItem

OS_RELEASE = ". /etc/os-release 2>/dev/null && echo \"$PRETTY_NAME\""


class AptBackend(Backend):
    type_name = "apt"

    def check(self, job) -> CheckResult:
        h = ssh_mod.SSHHost(self.host)
        info: dict[str, str] = {}
        for label, cmd in (
            ("distro", OS_RELEASE),
            ("kernel", "uname -r"),
            ("hostname", "uname -n"),
        ):
            try:
                rc, out, _ = h.run(cmd, timeout=20)
                if rc == 0 and out.strip():
                    info[label] = out.strip().splitlines()[0]
            except Exception:  # noqa: BLE001
                pass

        job.line(f"[{self.host.name}] apt-get update")
        try:
            rc = h.stream(apt.APT_UPDATE, job.line)
            if rc != 0:
                job.line(f"apt-get update exited {rc} — listing with cached indexes")
        except Exception as exc:  # noqa: BLE001
            job.line(f"apt-get update failed ({exc}) — listing with cached indexes")

        job.line("listing upgradable packages")
        rc, out, err = h.run(apt.LIST_CMD)
        pkgs = apt.parse_upgradable(out)
        items = [
            UpdateItem(
                name=p.name,
                old_version=p.old_version,
                new_version=p.version,
                origin=p.origin,
                security=p.security,
                kind="package",
            )
            for p in pkgs
        ]
        error = None if rc == 0 or items else (err.strip()[:400] or None)

        # reboot-required flag (persists until reboot after kernel updates)
        reboot_required = False
        reboot_pkgs: list[str] = []
        try:
            _, out_r, _ = h.run(apt.REBOOT_CHECK, timeout=20)
            if out_r.strip():
                reboot_required = True
                _, out_p, _ = h.run(apt.REBOOT_PKGS, timeout=20)
                reboot_pkgs = [ln.strip() for ln in out_p.splitlines() if ln.strip()]
        except Exception:  # noqa: BLE001
            pass

        return CheckResult(items=items, info=info, error=error,
                           reboot_required=reboot_required, reboot_pkgs=reboot_pkgs)

    def upgrade(self, job, names: list[str]) -> None:
        h = ssh_mod.SSHHost(self.host)
        label = "ALL pending" if not names else f"{len(names)} selected"
        job.line(f"upgrading: {label}")
        rc = h.stream(apt.upgrade_cmd(names or None), job.line)
        job.rc = rc
        job.line(f"apt-get exited with {rc}")
        try:
            _, out, _ = h.run(apt.REBOOT_CHECK)
            if out.strip():
                job.reboot_required = True
                job.line(f"REBOOT REQUIRED: {out.strip()}")
        except Exception:  # noqa: BLE001
            pass

    def verify(self, job, names: list[str], remaining: list) -> tuple[bool, str]:
        """Confirm upgraded packages actually left the upgradable list."""
        rem_names = {i.name for i in remaining}
        if names:
            stragglers = [n for n in names if n in rem_names]
            if stragglers:
                return (False, f"still upgradable after upgrade: {', '.join(stragglers)}")
            return (True, f"{len(names)}/{len(names)} package(s) no longer upgradable")
        if remaining:
            return (False, f"{len(remaining)} item(s) still pending after dist-upgrade")
        return (True, "nothing pending after dist-upgrade")