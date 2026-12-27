"""apt backend — Debian / Ubuntu / Proxmox VE."""

from .. import apt, ssh as ssh_mod
from . import Backend, CheckResult, DockerSockGuard, UpdateItem

OS_RELEASE = ". /etc/os-release 2>/dev/null && echo \"$PRETTY_NAME\""


class AptBackend(Backend, DockerSockGuard):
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
                rc, out, _ = h.run(cmd, timeout=20, sudo=False)
                if rc == 0 and out.strip():
                    info[label] = out.strip().splitlines()[0]
            except Exception:  # noqa: BLE001
                pass

        # Proxmox VE (auto-detected): version + repo layout
        try:
            rc, out, _ = h.run(apt.PVEVERSION_CMD, timeout=20, sudo=False)
            pv = apt.parse_pveversion(out) if rc == 0 else None
            if pv:
                info["proxmox"] = (f"{pv['version']} (build {pv['build']}, "
                                   f"kernel {pv['kernel']})")
                _, out_r, _ = h.run(apt.PVE_REPO_CMD, timeout=20, sudo=False)
                repos = apt.parse_pve_repos(out_r)
                if repos["enterprise"] and repos["nosub"]:
                    info["pve repos"] = "enterprise + no-subscription"
                elif repos["enterprise"]:
                    info["pve repos"] = "enterprise only (401 without subscription)"
                    job.line("pve: enterprise repo present — apt-get update 401s "
                             "without an active subscription; the no-subscription "
                             "repo is the usual fix")
                elif repos["nosub"]:
                    info["pve repos"] = "no-subscription"
                else:
                    info["pve repos"] = "no pve repos found"
        except Exception:  # noqa: BLE001
            pass

        job.line(f"[{self.host.name}] apt-get update")
        try:
            rc = h.stream(apt.APT_UPDATE, job.line, sudo=True)
            if rc != 0:
                job.line(f"apt-get update exited {rc} — listing with cached indexes")
        except Exception as exc:  # noqa: BLE001
            job.line(f"apt-get update failed ({exc}) — listing with cached indexes")

        job.line("listing upgradable packages")
        rc, out, err = h.run(apt.LIST_CMD, sudo=False)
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
        # group PVE kernel packages into one item (they move together)
        kernel_members = [p for p in pkgs if apt.is_kernel_pkg(p.name)]
        if len(kernel_members) >= 2:
            items = [i for i in items if not apt.is_kernel_pkg(i.name)]
            items.append(UpdateItem(
                name=apt.KERNEL_GROUP_NAME,
                old_version=", ".join(sorted({p.old_version for p in kernel_members})),
                new_version=", ".join(sorted({p.version for p in kernel_members})),
                origin=kernel_members[0].origin,
                security=any(p.security for p in kernel_members),
                kind="package",
            ))
            job.line(f"pve-kernel: grouped {len(kernel_members)} kernel packages")
        # security updates first, then alphabetical — the priority order the
        # host view lists them in; the grouped kernel item lands in position
        items.sort(key=lambda i: (not i.security, i.name.lower()))
        error = None if rc == 0 or items else (err.strip()[:400] or None)

        # reboot-required flag (persists until reboot after kernel updates)
        reboot_required = False
        reboot_pkgs: list[str] = []
        try:
            _, out_r, _ = h.run(apt.REBOOT_CHECK, timeout=20, sudo=False)
            if out_r.strip():
                reboot_required = True
                _, out_p, _ = h.run(apt.REBOOT_PKGS, timeout=20, sudo=False)
                reboot_pkgs = [ln.strip() for ln in out_p.splitlines() if ln.strip()]
        except Exception:  # noqa: BLE001
            pass

        return CheckResult(items=items, info=info, error=error,
                           reboot_required=reboot_required, reboot_pkgs=reboot_pkgs)

    def upgrade(self, job, names: list[str]) -> None:
        h = ssh_mod.SSHHost(self.host)
        if names and apt.KERNEL_GROUP_NAME in names:
            # expand the grouped kernel item back to its member packages
            try:
                _, out, _ = h.run(apt.LIST_CMD, timeout=60, sudo=False)
                members = apt.kernel_group_members(apt.parse_upgradable(out))
                if members:
                    names = [n for n in names if n != apt.KERNEL_GROUP_NAME] + members
                    job.line(f"pve-kernel: expanding to {len(members)} package(s)")
            except Exception:  # noqa: BLE001
                pass
        label = "ALL pending" if not names else f"{len(names)} selected"
        job.line(f"upgrading: {label}")
        # docker.sock guard (v0.78.0): a docker-ce/containerd upgrade
        # restarts dockerd and recreates the socket — remember its
        # identity so the guard can tell afterwards
        sock_before = self._sock_id(h)

        def on_line(ln: str) -> None:
            job.line(ln)
            rec = apt.parse_installed_line(ln)
            if rec:
                job.installed.append(rec)

        rc = h.stream(apt.upgrade_cmd(names or None), on_line, sudo=True)
        job.rc = rc
        job.line(f"apt-get exited with {rc}")
        if job.installed:
            job.line(f"installed {len(job.installed)} package(s)")
        try:
            _, out, _ = h.run(apt.REBOOT_CHECK, sudo=False)
            if out.strip():
                job.reboot_required = True
                job.line(f"REBOOT REQUIRED: {out.strip()}")
        except Exception:  # noqa: BLE001
            pass

        # docker.sock guard: consumers of a recreated socket are stale
        self._sock_guard(job, h, sock_before)

    def verify(self, job, names: list[str], remaining: list) -> tuple[bool, str]:
        """Confirm upgraded packages actually left the upgradable list."""
        rem_names = {i.name for i in remaining}
        if names:
            # a grouped kernel item verifies via its surviving members
            expanded: list[str] = []
            for n in names:
                if n == apt.KERNEL_GROUP_NAME:
                    expanded += sorted(m for m in rem_names if apt.is_kernel_pkg(m))
                else:
                    expanded.append(n)
            stragglers = [n for n in expanded if n in rem_names]
            if stragglers:
                return (False, f"still upgradable after upgrade: {', '.join(stragglers)}")
            return (True, f"{len(names)}/{len(names)} package(s) no longer upgradable")
        if remaining:
            return (False, f"{len(remaining)} item(s) still pending after dist-upgrade")
        return (True, "nothing pending after dist-upgrade")