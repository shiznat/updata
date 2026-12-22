"""QNAP backend — QTS / QuTS hero firmware-level updates.

Check:
  - current firmware via `getcfg system version` (fallbacks: uLinux.conf,
    and /etc/default_config/uLinux.conf on QuTS hero h5.3+ where /etc/config
    is a sync symlink)
  - latest release in the same series from QNAP's live-update XML — the URL
    is stored on the NAS itself (uLinux.conf keys), same source the QTS web
    UI uses
  - Container Station containers (informational rows, v0)

Upgrade (official QNAP SSH procedure):
    ln -sf /mnt/HDA_ROOT/update /mnt/update
    /etc/init.d/update.sh /share/Public/<firmware>.img
    reboot
The .img must already be on the NAS (QNAP Download Center -> upload).
"""

import re
import shlex
import urllib.request

from .. import qpkg_feeds
from .. import ssh as ssh_mod
from ..qpkg import (
    ARCH_CMD,
    LOCAL_CATALOG,
    PLATFORM_CMD,
    QPKG_LIST_CMD,
    detect_arch,
    parse_catalog,
    pick_location,
)
from . import Backend, CheckResult, UpdateItem

VERSION_CMDS = [
    "getcfg system version",
    "grep -m1 '^Version' /etc/config/uLinux.conf | cut -d'=' -f2 | tr -d ' '",
    "grep -m1 '^Version' /etc/default_config/uLinux.conf | cut -d'=' -f2 | tr -d ' '",
]
BUILD_CMDS = [
    'getcfg system "Build Number"',
    "grep -m1 'Build Number' /etc/config/uLinux.conf | cut -d'=' -f2 | tr -d ' '",
]
MODEL_CMDS = [
    'getcfg system "Product Model"',
    "grep -m1 -i '^Model' /etc/config/uLinux.conf | cut -d'=' -f2 | tr -d ' '",
    "getcfg system name",
]
XML_CMDS = [
    'getcfg system "Hero Live Update XML"',
    'getcfg system "QTS Live Update XML"',
]
SERIES_BUILD = 'getcfg system "FW_VERSION_SERIES"'
DOCKER_CMDS = [
    "docker ps --format '{{.Names}}\\t{{.Image}}\\t{{.Status}}'",
    "/share/CACHEDEV1_DATA/.qpkg/container-station/bin/docker ps "
    "--format '{{.Names}}\\t{{.Image}}\\t{{.Status}}'",
]

VERSION_RE = re.compile(r"\b(\d+\.\d+\.\d+(?:\.\d+)?)\b")


def version_key(v: str):
    return tuple(int(x) for x in re.split(r"[.\-]", v) if x.isdigit())


def _fetch(url: str, timeout: int = 15) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "updata/0.2"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode(errors="replace")


def latest_in_series(xml_text: str, cur_ver: str) -> str | None:
    """Highest version in the XML sharing the current major.minor series."""
    if not cur_ver:
        return None
    series = ".".join(cur_ver.split(".")[:2])
    cands = [v for v in VERSION_RE.findall(xml_text) if v.startswith(series + ".")]
    if not cands:
        return None
    return max(cands, key=version_key)


class QnapBackend(Backend):
    type_name = "qnap"

    def _first(self, h, cmds, job):
        for cmd in cmds:
            try:
                rc, out, _ = h.run(cmd, timeout=20)
                if rc == 0 and out.strip():
                    return out.strip().splitlines()[0].strip()
            except Exception:  # noqa: BLE001
                continue
        return None

    def check(self, job) -> CheckResult:
        h = ssh_mod.SSHHost(self.host)
        info: dict[str, str] = {}

        cur = self._first(h, VERSION_CMDS, job)
        build = self._first(h, BUILD_CMDS, job)
        model = self._first(h, MODEL_CMDS, job)
        if model:
            info["model"] = model
        if cur:
            info["firmware"] = cur + (f" (build {build})" if build else "")

        # containers (best effort, informational)
        containers: list[list[str]] = []
        for cmd in DOCKER_CMDS:
            try:
                rc, out, _ = h.run(cmd, timeout=20)
                if rc == 0 and out.strip():
                    containers = [ln.split("\t") for ln in out.strip().splitlines()]
                    break
            except Exception:  # noqa: BLE001
                continue

        # latest firmware from QNAP live-update XML (URL stored on the NAS)
        latest = None
        xml_url = self._first(h, XML_CMDS, job)
        if not xml_url:
            series = self._first(h, [SERIES_BUILD], job)
            if series:
                xml_url = f"https://update.qnap.com/QTS_FW_{series}.0.xml"
        if xml_url and xml_url.startswith("http"):
            job.line(f"fetching live-update XML: {xml_url}")
            try:
                latest = latest_in_series(_fetch(xml_url), cur or "")
            except Exception as exc:  # noqa: BLE001
                job.line(f"live-update XML fetch failed: {exc}")
        if latest:
            info["latest firmware"] = latest

        items: list[UpdateItem] = []
        if cur:
            updatable = bool(latest and version_key(latest) > version_key(cur))
            items.append(
                UpdateItem(
                    name="QTS firmware",
                    old_version=cur,
                    new_version=latest or "?",
                    origin="qnap",
                    kind="firmware",
                    updatable=updatable,
                )
            )

        # qpkgs (App Center apps): installed versions vs an external feed
        # (Plex ships ahead of the catalog) or the local catalog cache
        arch = "unknown"
        try:
            _, um, _ = h.run(ARCH_CMD, timeout=10)
            _, pf, _ = h.run(PLATFORM_CMD, timeout=10)
            arch = detect_arch(um.strip(), pf.strip())
        except Exception:  # noqa: BLE001
            pass
        info["platform"] = arch
        installed = self._installed_qpkgs()
        catalog = self._catalog(h)
        if catalog:
            info["qpkg catalog"] = f"{len(catalog)} apps"
        else:
            info["qpkg catalog"] = "unavailable — App Center cache missing"
        sources = self._qpkg_sources(installed, catalog, arch)
        for internal, (_path, qcur, disp) in installed.items():
            src = sources.get(internal)
            if not src:
                continue
            updatable = bool(
                src["version"] and qcur
                and version_key(src["version"]) > version_key(qcur)
            )
            items.append(
                UpdateItem(
                    name=disp or internal,
                    old_version=qcur or "?",
                    new_version=src["version"],
                    origin=src["origin"],
                    kind="qpkg",
                    updatable=updatable,
                )
            )

        for c in containers:
            items.append(
                UpdateItem(
                    name=c[0],
                    old_version="",
                    new_version="",
                    origin="container: " + (c[1] if len(c) > 1 else "?"),
                    kind="container",
                    updatable=False,
                )
            )
        return CheckResult(items=items, info=info)

    def upgrade(self, job, names: list[str]) -> None:
        h = ssh_mod.SSHHost(self.host)
        all_mode = not names
        fw_selected = all_mode or "QTS firmware" in names
        qpkg_selected = [] if all_mode else [n for n in names if n != "QTS firmware"]
        rcs: list[int] = []
        if fw_selected:
            rcs.append(self._upgrade_firmware(job, h))
        if qpkg_selected or all_mode:
            rcs.append(self._upgrade_qpkgs(job, h, all_mode, qpkg_selected))
        job.rc = next((r for r in rcs if r != 0), 0)

    def _upgrade_firmware(self, job, h) -> int:
        img = getattr(self.host, "firmware_image", None) or ""
        job.line("QNAP firmware update (official SSH procedure)")
        try:
            h.stream("ln -sf /mnt/HDA_ROOT/update /mnt/update", job.line)
        except Exception as exc:  # noqa: BLE001
            job.line(f"ln -sf failed: {exc}")

        if not img:
            job.line(
                "no firmware_image set in hosts.yaml — download the .img from the "
                "QNAP Download Center, upload it to the NAS (e.g. /share/Public/), "
                "set firmware_image, and re-run"
            )
            return 2

        job.line(f"checking for image at {img}")
        _, out, _ = h.run(f'[ -f {shlex.quote(img)} ] && echo FOUND || echo MISSING')
        if "MISSING" in out:
            job.line(
                f"image not found at {img} — download from the QNAP Download Center, "
                "upload it to the NAS, then re-run"
            )
            return 2

        job.line(f"flashing: /etc/init.d/update.sh {img}")
        rc = h.stream(f"/etc/init.d/update.sh {shlex.quote(img)}", job.line)
        job.line(f"update.sh exited with {rc}")
        if rc == 0:
            job.reboot_required = True
            job.line(
                "flash complete — the NAS needs a reboot "
                "(run `reboot` over SSH, or use the reboot button once it lands)"
            )
        return rc

    def _upgrade_qpkgs(self, job, h, all_mode: bool, selected: list[str]) -> int:
        arch = "unknown"
        try:
            _, um, _ = h.run(ARCH_CMD, timeout=10)
            _, pf, _ = h.run(PLATFORM_CMD, timeout=10)
            arch = detect_arch(um.strip(), pf.strip())
        except Exception:  # noqa: BLE001
            pass
        installed = self._installed_qpkgs()
        if not installed:
            job.line("no qpkgs found in /etc/config/qpkg.conf")
            return 0
        catalog = self._catalog(h)
        sources = self._qpkg_sources(installed, catalog, arch)
        if not sources:
            job.line("no download sources for installed qpkgs — "
                     "App Center catalog unavailable?")
            return 2

        targets: list[str] = []
        for internal, (_path, qcur, disp) in installed.items():
            src = sources.get(internal)
            if not src or not src.get("url"):
                continue
            if all_mode:
                if qcur and version_key(src["version"]) > version_key(qcur):
                    targets.append(internal)
            elif internal in selected or disp in selected:
                targets.append(internal)
        if not targets:
            job.line("no qpkg updates to apply")
            return 0

        rc = 0
        for internal in targets:
            path, qcur, disp = installed[internal]
            src = sources[internal]
            label = disp or internal
            loc = src["url"]
            vol = "/".join(path.split("/")[:3]) or "/share/CACHEDEV1_DATA"
            dl = f"{vol}/.updata"
            fname = f"{internal}_{src['version']}.qpkg"
            fpath = f"{dl}/{fname}"
            job.line(
                f"{label}: downloading {src['version']} (was {qcur or '?'}) "
                f"from {loc} [{src['origin']}]"
            )
            try:
                _, out, _ = h.run(
                    f"mkdir -p {shlex.quote(dl)} && "
                    f"wget -q -O {shlex.quote(fpath)} {shlex.quote(loc)} "
                    "&& echo DL_OK || echo DL_FAIL",
                    timeout=900,
                )
            except Exception as exc:  # noqa: BLE001
                job.line(f"{label}: download failed: {exc}")
                rc = rc or 1
                continue
            if "DL_OK" not in out:
                job.line(f"{label}: download failed")
                rc = rc or 1
                continue
            # best-effort SHA-1 verify (the Plex feed ships a checksum)
            csum = src.get("checksum")
            if csum:
                try:
                    _, sumout, _ = h.run(
                        f"sha1sum {shlex.quote(fpath)} 2>/dev/null | cut -d' ' -f1",
                        timeout=60,
                    )
                    got = sumout.strip()
                    if got and got != csum:
                        job.line(
                            f"{label}: checksum mismatch (got {got}, want {csum})"
                            f" — file left at {fpath}"
                        )
                        rc = rc or 2
                        continue
                    elif got:
                        job.line(f"{label}: checksum ok")
                except Exception:  # noqa: BLE001
                    pass  # no sha1sum on the NAS — proceed
            job.line(f"{label}: installing with qpkg_cli -m {fpath}")
            try:
                rcq, outq, errq = h.run(
                    "command -v qpkg_cli >/dev/null 2>&1 && "
                    f"qpkg_cli -m {shlex.quote(fpath)} || echo NO_QPKG_CLI",
                    timeout=1800,
                )
                if "NO_QPKG_CLI" in outq:
                    job.line(
                        f"{label}: qpkg_cli not available on this QTS version — "
                        f"the file is at {fpath}; install it via "
                        "App Center → Install Manually"
                    )
                    rc = rc or 2
                elif rcq != 0:
                    for ln in (outq + errq).splitlines():
                        if ln.strip():
                            job.line(ln)
                    job.line(f"{label}: qpkg_cli exited {rcq}")
                    rc = rc or rcq
                else:
                    for ln in outq.splitlines():
                        if ln.strip():
                            job.line(ln)
                    job.line(f"{label}: installed {src['version']}")
            except Exception as exc:  # noqa: BLE001
                job.line(f"{label}: install failed: {exc}")
                rc = rc or 1
        return rc

    def _catalog(self, h):
        """The local qpkgcenter cache App Center maintains, if present."""
        try:
            rc, out, _ = h.run(f"cat {LOCAL_CATALOG} 2>/dev/null", timeout=30)
            if rc == 0 and "<plugins>" in out:
                return parse_catalog(out)
        except Exception:  # noqa: BLE001
            pass
        return None

    def _installed_qpkgs(self) -> dict:
        """{internalName: (install_path, version, display_name)}."""
        out: dict = {}
        try:
            h = ssh_mod.SSHHost(self.host)
            rc, lst, _ = h.run(QPKG_LIST_CMD, timeout=30)
            if rc == 0:
                for line in lst.splitlines():
                    parts = line.split("|")
                    if len(parts) >= 4:
                        out[parts[0]] = (parts[1], parts[2], parts[3])
        except Exception:  # noqa: BLE001
            pass
        return out

    def _qpkg_sources(self, installed: dict, catalog, arch: str) -> dict:
        """{internal: {version, url, checksum, origin}} — an external feed
        (Plex ships ahead of the catalog) first, then the App Center cache."""
        out: dict = {}
        for internal, (_path, _qcur, disp) in installed.items():
            feed = qpkg_feeds.feed_source(internal, disp, arch)
            if feed and feed.get("version"):
                out[internal] = {
                    "version": feed["version"],
                    "url": feed.get("url"),
                    "checksum": feed.get("checksum"),
                    "origin": "plex feed",
                }
                continue
            entry = (catalog or {}).get(internal)
            if entry and entry.get("version"):
                loc = pick_location(entry["locations"], arch)
                out[internal] = {
                    "version": entry["version"],
                    "url": loc,
                    "checksum": None,
                    "origin": "app center" + ("" if loc else f" — no {arch} build"),
                }
        return out

    def verify(self, job, names: list[str], remaining: list) -> tuple[bool, str]:
        rem_names = {i.name for i in remaining}
        bits: list[str] = []
        ok = True
        if not names:  # all mode: qpkgs judged from the refreshed listing
            qrem = [i for i in remaining if i.kind == "qpkg" and i.updatable]
            if qrem:
                ok = False
                bits.append(f"{len(qrem)} qpkg(s) still updatable")
            else:
                bits.append("no qpkgs pending")
            bits.append("firmware verification deferred until reboot")
            return (ok, "; ".join(bits))
        if "QTS firmware" in names:
            bits.append("firmware verification deferred until reboot")
        others = [n for n in names if n != "QTS firmware"]
        if others:
            stragglers = [n for n in others if n in rem_names]
            if stragglers:
                ok = False
                bits.append(f"still updatable after upgrade: {', '.join(stragglers)}")
            else:
                bits.append(f"{len(others)}/{len(others)} qpkg(s) updated")
        return (ok, "; ".join(bits) or "nothing to verify")