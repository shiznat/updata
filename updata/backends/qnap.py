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

from .. import ssh as ssh_mod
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
            job.rc = 2
            return

        job.line(f"checking for image at {img}")
        _, out, _ = h.run(f'[ -f {shlex.quote(img)} ] && echo FOUND || echo MISSING')
        if "MISSING" in out:
            job.line(
                f"image not found at {img} — download from the QNAP Download Center, "
                "upload it to the NAS, then re-run"
            )
            job.rc = 2
            return

        job.line(f"flashing: /etc/init.d/update.sh {img}")
        rc = h.stream(f"/etc/init.d/update.sh {shlex.quote(img)}", job.line)
        job.rc = rc
        job.line(f"update.sh exited with {rc}")
        if rc == 0:
            job.reboot_required = True
            job.line(
                "flash complete — the NAS needs a reboot "
                "(run `reboot` over SSH, or use the reboot button once it lands)"
            )

    def verify(self, job, names: list[str], remaining: list) -> tuple[bool, str]:
        # Firmware only takes effect after the reboot; the reboot job's
        # post-reboot check re-reads the version from getcfg.
        return (True, "firmware verification deferred until reboot")