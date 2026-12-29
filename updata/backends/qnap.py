"""QNAP backend — QTS / QuTS hero firmware-level updates.

Check:
  - current firmware via `getcfg system version` (fallbacks: uLinux.conf,
    and /etc/default_config/uLinux.conf on QuTS hero h5.3+ where /etc/config
    is a sync symlink)
  - latest release in the same series from QNAP's live-update XML — both
    catalog URLs are stored on the NAS (uLinux.conf keys), same source the
    QTS web UI uses, but the NAS runs ONE edition: /etc/QTS_ZFS marks the
    ZFS/hero systems, and the matching catalog decides which image the
    flash accepts (a hero image on a standard NAS is FW035 "edition
    mismatched")

Upgrade (official QNAP SSH procedure):
    ln -sf /mnt/HDA_ROOT/update /mnt/update
    /etc/init.d/update.sh <firmware>.img
    reboot
The image is always downloaded by the backend itself — the live-update
XML carries per-model downloadURL mirrors, wget on the NAS stages the
zip under <volume>/.updata, unzip extracts the .img, and a successful
flash cleans both up. The app expands *Update all* into the last check's
listed item names, so the step normally arrives as an explicit selection;
an empty selection (a host that was never checked) re-derives.

qpkg installs run through `qpkg_cli -m` (/sbin/qpkg_cli, present on
QuTS hero 5.2.11+) — it queues the install in qpkgd and returns at
once, so the backend polls the registry until the versions move. The
catalog <location> serves a zip wrapping the real .qpkg; the backend
extracts it first (a bare .qpkg, e.g. from the Plex feed, installs
as-is). Without qpkg_cli the file stays staged and the job points at
App Center → Install Manually.
"""

import re
import shlex
import time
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
from . import Backend, CheckResult, DockerSockGuard, UpdateItem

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
XML_HERO_CMD = 'getcfg system "Hero Live Update XML"'
XML_QTS_CMD = 'getcfg system "QTS Live Update XML"'
# /etc/QTS_ZFS is the marker update.sh itself keys on for the hero edition;
# both catalog URLs sit in uLinux.conf regardless, so the edition decides
# which one the flash will accept (v0.81.0: hero-first flashed a hero image
# onto a standard QTS NAS — FW035 "firmware edition mismatched")
EDITION_CMD = "test -f /etc/QTS_ZFS && echo hero || echo qts"
SERIES_BUILD = 'getcfg system "FW_VERSION_SERIES"'

# update.sh hands the flash to a background worker and exits at once — even
# when QTS rejects the image. The worker records a rejection in
# /tmp/update_error_code (+ update_error_log); poll for the verdict.
FLASH_ERROR_POLLS = 4
FLASH_ERROR_WAIT = 5

# QTS error markers the flash worker writes on a rejection
FLASH_ERR_CODE = "/tmp/update_error_code"
FLASH_ERR_LOG = "/tmp/update_error_log"

# qpkg_cli -m queues the install in qpkgd and returns at once — poll the
# registry until the versions move (a small app lands in under a minute;
# the window is generous for big ones)
QPKG_WAIT_INTERVAL = 10
QPKG_WAIT_TIMEOUT = 300

VERSION_RE = re.compile(r"\b(\d+\.\d+\.\d+(?:\.\d+)?)\b")


def version_key(v: str):
    return tuple(int(x) for x in re.split(r"[.\-]", v) if x.isdigit())


def version_gt(src: str, cur: str) -> bool:
    """True when src is a strictly newer release than cur.

    The qpkg registry can record a coarser version than a vendor feed —
    Plex's qpkg.conf says 1.43.6 while the Plex feed reports
    1.43.6.11212-fa660d0cd for the very build already installed. When the
    leading components match, the longer version only carries extra build
    metadata — the same release — so it is not "newer"; only a differing
    leading component makes it an update.
    """
    sk = version_key(src)
    ck = version_key(cur)
    n = min(len(sk), len(ck))
    if n and sk[:n] == ck[:n]:
        return False
    return sk > ck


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


def firmware_release(xml_text: str, model: str):
    """The XML's entry for one model: {version, build, urls} or None.

    The live-update XML is a per-model catalog — each <model> block
    carries the model's current release and its mirror download URLs.
    Match on modelName / internalModelName, or a token of the comma
    list in productName (the marketing model number can differ from
    the internal name the NAS reports). XMLs without model blocks
    (older formats) return None.
    """
    if not model:
        return None
    for block in re.findall(r"<model>(.*?)</model>", xml_text, re.S):
        names = set()
        for tag in ("modelName", "internalModelName"):
            m = re.search(rf"<{tag}>(.*?)</{tag}>", block)
            if m:
                names.add(m.group(1).strip())
        pn = re.search(r"<productName>(.*?)</productName>", block)
        if pn:
            names |= {t.strip() for t in pn.group(1).split(",")}
        if model not in names:
            continue
        fw = re.search(r"<firmware>(.*?)</firmware>", block, re.S)
        if not fw:
            continue
        body = fw.group(1)
        ver = re.search(r"<version>(.*?)</version>", body)
        build = re.search(r"<buildNumber>(.*?)</buildNumber>", body)
        urls = re.findall(r"<downloadURL>(.*?)</downloadURL>", body)
        if ver and urls:
            return {"version": ver.group(1).strip(),
                    "build": build.group(1).strip() if build else "",
                    "urls": [u.strip() for u in urls]}
    return None


class QnapBackend(Backend, DockerSockGuard):
    type_name = "qnap"
    # check() cannot see a pending reboot — update.sh's flag lives on the
    # job — so a qnap check must not erase a flagged reboot (v0.81.0)
    detects_reboot = False

    def _first(self, h, cmds, job):
        for cmd in cmds:
            try:
                rc, out, _ = h.run(cmd, timeout=20)
                if rc == 0 and out.strip():
                    return out.strip().splitlines()[0].strip()
            except Exception:  # noqa: BLE001
                continue
        return None

    def _edition(self, h, job) -> str:
        """hero | qts — the running edition. /etc/QTS_ZFS is the marker
        update.sh itself keys on (a ZFS/hero system carries it)."""
        try:
            _, out, _ = h.run(EDITION_CMD, timeout=10)
            return "hero" if "hero" in out.strip().lower() else "qts"
        except Exception:  # noqa: BLE001
            return "qts"

    def _xml_url(self, h, job):
        """(url, edition) — the live-update XML matching the NAS edition.
        Both catalog URLs are stored on the NAS regardless of edition; the
        QTS web UI picks by edition, and so must we: a hero image flashed
        onto a standard NAS is rejected FW035 (v0.81.0)."""
        edition = self._edition(h, job)
        hero = qts = ""
        try:
            _, ho, _ = h.run(XML_HERO_CMD, timeout=10)
            hero = ho.strip()
        except Exception:  # noqa: BLE001
            pass
        try:
            _, qo, _ = h.run(XML_QTS_CMD, timeout=10)
            qts = qo.strip()
        except Exception:  # noqa: BLE001
            pass
        url = (hero if edition == "hero" else qts) or \
              (qts if edition == "hero" else hero)
        job.line(f"NAS edition: {edition} — live-update XML: {url or '(none)'}")
        return url, edition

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

        # latest firmware from QNAP live-update XML (URL stored on the NAS,
        # edition-matched — a standard NAS must not read the hero catalog)
        latest = None
        xml_url, _edition = self._xml_url(h, job)
        if not xml_url:
            series = self._first(h, [SERIES_BUILD], job)
            if series:
                xml_url = f"https://update.qnap.com/QTS_FW_{series}.0.xml"
        if xml_url and xml_url.startswith("http"):
            job.line(f"fetching live-update XML: {xml_url}")
            try:
                xml_text = _fetch(xml_url)
                # model-aware first: the XML is a per-model catalog and
                # the model's block carries its release (and, for the
                # upgrade path, download mirrors); the series-wide scan
                # is the fallback for XMLs without model blocks
                rel = firmware_release(xml_text, model or "")
                latest = (rel["version"] if rel
                          else latest_in_series(xml_text, cur or ""))
            except Exception as exc:  # noqa: BLE001
                job.line(f"live-update XML fetch failed: {exc}")
        if latest:
            info["latest firmware"] = latest

        items: list[UpdateItem] = []
        if cur:
            updatable = bool(latest and version_gt(latest, cur))
            items.append(
                UpdateItem(
                    name="QTS firmware",
                    old_version=cur,
                    new_version=latest or "?",
                    origin="qnap firmware",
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
                and version_gt(src["version"], qcur)
            )
            # only apps with a pending update are listed — the table is an
            # update list, and installed-and-current apps are just noise
            if not updatable:
                continue
            items.append(
                UpdateItem(
                    name=disp or internal,
                    old_version=qcur,
                    new_version=src["version"],
                    origin=src["origin"],
                    kind="qpkg",
                    updatable=updatable,
                )
            )

        return CheckResult(items=items, info=info)

    def upgrade(self, job, names: list[str]) -> None:
        h = ssh_mod.SSHHost(self.host)
        all_mode = not names
        # all-mode (empty selection) re-derives everything; the app
        # expands "Update all" into the last check's listed item names
        # before it gets here (v0.75.0), so all-mode only happens for a
        # host that was never checked
        fw_selected = all_mode or "QTS firmware" in names
        qpkg_selected = [] if all_mode else [n for n in names if n != "QTS firmware"]
        # docker.sock guard (v0.78.0): a Container Station qpkg upgrade can
        # restart the NAS's dockerd — same stale-socket trap as apt hosts
        sock_before = self._sock_id(h)
        rcs: list[int] = []
        if fw_selected:
            rcs.append(self._upgrade_firmware(job, h))
        if qpkg_selected or all_mode:
            rcs.append(self._upgrade_qpkgs(job, h, all_mode, qpkg_selected))
        job.rc = next((r for r in rcs if r != 0), 0)
        self._sock_guard(job, h, sock_before)

    def _upgrade_firmware(self, job, h) -> int:
        job.line("QNAP firmware update (official SSH procedure)")
        try:
            h.stream("ln -sf /mnt/HDA_ROOT/update /mnt/update", job.line)
        except Exception as exc:  # noqa: BLE001
            job.line(f"ln -sf failed: {exc}")

        # auto-download: the live-update XML carries per-model download
        # mirrors — wget on the NAS stages the zip, unzip extracts the
        # .img, and the flash consumes both (same pattern as the qpkg
        # downloads)
        model = self._first(h, MODEL_CMDS, job)
        cur = self._first(h, VERSION_CMDS, job)
        xml_url, edition = self._xml_url(h, job)
        if not xml_url:
            series = self._first(h, [SERIES_BUILD], job)
            if series:
                xml_url = f"https://update.qnap.com/QTS_FW_{series}.0.xml"
        if not (xml_url and xml_url.startswith("http")):
            job.line("no live-update XML URL on the NAS — update via the "
                     "QTS web UI")
            return 2
        try:
            xml_text = _fetch(xml_url)
        except Exception as exc:  # noqa: BLE001
            job.line(f"live-update XML fetch failed: {exc}")
            return 2
        rel = firmware_release(xml_text, model or "")
        if not rel:
            job.line(f"model {model or '?'} not in the live-update XML — "
                     "no download mirror for this model; update via the "
                     "QTS web UI")
            return 2
        if cur and not version_gt(rel["version"], cur):
            job.line(f"firmware already current ({cur}) — nothing to flash")
            return 0

        _, volout, _ = h.run(
            "ls -d /share/CACHEDEV*_DATA 2>/dev/null | head -1")
        vol = volout.strip() or "/share/CACHEDEV1_DATA"
        dl = f"{vol}/.updata"
        tag = f"-h{rel['version']}" if edition == "hero" else f"-{rel['version']}"
        base = (f"{model or 'qnap'}_{rel['build']}{tag}" if rel["build"]
                else f"{model or 'qnap'}{tag}")
        fpath = f"{dl}/{base}.zip"
        build_note = f" (build {rel['build']})" if rel["build"] else ""
        job.line(f"downloading {rel['version']}{build_note} -> {fpath}")
        ok = False
        for url in rel["urls"]:
            try:
                _, out, _ = h.run(
                    f"mkdir -p {shlex.quote(dl)} && "
                    f"wget -q -O {shlex.quote(fpath)} {shlex.quote(url)} "
                    "&& echo DL_OK || echo DL_FAIL",
                    timeout=1800,
                )
            except Exception as exc:  # noqa: BLE001
                job.line(f"mirror failed: {url} ({exc})")
                continue
            if "DL_OK" in out:
                ok = True
                break
            job.line(f"mirror failed: {url}")
        if not ok:
            job.line("download failed — every mirror refused; update via "
                     "the QTS web UI")
            return 2

        # the zip wraps the .img — extract when unzip is available, else
        # hand the zip to update.sh as-is. Entry paths are checked first
        # (Zip Slip: reject ../ and absolute entries) so a malicious feed
        # can't write outside the staging dir.
        img_path = fpath
        try:
            _, ex, _ = h.run(
                f"if command -v unzip >/dev/null 2>&1 && command -v zipinfo >/dev/null 2>&1; then "
                f"bad=$(zipinfo -1 {shlex.quote(fpath)} 2>/dev/null | grep -E '^\\.\\.|^/|/\\.\\./' | head -1); "
                f"if [ -n \"$bad\" ]; then echo EX_BAD; "
                f"elif unzip -o -q {shlex.quote(fpath)} -d {shlex.quote(dl)}; then echo EX_OK; "
                f"else echo EX_FAIL; fi; else echo EX_FAIL; fi",
                timeout=300,
            )
            if "EX_BAD" in ex:
                job.line("zip has an unsafe entry path — flashing the zip as-is")
            elif "EX_OK" in ex:
                _, ls, _ = h.run(
                    f"ls {shlex.quote(dl)}/*.img 2>/dev/null | head -1")
                found = ls.strip()
                if found:
                    img_path = found
                    job.line(f"extracted {found}")
                else:
                    job.line("no .img inside the zip — flashing the zip as-is")
            else:
                job.line("unzip unavailable — flashing the zip as-is")
        except Exception:  # noqa: BLE001
            pass
        return self._flash(job, h, img_path, cleanup=(fpath, img_path))

    def _flash(self, job, h, img, cleanup=()) -> int:
        """update.sh + the reboot flag; cleanup removes staged downloads."""
        job.line(f"flashing: /etc/init.d/update.sh {img}")
        # a previous attempt's markers would read as this one's verdict
        try:
            h.run(f"rm -f {FLASH_ERR_CODE} {FLASH_ERR_LOG}", timeout=10)
        except Exception:  # noqa: BLE001
            pass
        rc = h.stream(f"/etc/init.d/update.sh {shlex.quote(img)}", job.line)
        job.line(f"update.sh exited with {rc}")
        if rc == 0:
            # update.sh exits at once — the background worker writes the
            # verdict (or nothing). Poll the error markers: FW035 "edition
            # mismatched" and friends were silent successes otherwise.
            err_code = ""
            for i in range(FLASH_ERROR_POLLS):
                try:
                    _, co, _ = h.run(
                        f"cat {FLASH_ERR_CODE} 2>/dev/null", timeout=10)
                    err_code = co.strip()
                    if err_code and err_code != "0":
                        break
                except Exception:  # noqa: BLE001
                    pass
                if i < FLASH_ERROR_POLLS - 1:
                    time.sleep(FLASH_ERROR_WAIT)
            if err_code and err_code != "0":
                err_log = ""
                try:
                    _, lo, _ = h.run(
                        f"cat {FLASH_ERR_LOG} 2>/dev/null", timeout=10)
                    err_log = lo.strip()
                except Exception:  # noqa: BLE001
                    pass
                job.line(f"flash REJECTED by QTS — error code {err_code}"
                         + (f": {err_log}" if err_log else ""))
                job.line("the NAS did not flash — fix the cause and update "
                         "again")
                rc = int(err_code) if err_code.isdigit() else 35
            else:
                job.reboot_required = True
                job.line(
                    "flash complete — the NAS needs a reboot "
                    "(run `reboot` over SSH, or use the reboot button once it lands)"
                )
        for p in dict.fromkeys(cleanup):
            try:
                h.run(f"rm -f {shlex.quote(p)}", timeout=30)
            except Exception:  # noqa: BLE001
                pass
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
            if not all_mode and not (internal in selected or disp in selected):
                continue
            # the version compare runs in both modes: a selection that
            # aged — the app upgraded it elsewhere, or the list is older
            # than the upgrade — must not reinstall or downgrade. apt's
            # --only-upgrade and HA's entity-state check self-guard the
            # same way; names mode was the one backend path that didn't.
            if qcur and version_gt(src["version"], qcur):
                targets.append(internal)
        if not targets:
            job.line("no qpkg updates to apply")
            return 0

        # qpkg_cli probe — the old combined `command -v X && X || echo NO`
        # form conflated "X failed" with "X missing": a failed install
        # printed NO_QPKG_CLI and the job misreported it as "not available
        # on this QTS version" (the QuTS hero 5.2.11 false negative)
        _, cliout, _ = h.run(
            "command -v qpkg_cli >/dev/null 2>&1 && echo YES || echo NO",
            timeout=15)
        has_cli = "YES" in cliout

        rc = 0
        queued: list[tuple[str, str, str, str]] = []  # (internal, old, want, zip)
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
            # the catalog <location> serves a zip wrapping the real .qpkg
            # (verified on QuTS hero 5.2.11) — extract when it is one; a
            # bare .qpkg (Plex feed) fails the unzip and installs as-is.
            # Entry paths are checked first (Zip Slip: reject ../ and
            # absolute entries) so a feed can't write outside the dir.
            inner = fpath
            try:
                _, ex, _ = h.run(
                    f"if command -v unzip >/dev/null 2>&1 && command -v zipinfo >/dev/null 2>&1; then "
                    f"bad=$(zipinfo -1 {shlex.quote(fpath)} 2>/dev/null | grep -E '^\\.\\.|^/|/\\.\\./' | head -1); "
                    f"if [ -n \"$bad\" ]; then echo EX_BAD; "
                    f"elif unzip -o -q {shlex.quote(fpath)} -d {shlex.quote(dl)}; then echo EX_OK; "
                    f"else echo EX_FAIL; fi; else echo EX_FAIL; fi",
                    timeout=300,
                )
                if "EX_BAD" in ex:
                    job.line(f"{label}: zip has an unsafe entry path — "
                             "installing the file as-is")
                elif "EX_OK" in ex:
                    # the glob must exclude the downloaded zip itself — it
                    # shares the {internal}_{version}.qpkg naming and sorts
                    # first, so head -1 would feed the zip back to qpkg_cli
                    _, ls, _ = h.run(
                        f"find {shlex.quote(dl)} -maxdepth 2 "
                        f"-name {shlex.quote(internal + '_*.qpkg')} "
                        f"2>/dev/null | grep -vxF -e {shlex.quote(fpath)} "
                        "| head -1")
                    found = ls.strip()
                    if found:
                        inner = found
                        job.line(f"{label}: extracted {found}")
                elif src["origin"].startswith("app center"):
                    # a catalog download is always a zip — EX_FAIL means it
                    # isn't one, or the volume ran out of space mid-write
                    job.line(f"{label}: unzip failed — not a zip, or the "
                             "volume is full; installing the file as-is")
            except Exception as exc:  # noqa: BLE001
                job.line(f"{label}: unzip step skipped: {exc}")
            job.line(f"{label}: installing with qpkg_cli -m {inner}")
            if not has_cli:
                job.line(
                    f"{label}: qpkg_cli not available on this QTS version — "
                    f"the file is at {inner}; install it via "
                    "App Center → Install Manually"
                )
                rc = rc or 2
                continue
            try:
                rcq, outq, errq = h.run(
                    f"qpkg_cli -m {shlex.quote(inner)}", timeout=1800)
                if rcq != 0:
                    for ln in (outq + errq).splitlines():
                        if ln.strip():
                            job.line(ln)
                    job.line(f"{label}: qpkg_cli exited {rcq}")
                    rc = rc or rcq
                    continue
                for ln in outq.splitlines():
                    if ln.strip():
                        job.line(ln)
                job.line(f"{label}: queued {src['version']}")
                queued.append((internal, qcur or "", src["version"], fpath))
            except Exception as exc:  # noqa: BLE001
                job.line(f"{label}: install failed: {exc}")
                rc = rc or 1
        if queued:
            rc = rc or self._wait_qpkg_installs(job, h, queued)
        return rc

    def _wait_qpkg_installs(self, job, h, queued) -> int:
        """qpkg_cli -m queues the install in qpkgd and returns at once —
        poll the registry until each version moves (or the window closes).
        """
        pending = list(queued)
        seen: dict[str, str] = {}
        deadline = time.monotonic() + QPKG_WAIT_TIMEOUT
        while True:
            still = []
            for internal, old, want, zpath in pending:
                cmd = (
                    f"got=$(/sbin/getcfg {shlex.quote(internal)} Version -d '' "
                    "-f /etc/config/qpkg.conf 2>/dev/null | head -1); "
                    f'echo "$got|{shlex.quote(old)}|{shlex.quote(want)}"'
                )
                _, out, _ = h.run(cmd, timeout=30)
                parts = out.strip().split("|") if out.strip() else []
                got = parts[0].strip() if parts else ""
                if got:
                    seen[internal] = got
                if got == want or (got and got != old and version_gt(got, old)):
                    job.line(f"{internal}: installed {got}")
                    try:
                        h.run(f"rm -f {shlex.quote(zpath)}", timeout=30)
                    except Exception:  # noqa: BLE001
                        pass
                else:
                    still.append((internal, old, want, zpath))
            pending = still
            if not pending or time.monotonic() >= deadline:
                break
            time.sleep(QPKG_WAIT_INTERVAL)
        rc = 0
        for internal, _old, _want, _zpath in pending:
            job.line(
                f"{internal}: still {seen.get(internal, '?')} after "
                f"{QPKG_WAIT_TIMEOUT}s — qpkgd may still be working; "
                "check App Center"
            )
            rc = 1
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