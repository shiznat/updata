"""Home Assistant backend — Core, HAOS, Supervisor, add-ons, Marketplace
repos and device firmware via the HA Core REST API's ``update.*`` entities.

HAOS runs a Supervisor that manages everything below HA Core, but the
Supervisor API is isolated on its internal Docker network and HA Core's
``/api/hassio/*`` proxy blocks external callers — so those endpoints 401 a
long-lived token. HA Core itself, however, exposes every updatable component
as an ``update.*`` entity, readable and installable through the Core REST API
with the same Bearer token:

  * check():   ``GET /api/states``, filter the ``update.*`` entities,
               categorize them (core / addon / marketplace / firmware /
               integration) and list the ones carrying an update (state
               == "on").
  * upgrade(): ``POST /api/services/update/install`` on the selected entities.
  * verify():  re-read and report what is still pending — installs apply
               asynchronously inside Home Assistant.

Categories: the three supervisor-managed components (Supervisor, Core, OS) by
their fixed entity ids; Marketplace repos (a release_url — the built-in
Marketplace integration, HACS from HA 2026.11, exposes one update entity per
installed repo); add-ons (a title, no release_url); device firmware
(``device_class: firmware``); and anything else — an integration-provided
update entity, e.g. the Plex server's — as ``integration``. A Core or
container install without a Supervisor simply exposes fewer entities; the
running HA version still comes from ``/api/`` for the info panel.
"""

import json
import time
import urllib.request
from datetime import datetime, timezone

from . import (Backend, CheckResult, UpdateItem, OS_ENTITY_ID)
from updata.hosts import ha_port

# The three supervisor-managed components, by their fixed update entity id.
CORE_ENTITIES = {
    "update.home_assistant_supervisor_update": "Supervisor",
    "update.home_assistant_core_update": "Home Assistant Core",
    "update.home_assistant_operating_system_update": "Home Assistant OS",
}
# category -> origin label carried on each UpdateItem
_ORIGIN = {
    "core": "home assistant",
    "addon": "haos add-on",
    "marketplace": "marketplace",
    "firmware": "device firmware",
    "integration": "integration",
}
# category -> info-panel label
_INFO_LABEL = {
    "core": "Core/Supervisor/OS",
    "addon": "Add-ons",
    "marketplace": "Marketplace",
    "firmware": "Device firmware",
    "integration": "Integrations",
}


def _http_req(url: str, token: str | None = None, method: str = "GET",
              timeout: int = 12, body: str | None = None) -> str:
    headers = {"User-Agent": "updata", "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if body is not None:
        headers["Content-Type"] = "application/json"
    data = body.encode("utf-8") if isinstance(body, str) else body
    if method == "POST" and data is None:
        data = b""
    req = urllib.request.Request(url, headers=headers, method=method, data=data)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def _http_get(url: str, token: str | None = None, timeout: int = 12) -> str:
    return _http_req(url, token, "GET", timeout)


def _http_post(url: str, token: str | None = None, timeout: int = 12,
               body: str | None = None) -> str:
    return _http_req(url, token, "POST", timeout, body)


def _vkey(v: str) -> tuple:
    """Sortable key for a dotted version like 2026.12.4."""
    parts = []
    for chunk in str(v).split("."):
        digits = "".join(ch for ch in chunk if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def ha_current_version(host) -> str | None:
    """Running HA version. Tries the API-root manifest, then /api/config."""
    base = "http://%s:%d" % (host.host, ha_port(host))
    token = getattr(host, "token", None) or None
    try:
        d = json.loads(_http_get(base + "/api/", token))
        v = (d.get("manifest") or {}).get("version") or d.get("version")
        if v:
            return str(v)
    except Exception:  # noqa: BLE001
        pass
    try:
        d = json.loads(_http_get(base + "/api/config", token))
        v = d.get("version")
        if isinstance(v, dict):
            v = v.get("version")
        if v:
            return str(v)
    except Exception:  # noqa: BLE001
        pass
    return None


def _last_changed_epoch(s: dict) -> float | None:
    """Epoch seconds of a state object's ``last_changed``, or None.

    The core update entity is recreated when Core boots, so its
    last_changed is the boot time — the restart evidence a token-only
    check can see, no SSH needed (v0.84.0).
    """
    raw = str(s.get("last_changed") or "")
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _categorize(entity_id: str, attrs: dict) -> str:
    """core / addon / marketplace / firmware / integration.

    Supervisor/Core/OS have fixed entity ids; device firmware carries
    ``device_class: firmware``; a release_url marks a Marketplace repo (the
    built-in Marketplace integration — HACS from HA 2026.11 — exposes one
    update entity per installed repo); a title without a release_url is an
    add-on; anything else is an integration-provided update entity (e.g.
    the Plex server's).
    """
    if entity_id in CORE_ENTITIES:
        return "core"
    if attrs.get("device_class") == "firmware":
        return "firmware"
    if attrs.get("release_url") is not None:
        return "marketplace"
    if attrs.get("title"):
        return "addon"
    return "integration"


class HaBackend(Backend):
    type_name = "ha"
    # v0.82.0: the phase-1 wait window — class attributes so tests can
    # shrink them (same pattern as DockerSockGuard's wait_tries)
    wait_timeout: float = 300.0
    wait_interval: float = 5.0

    def __init__(self, host):
        super().__init__(host)
        self._token = getattr(host, "token", None) or None
        self._base = "http://%s:%d" % (host.host, ha_port(host))

    def _states(self, job):
        """GET /api/states -> list of state dicts, or None on failure."""
        try:
            raw = _http_get(self._base + "/api/states", self._token, timeout=25)
            return json.loads(raw)
        except Exception as exc:  # noqa: BLE001
            job.line("HA API states lookup failed: %s" % exc)
            return None

    # -- check ----------------------------------------------------------
    def check(self, job) -> CheckResult:
        states = self._states(job)
        if states is None:
            return CheckResult(
                error="HA API unreachable or returned no states "
                      "(check the address and token)")
        ups = [s for s in states if isinstance(s, dict)
               and str(s.get("entity_id", "")).startswith("update.")]
        # v0.84.0: when did Core last boot? The core update entity is
        # recreated on every boot, so its last_changed is the evidence a
        # check uses to clear a stale restart-pending flag.
        core_booted = None
        for s in ups:
            if s.get("entity_id") == "update.home_assistant_core_update":
                core_booted = _last_changed_epoch(s)
                break
        # v0.95.1: the OS entity's installed version, read regardless of
        # state — drop detection needs it to tell an applied OS update
        # from a transient off flicker.
        os_installed = None
        for s in ups:
            if s.get("entity_id") == OS_ENTITY_ID:
                iv = str((s.get("attributes") or {}).get("installed_version")
                         or "")
                os_installed = iv or None
                break
        items: list[UpdateItem] = []
        counts: dict[str, int] = {}
        for s in ups:
            eid = s["entity_id"]
            a = s.get("attributes") or {}
            cat = _categorize(eid, a)
            counts[cat] = counts.get(cat, 0) + 1
            if s.get("state") != "on":
                continue
            iv = str(a.get("installed_version") or "?")
            lv = str(a.get("latest_version") or "")
            if not lv or iv == lv:
                continue
            label = CORE_ENTITIES.get(eid) or a.get("title") or eid
            job.line("%s update: %s -> %s" % (label, iv, lv))
            items.append(UpdateItem(
                name=eid,
                old_version=iv,
                new_version=lv,
                origin=_ORIGIN[cat],
                kind="ha",
                # release_url is the blog post / release page the entity
                # carries — the host page renders it as a changelog link
                url=str(a.get("release_url") or ""),
                # v0.84.1: the canonical category — drop detection uses it
                # to tell restart-worthy drops (core/marketplace/integration)
                # from container/device ones (addon/firmware)
                cat=cat,
            ))
        items.sort(key=lambda i: (i.origin, i.name))
        info: dict[str, str] = {}
        cur = ha_current_version(self.host)
        if cur:
            info["HA version"] = cur
            job.line("running HA %s" % cur)
        for cat in ("core", "addon", "marketplace", "firmware", "integration"):
            if counts.get(cat):
                info[_INFO_LABEL[cat]] = str(counts[cat])
        if not items:
            job.line("Home Assistant stack is up to date")
        return CheckResult(items=items, info=info,
                           core_booted_at=core_booted,
                           os_installed=os_installed)

    # -- upgrade --------------------------------------------------------
    def upgrade(self, job, names: list[str]) -> None:
        # names are the update entity ids (the UpdateItem.name). An empty
        # selection is all-mode (fleet upgrade): apply everything pending.
        states = self._states(job)
        if states is None:
            job.line("HA API unreachable for updates — apply them in Home "
                     "Assistant (Settings -> System -> Updates)")
            job.rc = 0
            return
        up = {s["entity_id"]: s for s in states if isinstance(s, dict)
              and str(s.get("entity_id", "")).startswith("update.")}
        if not names:
            targets = [eid for eid, s in up.items() if s.get("state") == "on"]
        else:
            targets = [n for n in names
                       if n in up and up[n].get("state") == "on"]
        if not targets:
            job.line("no matching update entities — already up to date, or "
                     "apply them in Home Assistant")
            job.rc = 0
            return
        # v0.82.0: two phases. The supervisor-managed components (core /
        # supervisor / OS) restart Core when their install completes, and
        # HA's update.install service dispatches every target in parallel
        # (asyncio.gather in helpers/service.py) — so a marketplace download
        # still in flight when Core cycles dies with it. Phase 1 fires
        # everything else and waits for it to clear; phase 2 fires the
        # restart-risk group alone.
        core_ids = set(CORE_ENTITIES)
        phase1 = [t for t in targets if t not in core_ids]
        phase2 = [t for t in targets if t in core_ids]
        ok = True
        if phase1:
            ok = self._install(job, phase1, "non-core" if phase2 else "")
            if phase2:
                self._wait_cleared(job, phase1)
        if phase2:
            ok = self._install(job, phase2,
                               "core/supervisor" if phase1 else "") and ok
        job.rc = 0 if ok else 1

    def _install(self, job, targets, label) -> bool:
        """One update.install POST; `label` describes the group for the log.
        Returns False if the request failed, so the job rc reflects it."""
        body = json.dumps({"entity_id": targets})
        what = (label + " ") if label else ""
        try:
            _http_post(self._base + "/api/services/update/install",
                       self._token, timeout=25, body=body)
            job.line("requested update.install on %d %sentit%s: %s"
                     % (len(targets), what,
                        "y" if len(targets) == 1 else "ies",
                        ", ".join(targets)))
            return True
        except Exception as exc:  # noqa: BLE001
            job.line("update.install request failed: %s" % exc)
            return False

    def _wait_cleared(self, job, targets):
        """Poll /api/states until the phase-1 entities stop carrying updates,
        so the core install's restart can't kill an in-flight download. A
        straggler at the timeout proceeds anyway — a killed download is
        harmless: it re-appears as pending on the next check."""
        job.line("waiting for %d non-core update%s to apply before Core ..."
                 % (len(targets), "y" if len(targets) == 1 else "ies"))
        deadline = time.time() + self.wait_timeout
        while True:
            time.sleep(self.wait_interval)
            states = self._states(job)
            pending = None
            if states is not None:
                pending = []
                for s in states:
                    eid = s.get("entity_id")
                    if eid in targets and s.get("state") == "on":
                        a = s.get("attributes") or {}
                        iv = str(a.get("installed_version") or "?")
                        lv = str(a.get("latest_version") or "")
                        if lv and iv != lv:
                            pending.append(eid)
            if pending is not None and not pending:
                job.line("non-core updates applied — proceeding with Core")
                return
            if time.time() >= deadline:
                job.line("still pending after %ds: %s — proceeding with Core "
                         "anyway; the next check re-lists them"
                         % (round(self.wait_timeout),
                            ", ".join(pending or ["(no /api/states answer)"])))
                return

    def verify(self, job, names: list[str], remaining: list) -> tuple[bool, str]:
        # Home Assistant applies installs asynchronously, so a re-check right
        # after the request can still list them — report, don't fail.
        if not remaining:
            return (True, "verified — no pending updates remain")
        return (True, "updates requested; Home Assistant applies them "
                      "asynchronously — still pending at re-check: "
                      + ", ".join(i.name for i in remaining))

    # -- core restart (v0.77.0) -------------------------------------------
    def core_restart(self, job) -> tuple[bool, str]:
        """Restart the Core container — the light reboot path.

        ``homeassistant.restart`` tells Core to shut down; the Supervisor
        brings the container back. We prove it happened by watching the
        API go down and come back. Returns (verified, detail)."""
        url = self._base + "/api/services/homeassistant/restart"
        try:
            _http_post(url, self._token, timeout=25, body="{}")
        except Exception as exc:  # noqa: BLE001
            return (False, "restart request failed: %s" % exc)
        job.line("homeassistant.restart requested — waiting for Core to "
                 "cycle down")
        down = False
        for _ in range(12):  # up to ~60s for the API to stop answering
            time.sleep(5)
            try:
                _http_get(self._base + "/api/", self._token, timeout=5)
            except Exception:  # noqa: BLE001
                down = True
                break
        if not down:
            return (False, "the Core API never went down — the restart may "
                           "not have taken; check Core in HAOS")
        job.line("Core is cycling — waiting for it to come back")
        for _ in range(36):  # up to ~3 min for it to return
            time.sleep(5)
            try:
                _http_get(self._base + "/api/", self._token, timeout=5)
                return (True, "Core is back up")
            except Exception:  # noqa: BLE001
                continue
        return (False, "Core did not come back within 3 minutes — check it "
                       "manually in HAOS")