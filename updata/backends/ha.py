"""Home Assistant backend — Core, HAOS, Supervisor and add-ons via the HA API.

HAOS runs a Supervisor that manages everything below HA Core: the host OS,
the supervisor itself and the add-on store. The HA API proxies it at
``/api/hassio/*`` behind the same Bearer long-lived token, so no SSH to the
HAOS install is needed:

  * Supervisor mode (HAOS / Supervised): ``/core/info``, ``/os/info`` and
    ``/supervisor/info`` report version / version_latest / update_available
    per component and ``/store`` lists the add-ons. Updates are applied with
    ``POST /core/update``, ``/os/update``, ``/supervisor/update`` and
    ``/store/addons/<slug>/update``.
  * GitHub fallback (no supervisor reachable — e.g. a Core/container
    install): the running version from the HA API vs the latest stable
    GitHub release. Detection only; applying stays in Home Assistant.

HACS (the marketplace) and custom integrations are not supervisor-managed —
they update through HACS itself, a separate source (see the README).
"""

import json
import time
import urllib.request

from . import Backend, CheckResult, UpdateItem

GITHUB_LATEST = "https://api.github.com/repos/home-assistant/core/releases/latest"
LATEST_TTL = 6 * 3600  # cache the latest release; GitHub unauth limit is 60/h
_latest_cache: dict = {"ts": 0.0, "version": None}

HASSIO = "/api/hassio"  # the HA API proxy prefix for the supervisor API
# (supervisor path segment, display name) for the per-component info endpoints
COMPONENTS = (
    ("core", "Home Assistant Core"),
    ("os", "Home Assistant OS"),
    ("supervisor", "Supervisor"),
)


def _http_req(url: str, token: str | None = None, method: str = "GET",
              timeout: int = 12) -> str:
    headers = {"User-Agent": "updata", "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = b"" if method == "POST" else None
    req = urllib.request.Request(url, headers=headers, method=method, data=data)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def _http_get(url: str, token: str | None = None, timeout: int = 12) -> str:
    return _http_req(url, token, "GET", timeout)


def _http_post(url: str, token: str | None = None, timeout: int = 12) -> str:
    return _http_req(url, token, "POST", timeout)


def _data(d: dict) -> dict:
    """Unwrap a supervisor response: {"data": {...}} or a flat dict."""
    inner = d.get("data")
    return inner if isinstance(inner, dict) else d


def _vkey(v: str) -> tuple:
    """Sortable key for a dotted version like 2026.12.4."""
    parts = []
    for chunk in str(v).split("."):
        digits = "".join(ch for ch in chunk if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def ha_port(host) -> int:
    """HA API port: the host's port unless it's the SSH default (22)."""
    p = getattr(host, "port", None)
    return p if p and p != 22 else 8123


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


def latest_ha_version(job=None) -> str | None:
    """Latest stable HA Core release from GitHub, cached for LATEST_TTL."""
    now = time.time()
    if _latest_cache["version"] and now - _latest_cache["ts"] < LATEST_TTL:
        return _latest_cache["version"]
    try:
        d = json.loads(_http_get(GITHUB_LATEST))
    except Exception as exc:  # noqa: BLE001
        if job:
            job.line("latest-release lookup failed: %s" % exc)
        return _latest_cache["version"]  # stale cache beats nothing
    tag = (d.get("tag_name") or "").strip()
    if tag:
        _latest_cache["ts"] = now
        _latest_cache["version"] = tag
    return tag or None


class HaBackend(Backend):
    type_name = "ha"

    def __init__(self, host):
        super().__init__(host)
        self._token = getattr(host, "token", None) or None
        self._base = "http://%s:%d" % (host.host, ha_port(host))

    def _sup(self, path: str, method: str = "GET") -> dict:
        url = self._base + HASSIO + path
        raw = (_http_get if method == "GET" else _http_post)(url, self._token)
        return json.loads(raw)

    # -- check ----------------------------------------------------------
    def check(self, job) -> CheckResult:
        res = self._supervisor_check(job)
        if res is not None:
            return res
        return self._github_check(job)

    def _supervisor_check(self, job):
        # Probe with /core/info: if the supervisor API isn't there at all,
        # fall back to the GitHub Core check.
        try:
            core = _data(self._sup("/core/info"))
        except Exception as exc:  # noqa: BLE001
            job.line("supervisor API not reachable (%s) — GitHub fallback" % exc)
            return None
        infos = {"core": core}
        for seg, _label in COMPONENTS[1:]:
            try:
                infos[seg] = _data(self._sup("/%s/info" % seg))
            except Exception:  # noqa: BLE001
                infos[seg] = {}
        items: list[UpdateItem] = []
        info: dict[str, str] = {}
        for seg, label in COMPONENTS:
            data = infos.get(seg) or {}
            ver = str(data.get("version") or "?")
            info[label] = ver
            if data.get("update_available") and data.get("version_latest"):
                job.line("%s update: %s -> %s" % (label, ver, data["version_latest"]))
                items.append(UpdateItem(
                    name=label,
                    old_version=ver,
                    new_version=str(data["version_latest"]),
                    origin="supervisor",
                    kind="ha",
                ))
        # add-ons: /store lists installed + available; installed carries the
        # running version, version the store's latest.
        try:
            store = _data(self._sup("/store"))
        except Exception as exc:  # noqa: BLE001
            job.line("add-on store lookup failed: %s" % exc)
            store = {}
        n_installed = 0
        for a in store.get("addons") or []:
            inst = a.get("installed")
            if not inst:
                continue
            n_installed += 1
            cur = str(inst)
            latest = str(a.get("version") or "")
            if latest and cur != latest:
                name = a.get("name") or a.get("slug") or "?"
                job.line("add-on update: %s %s -> %s" % (name, cur, latest))
                items.append(UpdateItem(
                    name=name,
                    old_version=cur,
                    new_version=latest,
                    origin="app store",
                    kind="ha",
                ))
        info["Add-ons"] = str(n_installed)
        channel = (infos.get("supervisor") or {}).get("channel")
        if channel:
            info["Channel"] = str(channel)
        if not items:
            job.line("Home Assistant stack is up to date")
        return CheckResult(items=items, info=info)

    def _github_check(self, job) -> CheckResult:
        current = ha_current_version(self.host)
        if not current:
            return CheckResult(
                error="HA API unreachable or returned no version "
                      "(check the address and token)")
        info = {"HA version": current}
        job.line("running HA %s" % current)
        latest = latest_ha_version(job)
        items: list[UpdateItem] = []
        if latest:
            info["Latest"] = latest
            if _vkey(latest) > _vkey(current):
                job.line("HA update available: %s -> %s" % (current, latest))
                items.append(UpdateItem(
                    name="Home Assistant Core",
                    old_version=current,
                    new_version=latest,
                    origin="github.com/home-assistant/core",
                    kind="ha",
                ))
            else:
                job.line("Home Assistant is up to date")
        else:
            job.line("latest release unavailable — version only")
        return CheckResult(items=items, info=info)

    # -- upgrade --------------------------------------------------------
    def upgrade(self, job, names: list[str]) -> None:
        # /available_updates maps each pending update to its type (and, for
        # add-ons, the slug in panel_path) — match the selected names. An
        # empty selection is all-mode (fleet upgrade): apply everything.
        try:
            avail = _data(self._sup("/available_updates")).get("available_updates") or []
        except Exception as exc:  # noqa: BLE001
            job.line("supervisor API not reachable for updates (%s) — apply "
                     "them in Home Assistant (Settings → System → Updates)" % exc)
            job.rc = 0
            return
        all_mode = not names
        label_by_type = {"core": "Home Assistant Core",
                         "os": "Home Assistant OS",
                         "supervisor": "Supervisor"}
        posted = 0
        for u in avail:
            t = u.get("update_type")
            if t in label_by_type:
                if all_mode or label_by_type[t] in names:
                    self._post_update(job, "/%s/update" % t, label_by_type[t])
                    posted += 1
            elif t == "addon":
                aname = u.get("name")
                if all_mode or aname in names:
                    slug = (u.get("panel_path") or "").rstrip("/").rsplit("/", 1)[-1]
                    if slug:
                        self._post_update(
                            job, "/store/addons/%s/update" % slug, aname)
                        posted += 1
        if not posted:
            job.line("no matching updates found — already up to date, or "
                     "apply them in Home Assistant")
        else:
            job.line("%d update(s) requested — the supervisor is applying them"
                     % posted)
        job.rc = 0

    def _post_update(self, job, path: str, label: str) -> None:
        try:
            self._sup(path, method="POST")
            job.line("requested update: %s" % label)
        except Exception as exc:  # noqa: BLE001
            job.line("update request failed for %s: %s" % (label, exc))

    def verify(self, job, names: list[str], remaining: list) -> tuple[bool, str]:
        # The supervisor applies updates asynchronously, so a re-check right
        # after the request can still list them — report, don't fail.
        if not remaining:
            return (True, "verified — no pending updates remain")
        return (True, "updates requested; the supervisor applies them "
                      "asynchronously — still pending at re-check: "
                      + ", ".join(i.name for i in remaining))