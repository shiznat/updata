"""Home Assistant backend — HA Core version check via the HA REST API.

HA isn't apt-managed: the "update" is a new HA Core version, applied in
Home Assistant itself (or by the container image). This backend reads the
running version from the HA API (Bearer long-lived token) and compares it
against the latest stable GitHub release. Detection + Discord notification
is the job; applying the update stays in Home Assistant.
"""

import json
import time
import urllib.request

from . import Backend, CheckResult, UpdateItem

GITHUB_LATEST = "https://api.github.com/repos/home-assistant/core/releases/latest"
LATEST_TTL = 6 * 3600  # cache the latest release; GitHub unauth limit is 60/h
_latest_cache: dict = {"ts": 0.0, "version": None}


def _http_get(url: str, token: str | None = None, timeout: int = 12) -> str:
    headers = {"User-Agent": "updata", "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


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

    def check(self, job) -> CheckResult:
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

    def upgrade(self, job, names: list[str]) -> None:
        job.line("Home Assistant updates are applied in Home Assistant "
                 "itself (Settings, or the container image) — nothing to "
                 "run from updata")

    def verify(self, job, names: list[str], remaining: list) -> tuple[bool, str]:
        return (True, "no verification for this backend")