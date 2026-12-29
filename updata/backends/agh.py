"""AdGuard Home backend — API-monitored over the AGH REST API.

The AGH instance (an LXC on the Proxmox box) serves its REST API on the
same HTTP port as the web UI, basic-auth protected by the web users in
AdGuardHome.yml's ``users:`` list (name + bcrypt hash — there are no API
tokens and the UI has no user management; users are yml-only):

  * check():   GET /control/status -> the installed ``version``; POST
               /control/version.json {"recheck_now": true} -> VersionInfo
               {new_version, can_autoupdate, announcement_url}. The
               server caches the version check for a few hours, so the
               flag forces a refresh; an item appears when new_version
               is newer than the installed version.
  * upgrade(): POST /control/update -> the in-place auto-upgrade (binary
               swap + restart; the old executable and config land in a
               backup directory for rollback). The job polls
               /control/status until the version changes — AGH restarts,
               so DNS blips briefly.
  * verify():  re-read /control/status and report the version it landed
               on.

The API lives under the ``/control`` prefix (the openapi spec's server
url) — the root paths 404 for an authenticated caller (unauthenticated
ones 401 before routing, which once made the 404 look like a 401).

Credentials: basic auth with an AGH web user — the host entry's ``user``
+ ``password`` fields (the SSH-less twin of the ha backend's token).
"""

import base64
import json
import time
import urllib.request

from updata.hosts import agh_port

from . import Backend, CheckResult, UpdateItem

ITEM_NAME = "adguard-home"
ORIGIN = "AdGuard Home"


def _http_req(url: str, auth: tuple | None = None, method: str = "GET",
              timeout: int = 12, body: str | None = None) -> str:
    headers = {"User-Agent": "updata", "Accept": "application/json"}
    if auth:
        cred = base64.b64encode(
            ("%s:%s" % auth).encode("utf-8")).decode("ascii")
        headers["Authorization"] = "Basic " + cred
    if body is not None:
        headers["Content-Type"] = "application/json"
    data = body.encode("utf-8") if isinstance(body, str) else body
    if method == "POST" and data is None:
        data = b""
    req = urllib.request.Request(url, headers=headers, method=method,
                                 data=data)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def _http_get(url: str, auth: tuple | None = None, timeout: int = 12) -> str:
    return _http_req(url, auth, "GET", timeout)


def _http_post(url: str, auth: tuple | None = None, timeout: int = 12,
               body: str | None = None) -> str:
    return _http_req(url, auth, "POST", timeout, body)


def _vkey(v: str) -> tuple:
    """Sortable key for a version like v1.0.3 (non-digit chunks count 0)."""
    parts = []
    for chunk in str(v).split("."):
        digits = "".join(ch for ch in chunk if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def _status_of(base: str, auth, job=None, timeout: int = 15):
    """GET /control/status -> ServerStatus dict, or None (job.line on failure)."""
    try:
        raw = _http_get(base + "/control/status", auth, timeout=timeout)
        return json.loads(raw)
    except Exception:  # noqa: BLE001
        if job is not None:
            job.line("AGH status lookup failed")
        return None


class AghBackend(Backend):
    type_name = "agh"

    def __init__(self, host):
        super().__init__(host)
        user = getattr(host, "user", None) or ""
        pw = getattr(host, "password", None) or None
        self._auth = (user, pw) if user and pw else None
        self._base = "http://%s:%d" % (host.host, agh_port(host))

    # -- check -----------------------------------------------------------
    def check(self, job) -> CheckResult:
        st = _status_of(self._base, self._auth, job)
        if st is None:
            return CheckResult(
                error="AGH API unreachable or returned no status "
                      "(check the address and credentials)")
        cur = str(st.get("version") or "?")
        info = {"AGH version": cur}
        job.line("running AdGuard Home %s" % cur)
        # the latest version — the server caches the check for a few hours,
        # so force a refresh
        vi: dict = {}
        try:
            raw = _http_post(self._base + "/control/version.json", self._auth,
                             timeout=20,
                             body=json.dumps({"recheck_now": True}))
            vi = json.loads(raw) or {}
        except Exception as exc:  # noqa: BLE001
            job.line("version check failed: %s" % exc)
        items: list[UpdateItem] = []
        if vi.get("disabled"):
            job.line("AGH reports the version check disabled")
        else:
            new = str(vi.get("new_version") or "")
            if new and _vkey(new) > _vkey(cur):
                job.line("AdGuard Home update: %s -> %s" % (cur, new))
                items.append(UpdateItem(name=ITEM_NAME, old_version=cur,
                                        new_version=new, origin=ORIGIN,
                                        kind="agh"))
            else:
                job.line("AdGuard Home is up to date")
        if vi.get("can_autoupdate") is False:
            info["in-place update"] = "no — apply it from the AGH web UI"
        return CheckResult(items=items, info=info)

    # -- upgrade ---------------------------------------------------------
    def upgrade(self, job, names: list[str]) -> None:
        # one update target — the AGH binary itself. An empty selection is
        # all-mode (fleet upgrade); any selection including the item fires.
        if names and ITEM_NAME not in names:
            job.line("no matching update — nothing selected applies to AGH")
            job.rc = 0
            return
        st = _status_of(self._base, self._auth, job)
        if st is None:
            job.line("AGH API unreachable for the update — apply it from "
                     "the AGH web UI (Update now)")
            job.rc = 0
            return
        cur = str(st.get("version") or "")
        if not names:
            # all-mode: only fire when there is actually something to apply
            new = ""
            fetch_failed = False
            try:
                raw = _http_post(self._base + "/control/version.json",
                                 self._auth, timeout=20,
                                 body=json.dumps({"recheck_now": False}))
                vi = json.loads(raw) or {}
                new = str(vi.get("new_version") or "")
            except Exception:  # noqa: BLE001
                fetch_failed = True
            if fetch_failed:
                # a failed check isn't proof of "up to date" — say so,
                # so a fleet update-all doesn't report a silent success
                job.line("could not check for a newer AGH release — "
                         "version.json unreachable; re-check from the "
                         "host page")
                job.rc = 1
                return
            if not new or _vkey(new) <= _vkey(cur):
                job.line("AGH is up to date (%s) — nothing to apply" % cur)
                job.rc = 0
                return
        try:
            _http_post(self._base + "/control/update", self._auth, timeout=25)
            job.line("POST /control/update accepted — AGH is swapping its "
                     "binary and restarting (DNS blips briefly)")
        except Exception as exc:  # noqa: BLE001
            job.line("update request failed: %s" % exc)
            job.rc = 1
            return
        # the upgrade applies asynchronously: poll until the version moves
        deadline = time.time() + 240
        while time.time() < deadline:
            time.sleep(6)
            st2 = _status_of(self._base, self._auth)
            if st2 is None:
                continue  # mid-restart — keep polling
            v2 = str(st2.get("version") or "")
            if v2 and v2 != cur:
                job.line("AGH now reports %s (was %s)" % (v2, cur))
                job.rc = 0
                return
        job.line("AGH still reports %s after 4 minutes — check it manually"
                 % cur)
        job.rc = 1

    # -- verify ----------------------------------------------------------
    def verify(self, job, names: list[str],
               remaining: list) -> tuple[bool, str]:
        # `remaining` is the refreshed listing — after a successful upgrade
        # the item is gone. The version it landed on comes from /status.
        still = [i for i in remaining if i.name == ITEM_NAME]
        st = _status_of(self._base, self._auth, job)
        v = str((st or {}).get("version") or "?")
        if still:
            return (False, "still pending: %s -> %s"
                    % (still[0].old_version, still[0].new_version))
        if st is None:
            return (False, "item gone but /status unreachable")
        return (True, "AGH now on %s" % v)