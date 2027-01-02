"""Flask app: dashboard, host detail, host management, reboots, job API."""

import datetime
import getpass
import hmac
import json
import logging
import logging.handlers
import os
import re
import secrets
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from flask import (
    Flask,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)

from . import __version__, apt, ssh
from .auth import (AuthManager, generate_recovery_codes,
                   generate_totp_secret, recovery_code_hash, totp_qr_svg,
                   totp_uri, verify_totp)
from .backends import (CheckResult, OS_ENTITY_ID, UpdateItem, get_backend,
                       get_backends)
from .history import History
from .hosts import Host, agh_port, ha_port
from .keys import KeyManager
from .notify import CATEGORIES, ORANGE, NotifyManager, relevant_categories
from .sessions import SessionManager
from .settings import SettingsManager, ACCENTS, ACCENT_NAMES
from .state import StateStore
from .stats import (StatsSampler, STATS_CMD, ha_wants_stats,
                    idle_interval, parse_stats)
from . import jobs as jobs_mod
from .store import HostStore, NAME_RE

BASE_DIR = Path(__file__).resolve().parent.parent

# The stats sampler pauses while the UI is idle: no HTTP request within
# IDLE_GRACE seconds. Open pages heartbeat every 30s (base.html) and the
# dashboard reloads itself every 15s, so a connected browser keeps it
# running; a closed UI stops the SSH sampling (and with it the
# threshold alerts, which ride on the same samples).
IDLE_GRACE = 120.0


def stats_idle(activity: dict, grace: float = IDLE_GRACE) -> bool:
    """True when no request has been seen within `grace` seconds."""
    return time.time() - float(activity.get("ts") or 0) > grace


def _local_boot_id() -> str | None:
    """This machine's kernel boot id. Equal to a host's SSH-read boot id
    means the host IS this machine — how a self-reboot is detected."""
    try:
        out = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        return out or None
    except Exception:  # noqa: BLE001
        return None


def _selfreboot_marker() -> Path:
    base = os.environ.get("UPDATA_DATA") or str(BASE_DIR / "data")
    return Path(base) / "pending_reboot.json"


def _reboot_marks_path() -> Path:
    base = os.environ.get("UPDATA_DATA") or str(BASE_DIR / "data")
    return Path(base) / "reboot_expected.json"


def _selfupdate_marker() -> Path:
    base = os.environ.get("UPDATA_DATA") or str(BASE_DIR / "data")
    return Path(base) / "pending_selfupdate.json"


def _git(args: list[str], repo: str) -> tuple[int, str, str]:
    """Run a git command in `repo`. Returns (rc, stdout, stderr)."""
    try:
        p = subprocess.run(["git", *args], cwd=repo, capture_output=True,
                           text=True, timeout=180)
        return p.returncode, p.stdout, p.stderr
    except Exception as exc:  # noqa: BLE001
        return 127, "", str(exc)


def _git_head(repo: str | None = None) -> str | None:
    rc, out, _ = _git(["rev-parse", "--short", "HEAD"], repo or str(BASE_DIR))
    return out.strip() or None if rc == 0 else None


# -- self-update availability: is the checkout behind origin/main? The
# Update updata button only appears when it has work to do — the same
# rule as the Update all button. A background fetch keeps the answer
# fresh; the button fails open (shown unless proven current), so an
# offline box or a non-git checkout never hides a real update. Module
# level: one fetch per process, shared across create_app calls (tests).
_selfupdate_state = {"behind": None, "origin": None, "ts": 0.0}


def _selfupdate_refresh() -> None:
    """Fetch origin and record whether the checkout is behind. Skips a
    fetch within 240s of the last one; a failed fetch keeps the last
    known state."""
    if time.time() - _selfupdate_state["ts"] < 240:
        return
    repo = os.environ.get("UPDATA_SELF_REPO") or str(BASE_DIR)
    try:
        rc = subprocess.run(["git", "fetch", "origin", "--quiet"], cwd=repo,
                            capture_output=True, timeout=20).returncode
        if rc != 0:
            return
        head = subprocess.run(["git", "rev-parse", "--short", "HEAD"],
                              cwd=repo, capture_output=True, text=True,
                              timeout=10)
        org = subprocess.run(["git", "rev-parse", "--short", "origin/main"],
                             cwd=repo, capture_output=True, text=True,
                             timeout=10)
        if head.returncode == 0 and org.returncode == 0:
            _selfupdate_state.update(
                behind=head.stdout.strip() != org.stdout.strip(),
                origin=org.stdout.strip(), ts=time.time())
    except Exception:  # noqa: BLE001
        pass


def _selfupdate_poll_loop() -> None:
    while True:
        _selfupdate_refresh()
        time.sleep(300)


def _in_container() -> bool:
    """True when updata runs inside a container. Docker/podman/Container
    Station write /.dockerenv; the cgroup markers catch the runtimes that
    don't. UPDATA_CONTAINER=1/0 forces the mode either way. In container
    mode the updata host card drops its check / self-update affordances —
    updates arrive via image pull/rebuild."""
    forced = os.environ.get("UPDATA_CONTAINER", "").strip().lower()
    if forced in ("1", "true", "yes"):
        return True
    if forced in ("0", "false", "no"):
        return False
    if Path("/.dockerenv").exists():
        return True
    try:
        cg = Path("/proc/1/cgroup").read_text()
    except OSError:
        return False
    return any(m in cg for m in ("docker", "containerd", "kubepods", "libpod"))


@dataclass
class HostState:
    items: list = field(default_factory=list)  # list[UpdateItem]
    info: dict = field(default_factory=dict)
    checked_at: float | None = None
    error: str | None = None
    reboot_required: bool = False
    reboot_pkgs: list = field(default_factory=list)
    restart_pending: bool = False  # HA: an applied update needs a restart
    restart_kind: str = "host"  # "host" | "core" — which restart is pending
    restart_flagged_at: float | None = None  # when the flag was raised
    seen: list = field(default_factory=list)  # [name, kind, origin] triples ever seen
    system: dict | None = None  # latest stats snapshot (sampler thread)


def parse_host_form(f, existing: Host | None = None):
    """Parse the add/edit host form. Returns (Host | None, errors dict).

    On edit, blank password fields mean "keep the existing value".
    """
    errors: dict[str, str] = {}
    name = (f.get("name") or "").strip()
    if not name:
        errors["name"] = "required"
    elif not NAME_RE.match(name):
        errors["name"] = "letters, digits, '-' and '_' only"

    addr = (f.get("host") or "").strip() or name
    try:
        port = int(f.get("port") or 22)
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        errors["port"] = "must be 1-65535"
        port = 22

    htype = (f.get("type") or "apt").strip().lower()
    if htype not in ("apt", "qnap", "ha", "agh"):
        errors["type"] = "must be 'apt', 'qnap', 'ha' or 'agh'"
        htype = "apt"

    sort = (f.get("sort") or "security").strip().lower()
    if sort not in ("security", "alpha"):
        sort = "security"

    user = (f.get("user") or "root").strip() or "root"
    sudo = f.get("sudo") == "on"
    # self isn't toggled from the form — the machine updata runs on is
    # synthesized or set in hosts.yaml; preserve the existing host's flag.
    is_self = existing.self if existing is not None else False
    labels = [s.strip() for s in (f.get("labels") or "").split(",") if s.strip()]
    # Auto-update sources: the tick-box list submits several values under
    # one name; a plain dict (unit-test callers) may carry a list or a
    # comma string — all parse into the same list
    _vals = (f.getlist("auto_sources") if hasattr(f, "getlist")
             else (f.get("auto_sources") or []))
    auto_sources = list(dict.fromkeys(
        s.strip() for v in _vals for s in str(v).split(",") if s.strip()))

    pw = f.get("password") or None
    spw = f.get("sudo_password") or None
    tok = (f.get("token") or "").strip() or None
    if existing is not None:
        if pw is None:
            pw = existing.password
        if spw is None:
            spw = existing.sudo_password
        if tok is None:
            tok = existing.token

    # Per-host system-alert overrides: the Notifications section's per-host
    # tab owns them now (v0.59) — the form no longer carries the fields, so
    # an edit keeps the host's stored set and a new host inherits the
    # global one.
    alerts: dict = existing.alerts if existing is not None else {}

    host = Host(
        name=name,
        host=addr,
        port=port,
        user=user,
        key_file=(f.get("key_file") or "").strip() or None,
        password=pw,
        sudo=sudo,
        sudo_password=spw,
        labels=labels,
        type=htype,
        token=tok,
        alerts=alerts,
        self=is_self,
        auto_update=f.get("auto_update") == "on",
        auto_reboot=f.get("auto_reboot") == "on",
        auto_sources=auto_sources,
        sort=sort,
    )
    # second backend (e.g. apt for an agh host's LXC base) — only when
    # a different type is picked; on edit, blank passwords keep the
    # existing backend's values
    b2_type = (f.get("backend2_type") or "").strip().lower()
    if b2_type in ("apt", "qnap", "ha", "agh") and b2_type != htype:
        try:
            b2_port = int(f.get("backend2_port") or 22)
            if not 1 <= b2_port <= 65535:
                raise ValueError
        except ValueError:
            b2_port = 22
        prev = {}
        if existing is not None and len(existing.backends) > 1:
            prev = existing.backends[1]
        b2_pw = f.get("backend2_password") or None
        b2_spw = f.get("backend2_sudo_password") or None
        if existing is not None:
            if b2_pw is None:
                b2_pw = prev.get("password")
            if b2_spw is None:
                b2_spw = prev.get("sudo_password")
        host.backends = [
            {"type": htype, "user": user, "key_file": host.key_file,
             "password": pw, "port": port, "sudo": sudo,
             "sudo_password": spw, "token": tok},
            {"type": b2_type,
             "user": (f.get("backend2_user") or "root").strip() or "root",
             "key_file": (f.get("backend2_key_file") or "").strip() or None,
             "password": b2_pw,
             "port": b2_port,
             "sudo": f.get("backend2_sudo") == "on",
             "sudo_password": b2_spw,
             "token": (f.get("backend2_token") or "").strip() or None},
        ]
    return (None if errors else host), errors


def _probe_host(h):
    """(ok, detail) reachability probe for a Host, by type. Never raises.

    Backs the host form's Test button: agh/ha hit the REST API with the
    entered credentials, apt/qnap run the same echo handshake over SSH as
    the per-host ssh-test route.
    """
    try:
        if h.type == "agh":
            from updata.backends import agh as agh_mod
            base = "http://%s:%d" % (h.host, agh_port(h))
            auth = (h.user, h.password) if h.user and h.password else None
            try:
                raw = agh_mod._http_get(base + "/control/status", auth,
                                        timeout=10)
                st = json.loads(raw)
                return True, "AdGuard Home %s reachable" % st.get("version", "?")
            except Exception as exc:  # noqa: BLE001
                if "401" in str(exc):
                    return False, "401 — AGH user/password rejected"
                return False, "%s: %s" % (type(exc).__name__, str(exc)[:200])
        if h.type == "ha":
            from updata.backends import ha as ha_mod
            base = "http://%s:%d" % (h.host, ha_port(h))
            try:
                raw = ha_mod._http_get(base + "/api/config", h.token,
                                       timeout=10)
                json.loads(raw)
                return True, "Home Assistant API reachable (token accepted)"
            except Exception as exc:  # noqa: BLE001
                if "401" in str(exc):
                    return False, "401 — token rejected by Home Assistant"
                return False, "%s: %s" % (type(exc).__name__, str(exc)[:200])
        rc, out, err = ssh.SSHHost(h).run("echo updata-ok; uname -n",
                                          timeout=20, sudo=False)
        if rc == 0 and "updata-ok" in out:
            return True, "SSH ok — %s" % out.strip().splitlines()[-1]
        return False, ((out.strip() or err.strip())[:300] or "ssh rc=%s" % rc)
    except Exception as exc:  # noqa: BLE001
        return False, "%s: %s" % (type(exc).__name__, str(exc)[:250])


def _origin_matches(origin: str, sel: set) -> bool:
    """A selected source matches an item when one of the item's origins
    is it. Apt origins are comma-joined repo names; App Center origins
    carry an optional "— no <arch> build" suffix."""
    for part in (origin or "").split(","):
        p = part.strip()
        if p and (p in sel or p.split(" — ")[0].strip() in sel):
            return True
    return False


def auto_update_targets(host, result) -> list[str]:
    """Item names an auto-update host should apply from a check result.

    auto_sources holds source (origin) labels — the updates table's
    Origin column vocabulary: an item is applied when one of its origins
    is selected. Empty auto_sources means all updatable items. QNAP
    firmware is a deliberate manual action (it needs the .img staged on
    the NAS or the auto-download), so it applies only when its source
    is explicitly ticked.
    """
    sel = {s.strip() for s in getattr(host, "auto_sources", [])
           if s and s.strip()}
    items = [i for i in result.items if i.updatable]
    if (getattr(host, "type", None) or "apt") == "qnap":
        items = [i for i in items
                 if i.kind != "firmware" or "qnap firmware" in sel]
    if not sel:
        return [i.name for i in items]
    return [i.name for i in items if _origin_matches(i.origin, sel)]


# -- scheduled-check helpers (v0.85.0) --------------------------------------
# Two scheduling modes live in the notify config: the original interval
# ("every N hours") and day/time mode — fixed local times × a day pattern
# (daily / every 2 days / weekdays / weekends / a custom day set). The
# scheduler loop ticks every 30s and asks these.

_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def _sched_day_ok(sched: dict, lt) -> bool:
    """Does the day `lt` (a time.struct_time) match the schedule's pattern?"""
    pat = sched.get("pattern") or "daily"
    if pat == "daily":
        return True
    if pat == "weekdays":
        return lt.tm_wday < 5
    if pat == "weekends":
        return lt.tm_wday >= 5
    if pat == "every2":
        # parity of the calendar day against the anchor saved with the
        # pattern — every 2 days counts from the day it was chosen
        anchor = int(sched.get("anchor") or 0)
        ordinal = datetime.date(lt.tm_year, lt.tm_mon, lt.tm_mday).toordinal()
        return (ordinal - anchor) % 2 == 0
    # custom: an explicit Mon=0..Sun=6 set
    days = sched.get("days")
    if not isinstance(days, list) or not days:
        return False
    return lt.tm_wday in days


def _sched_due(sched: dict, last_fire: dict) -> list[str]:
    """Due slot names in the current local minute (not fired within the
    last 60s — the loop ticks every 30s, so a slot window spans at most
    two ticks). The caller marks slots fired only once a check is
    actually submitted, so a slot isn't lost when every host is busy."""
    now = time.time()
    lt = time.localtime(now)
    hm = "%02d:%02d" % (lt.tm_hour, lt.tm_min)
    due = []
    for slot in sched.get("times") or []:
        if slot != hm or not _sched_day_ok(sched, lt):
            continue
        if now - last_fire.get(slot, 0.0) < 60:
            continue
        due.append(slot)
    return due


def create_app() -> Flask:
    app = Flask(__name__)
    store = HostStore()
    hist = History()
    km = KeyManager()
    notify = NotifyManager()
    settings = SettingsManager()
    auth = AuthManager()
    sessions = SessionManager()
    sampler = StatsSampler(lambda h: ssh.SSHHost(h), interval=60)
    activity = {"ts": time.time()}  # last HTTP request — gates the sampler
    app.secret_key = auth.secret_key()
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # only when served over HTTPS (Caddy) — a plain-HTTP LAN box
        # would otherwise never receive the cookie back
        SESSION_COOKIE_SECURE=os.environ.get("UPDATA_HTTPS") == "1",
    )

    @app.after_request
    def _security_headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        return resp
    app.extensions["sampler"] = sampler
    app.extensions["activity"] = activity
    statestore = StateStore()
    states: dict[str, HostState] = {name: HostState() for name in store.hosts}
    # -- the updata host: the machine this process runs on. It sits off the
    # fleet list (no card in the dashboard grid, skipped by check-all and the
    # fleet actions) and executes locally instead of over SSH. A `self: true`
    # entry in hosts.yaml overrides the synthesized default.
    _store_self = next((h for h in store.all() if getattr(h, "self", False)),
                       None)
    if _store_self is not None:
        self_host = _store_self
    else:
        try:
            _run_user = getpass.getuser()
        except Exception:  # noqa: BLE001
            _run_user = "root"
        self_host = Host(name="updata", host="localhost", user=_run_user,
                         type="apt", sudo=True, self=True)
    states.setdefault(self_host.name, HostState())
    git_head = _git_head()
    # container mode: the card's check / self-update affordances don't
    # apply — updates arrive via image pull/rebuild
    in_container = _in_container()
    # restore the last known check state + reboot flags across restarts
    for name, d in statestore.load().items():
        st = states.get(name)
        if st is None:
            continue  # host removed while the process was down
        try:
            st.items = [UpdateItem(**i) for i in d.get("items", [])]
        except (TypeError, KeyError):
            st.items = []
        st.info = d.get("info") or {}
        st.checked_at = d.get("checked_at")
        st.error = d.get("error")
        st.reboot_required = bool(d.get("reboot_required"))
        st.reboot_pkgs = d.get("reboot_pkgs") or []
        st.restart_pending = bool(d.get("restart_pending"))
        st.restart_kind = d.get("restart_kind") or "host"
        st.restart_flagged_at = d.get("restart_flagged_at")
        st.seen = [list(p) for p in d.get("seen") or []
                   if isinstance(p, list) and len(p) in (2, 3)]
    app.extensions["states"] = states
    app.extensions["store"] = store
    # audit log: login ok/fail, host add/edit/delete, job started —
    # data/updata.log, 1 MB x 3 rotations
    audit = logging.getLogger("updata.audit")
    if not audit.handlers:
        audit.setLevel(logging.INFO)
        _audit_path = Path(os.environ.get("UPDATA_DATA") or
                           str(BASE_DIR / "data")) / "updata.log"
        _audit_path.parent.mkdir(parents=True, exist_ok=True)
        _fh = logging.handlers.RotatingFileHandler(
            _audit_path, maxBytes=1024 * 1024, backupCount=3)
        _fh.setFormatter(logging.Formatter(
            "%(asctime)s %(message)s"))
        audit.addHandler(_fh)
        audit.propagate = False
        # chmod AFTER the handler created the file — a fresh log would
        # otherwise keep the umask's world-readable mode
        try:
            _audit_path.chmod(0o600)
        except OSError:
            pass
    mgr = jobs_mod.JobManager()

    # self-reboot verification across restart: if a reboot of THIS host was
    # in flight when the process went down, prove it from the boot id now
    def _check_selfreboot() -> None:
        p = _selfreboot_marker()
        if not p.exists():
            return
        try:
            rec = json.loads(p.read_text())
        except Exception:  # noqa: BLE001
            rec = {}
        try:
            p.unlink()
        except Exception:  # noqa: BLE001
            pass
        before = rec.get("boot_id_before")
        after = _local_boot_id()
        host = rec.get("host", "?")
        if before and after:
            changed = before != after
            hist.record(host, "reboot", reason="self-reboot",
                        verified=changed,
                        note=("boot id changed across restart" if changed
                              else "boot id unchanged across restart"))

    # self-update verification across restart: if a self-update was in flight
    # when the process went down, the marker records old -> new and we prove
    # the restart loaded the new code from the current HEAD
    def _check_selfupdate() -> None:
        p = _selfupdate_marker()
        if not p.exists():
            return
        try:
            rec = json.loads(p.read_text())
        except Exception:  # noqa: BLE001
            rec = {}
        try:
            p.unlink()
        except Exception:  # noqa: BLE001
            pass
        old = rec.get("old")
        new = rec.get("new")
        host = rec.get("host", "updata")
        cur = _git_head()
        verified = (cur == new) if (cur and new) else None
        hist.record(host, "selfupdate", old=old, new=new, verified=verified,
                    note=(f"restarted into {cur}" if verified
                          else "restart not independently verified"))

    _check_selfreboot()
    _check_selfupdate()

    # -- helpers ---------------------------------------------------------------

    def get_host(name: str) -> Host:
        h = store.get(name)
        if h is not None:
            return h
        if name == self_host.name:
            return self_host
        abort(404, f"unknown host: {name}")

    def persist_states() -> None:
        """Mirror the live states to data/state.json (best-effort)."""
        try:
            statestore.save(states)
        except Exception:  # noqa: BLE001
            pass

    # per-host locks serialising store_result's read-modify-write against
    # concurrent writers (a scheduler check vs the upgrade refresh vs the
    # HA re-check thread all mutate the same HostState)
    _state_locks: dict[str, threading.Lock] = {}
    _state_locks_guard = threading.Lock()

    def _host_state_lock(name: str) -> threading.Lock:
        with _state_locks_guard:
            return _state_locks.setdefault(name, threading.Lock())

    def store_result(job, host: Host, result: CheckResult) -> None:
        with _host_state_lock(host.name):
            _store_result(job, host, result)

    def _store_result(job, host: Host, result: CheckResult) -> None:
        st = states.get(host.name)
        if st is None:
            return  # host deleted while the job ran — nothing to store
        old_items = st.items  # previous listing — drop detection below
        prev_checked = st.checked_at  # v0.84.0: baseline for flag staleness
        st.items = result.items
        st.info = result.info
        st.error = result.error
        # v0.81.0: a backend whose check() can see reboot state owns the
        # flag; one that cannot (qnap — update.sh's verdict lives on the
        # job) must not have a flagged reboot erased by its next check.
        if result.reboot_required or any(
                getattr(b, "detects_reboot", True)
                for b in get_backends(host)):
            st.reboot_required = result.reboot_required
            st.reboot_pkgs = result.reboot_pkgs
        # v0.77.0: restart-pending detection for HA hosts. An item the
        # last check listed as updatable that is now gone was applied
        # between checks — HAOS writes integration/add-on updates to disk
        # but Core only loads them on a restart, so a restart is pending.
        # The OS update is the host-reboot case; everything else is a core
        # restart. Persists until a restart job clears it (a host reboot
        # reloads everything, so it clears both).
        if getattr(host, "type", "apt") == "ha" and old_items:
            new_names = {i.name for i in result.items if i.updatable}
            dropped = [i for i in old_items
                       if i.updatable and i.name not in new_names]
            # v0.95.1: an OS-entity drop only counts as applied when the
            # entity's installed version actually moved. The check lists
            # only state-on entities, so a transient off flicker (a
            # supervisor restart, entity recreation) would otherwise read
            # as an apply and flag a needless host reboot. An unknown
            # version (entity gone entirely) keeps the old conservative
            # behaviour.
            if result.os_installed is not None:
                kept = [i for i in dropped
                        if i.name != OS_ENTITY_ID
                        or i.old_version != result.os_installed]
                if len(kept) != len(dropped):
                    job.line("OS entity left the listing without a version "
                             "change — still pending, no restart flagged")
                dropped = kept
            # v0.84.1: only drops that actually need a restart raise the
            # flag. An add-on update lands in its own container (the
            # Supervisor restarts it on install); device firmware lands on
            # the device — Core never loads either, so an ESPHome add-on
            # update must not leave "core restart required" stuck on.
            # Core/Supervisor/OS, Marketplace repos and integration-
            # provided entities ship code Core loads at boot. An item with
            # no cat (listed before the field existed) counts as
            # restart-worthy — a missed restart is worse than a chip he
            # can dismiss.
            needs_restart = [i for i in dropped
                             if i.cat not in ("addon", "firmware")]
            if dropped and not needs_restart:
                job.line("applied, no restart needed: %s"
                         % ", ".join(i.name for i in dropped))
            if needs_restart:
                os_drop = any(
                    i.name == "update.home_assistant_operating_system_update"
                    for i in needs_restart)
                if not st.restart_pending:
                    st.restart_pending = True
                    st.restart_kind = "host" if os_drop else "core"
                    # v0.84.0: track when the flag was raised. The drop —
                    # and any restart that loaded it — happened after the
                    # previous check, so that check is the baseline a later
                    # check compares Core's boot time against.
                    st.restart_flagged_at = prev_checked
                elif os_drop:
                    st.restart_kind = "host"  # a host reboot supersedes
                elif (st.restart_kind == "host"
                        and st.restart_flagged_at is not None
                        and result.core_booted_at is not None
                        and result.core_booted_at > st.restart_flagged_at):
                    # v0.95.1: a core-only drop against a pending host
                    # flag. Core booted after the flag was raised, so the
                    # host already rebooted outside updata — the stale
                    # host flag would send the fleet's "Reboot flagged"
                    # down the full-reboot path when only a core restart
                    # is needed. Downgrade to core.
                    st.restart_kind = "core"
                    job.line("restart flag downgraded to core — host "
                             "rebooted after the flag was raised")
        # v0.84.0: a check clears a stale core-restart flag. The core
        # update entity is recreated when Core boots; if it booted after
        # the flag was raised, the applied updates are loaded and the flag
        # is wrong — a restart done outside updata (the HA UI, `ha core
        # restart`) never clears it otherwise. A flag with no tracked raise
        # time predates the tracking; clear it too when the boot time is
        # readable. Host-kind flags need HAOS-boot evidence a token-only
        # check can't see — the reboot job and the dismiss button own those.
        if (st.restart_pending and st.restart_kind == "core"
                and result.core_booted_at):
            flagged = st.restart_flagged_at
            if flagged is None or result.core_booted_at > flagged:
                st.restart_pending = False
                st.restart_kind = "host"
                st.restart_flagged_at = None
                why = ("raised before flag tracking started"
                       if flagged is None else
                       "core booted after the flag was raised")
                job.line("restart flag cleared by check — %s" % why)
                hist.record(host.name, "restart_cleared",
                            detail="check: %s" % why)
        # source memory: the auto-update picker must never shrink, so
        # every origin a check ever found accumulates here (alongside
        # the item name + kind)
        seen = {tuple(p) for p in st.seen
                if isinstance(p, (list, tuple)) and len(p) in (2, 3)}
        seen |= {(i.name, i.kind, i.origin or "")
                 for i in result.items if i.name}
        st.seen = sorted(seen)
        st.checked_at = time.time()
        persist_states()

    app.extensions["store_result"] = store_result

    # -- job bodies --------------------------------------------------------------

    def run_checks(job, host_obj) -> CheckResult:
        """Check every backend, merging into one result. Items are
        tagged with their backend; info keys are prefixed when there
        is more than one backend so they don't collide. One backend
        failing doesn't blank the others."""
        backends = get_backends(host_obj)
        merged = CheckResult()
        errors = []
        for b in backends:
            try:
                r = b.check(job)
            except Exception as exc:  # noqa: BLE001
                job.line(f"{b.type_name}: check failed: {exc}")
                errors.append(f"{b.type_name}: {exc}")
                continue
            for i in r.items:
                i.backend = b.type_name
            merged.items.extend(r.items)
            prefix = f"{b.type_name}: " if len(backends) > 1 else ""
            merged.info.update(
                {prefix + k: v for k, v in r.info.items()})
            merged.reboot_required = (merged.reboot_required
                                      or r.reboot_required)
            merged.reboot_pkgs = list(
                dict.fromkeys(merged.reboot_pkgs + r.reboot_pkgs))
            if r.core_booted_at:
                merged.core_booted_at = r.core_booted_at
            if r.error:
                errors.append(f"{b.type_name}: {r.error}")
        if errors:
            merged.error = "; ".join(errors)
        return merged

    def job_check(job) -> None:
        try:
            result = run_checks(job, job.host_obj)
        except Exception as exc:  # noqa: BLE001
            st = states.get(job.host)
            if st is not None:  # host deleted mid-check — nothing to mark
                st.error = f"{type(exc).__name__}: {exc}"
                persist_states()
            raise
        store_result(job, job.host_obj, result)
        job.line(f"{len(result.items)} update item(s) found")
        if result.reboot_required:
            job.line("reboot required (from a previously installed update)")
        hist.record(job.host, "check", count=len(result.items),
                    reboot_required=result.reboot_required)
        # high-priority findings -> job log + discord (deduped per host)
        findings = notify.classify(
            result, notify.effective_categories(job.host))
        if findings:
            job.line("high priority: "
                     + ", ".join(f"{len(v)} {k}" for k, v in findings.items()))
            if notify.services_configured():
                try:
                    line = notify.notify_findings(job.host, findings)
                    if line:
                        job.line(line)
                except Exception as exc:  # noqa: BLE001
                    job.line(f"notify failed: {type(exc).__name__}: {exc}")
        # auto-update: the host opted in and the check found targets —
        # chain an upgrade job. The scheduled check is the usual trigger,
        # but a manual check or check-all chains it too.
        if getattr(job.host_obj, "auto_update", False):
            targets = auto_update_targets(job.host_obj, result)
            if targets:
                job.line(f"auto-update: {len(targets)} target(s) — queuing upgrade")
                mgr.submit(job.host, "upgrade", job_upgrade,
                           host_obj=job.host_obj, packages=targets)

    def _auto_restart_chain(job) -> None:
        """Chain the auto-restart after an auto-update applies. The restart
        type comes from restart_pending/restart_kind — HA's drop detection
        (a host reboot supersedes a core restart); apt and qnap carry it on
        job.reboot_required (the kernel/firmware flag). No-op unless the
        host opted into auto_reboot; never chains twice for one job."""
        if not getattr(job.host_obj, "auto_reboot", False):
            return
        if getattr(job, "_restart_chained", False):
            return
        st = states.get(job.host)
        kind = (st.restart_kind
                if (st is not None and st.restart_pending) else None)
        if kind == "core":
            job._restart_chained = True
            job.line("auto-restart: core restart pending — queuing")
            mgr.submit(job.host, "core_restart", job_core_restart,
                       host_obj=job.host_obj)
        elif kind == "host" or job.reboot_required:
            job._restart_chained = True
            job.line("auto-restart: host reboot required — queuing reboot")
            rj = mgr.submit(job.host, "reboot", job_reboot,
                            host_obj=job.host_obj)
            rj.auto = True  # history records the real trigger (v0.95.1)

    app.extensions["auto_restart_chain"] = _auto_restart_chain
    app.extensions["jobs"] = mgr

    def job_upgrade(job) -> None:
        backends = get_backends(job.host_obj)
        backend = backends[0]  # primary — the HA re-check thread below
        st = states.get(job.host)
        pkgs = job.packages
        if st is not None and not pkgs:
            # v0.75.0: "Update all" applies exactly what the last check
            # listed as updatable — the same list the host page shows —
            # never a re-derivation at upgrade time. A release that lands
            # after the check doesn't ride the click; Check again to pick
            # it up. No state (never checked): fall through to the
            # backends' own all-mode behavior.
            pkgs = [i.name for i in st.items if i.updatable]
            if not pkgs:
                job.line("Update all: the last check listed nothing "
                         "updatable — nothing to do (Check again to "
                         "refresh)")
                job.rc = 0
                return
            job.line(f"Update all: applying {len(pkgs)} listed item(s) "
                     "from the last check")
            job.packages = pkgs  # verify + history see what was applied
        # group the selection by backend (items carry their backend tag
        # from the last check; unknown names fall to the primary)
        by_name = {i.name: i.backend for i in (st.items if st else [])}
        groups: dict[str, list[str]] = {}
        for name in pkgs:
            groups.setdefault(by_name.get(name) or backends[0].type_name,
                              []).append(name)
        # apt runs first: the AGH binary update restarts AGH and blips
        # DNS, so it goes last, after the package run has settled
        first_err = 0
        for b in sorted(backends,
                        key=lambda b: 0 if b.type_name == "apt" else 1):
            names = groups.get(b.type_name)
            if names:
                if len(backends) > 1:
                    job.line(f"upgrading via {b.type_name}: "
                             f"{len(names)} item(s)")
                b.upgrade(job, names)
                # every backend sets job.rc itself — keep the first
                # failure so a later backend's success can't clobber it
                if job.rc and not first_err:
                    first_err = job.rc
        if first_err:
            job.rc = first_err
        # v0.81.0: the job's reboot flag (kernel/firmware) goes on record
        # before the post-update check runs — a qnap check cannot see it,
        # and store_result's guard keeps it from being erased
        if job.reboot_required and st is not None and not st.reboot_required:
            st.reboot_required = True
            st.reboot_pkgs = list(getattr(job, "reboot_pkgs", None) or [])
            persist_states()
            job.line("reboot flag recorded — it survives the post-update "
                     "refresh")
        # cleanup pass (v0.68.5): orphaned dependencies are a byproduct of
        # the upgrade — the classic case is an old pve-kernel package after
        # a kernel upgrade — so apt hosts get an autoremove here, best-
        # effort: it never fails the upgrade and never blocks the verify.
        apt_backend = next((b for b in backends
                           if b.type_name == "apt"), None)
        if job.rc == 0 and apt_backend is not None:
            h = ssh.SSHHost(apt_backend.host)
            job.line("apt-get autoremove (orphan cleanup)")
            try:
                arc = h.stream(apt.AUTOREMOVE_CMD, job.line, sudo=True)
                job.line(f"autoremove exited {arc}")
                hist.record(job.host, "autoremove", rc=arc)
            except Exception as exc:  # noqa: BLE001
                job.line(f"autoremove failed: {type(exc).__name__}: {exc}")
                hist.record(job.host, "autoremove", rc=1)
        # refresh listing + verify the updates actually applied
        result = None
        try:
            result = run_checks(job, job.host_obj)
            store_result(job, job.host_obj, result)
            job.line(f"post-update: {len(result.items)} item(s) remaining")
        except Exception as exc:  # noqa: BLE001
            job.line(f"post-update refresh failed: {exc}")
        if job.rc == 0 and result is not None and len(backends) > 1:
            details = []
            ok_all = True
            for b in backends:
                names = groups.get(b.type_name)
                if not names:
                    continue
                ok, detail = b.verify(job, names, result.items)
                ok_all = ok_all and ok
                details.append(f"{b.type_name}: {detail}")
            job.verified = ok_all
            job.line("VERIFY: " + "; ".join(details)
                     if details else "VERIFY skipped: no backend items")
        elif job.rc == 0 and result is not None:
            ok, detail = backend.verify(job, job.packages, result.items)
            job.verified = ok
            job.line(f"VERIFY: {detail}")
        elif job.rc == 0:
            job.line("VERIFY skipped: post-update refresh failed")
        else:
            job.line(f"VERIFY skipped: upgrade exited {job.rc}")
        hist.record(job.host, "upgrade",
                    packages=job.packages or "all",
                    rc=job.rc,
                    reboot_required=job.reboot_required,
                    remaining=len(result.items) if result else None,
                    verified=job.verified,
                    installed=job.installed,
                    docker_socket=job.docker_socket)
        # HA applies installs asynchronously — the post-update snapshot can
        # still list them (v0.73.2). Re-check in the background until the
        # list drains or ~6 minutes pass, so the listing self-heals without
        # a manual Check. Each round logs to the job (reopen the shell to
        # watch it) and refreshes the stored state; only a clean check
        # counts — an unreachable API keeps the last good snapshot.
        # Fires whenever ANY backend is ha (a secondary HA spec on a
        # multi-backend host gets the same self-heal as a primary one).
        ha_backend = next((b for b in backends
                           if getattr(b, "type_name", "") == "ha"), None)
        if (job.rc == 0 and result is not None and result.items
                and ha_backend is not None):
            backend = ha_backend

            def _ha_recheck():
                last_n = None
                for _ in range(6):
                    time.sleep(60)
                    # the host may have been deleted while this thread
                    # slept — store_result would KeyError on a missing
                    # states entry, killing the thread silently
                    if job.host not in states:
                        return
                    try:
                        r2 = backend.check(job)
                    except Exception as exc:  # noqa: BLE001
                        job.line(f"re-check failed: {exc}")
                        r2 = None
                    if job.host not in states:
                        return
                    if r2 is not None and not r2.error:
                        last_n = len(r2.items)
                        store_result(job, job.host_obj, r2)
                        job.line(f"re-check: {last_n} item(s) remaining")
                        if last_n == 0:
                            hist.record(job.host, "re-check", count=0)
                            job.line("re-check: stack is up to date")
                            # the drain is when HA's drop detection has fired —
                            # chain the auto-restart if opted in
                            _auto_restart_chain(job)
                            return
                    else:
                        job.line("re-check: HA API unreachable — will retry")
                hist.record(job.host, "re-check", count=last_n)
                job.line("re-check: %s item(s) still pending after 6 "
                         "minutes — Check again later"
                         % (last_n if last_n is not None else "?"))
            threading.Thread(target=_ha_recheck, daemon=True,
                             name=f"recheck-{job.id}").start()
        # auto-restart: opted in and a restart is pending — chain the right
        # job. HA's drop detection sets restart_pending/restart_kind; apt and
        # qnap carry job.reboot_required. HA may still be draining — the
        # re-check thread chains it once the stack is up to date.
        _auto_restart_chain(job)

    def _ssh_reboot_spec(host):
        """The first backend spec with an SSH reboot path — apt/qnap always;
        ha only when it carries SSH credentials. None when the host can
        only be rebooted from its own UI (agh, token-only ha)."""
        for s in host.backend_specs():
            t = (s.get("type") or "apt").lower()
            if t in ("apt", "qnap"):
                return s
            if t == "ha" and (s.get("key_file") or s.get("password")):
                return s
        return None

    def job_reboot(job) -> None:
        host = job.host_obj
        # the reboot runs over SSH — use the first backend spec that has
        # an SSH path (a primary-agh host's top-level creds are the web
        # ones, useless for SSH)
        spec = _ssh_reboot_spec(host)
        specs = host.backend_specs()
        h = ssh.SSHHost(host.view_for(spec)
                        if spec is not None and spec is not specs[0] else host)
        backend = get_backend(host)
        # boot id before, so we can prove the reboot actually happened
        boot_before = None
        try:
            rc, out, _ = h.run(apt.BOOT_ID_CMD, timeout=15, sudo=False)
            if rc == 0 and out.strip():
                boot_before = out.strip()
        except Exception:  # noqa: BLE001
            pass
        # self-reboot? If the target IS this host, the wait-for-recovery
        # poller below dies with the process — leave a marker the next
        # startup verifies from the boot id.
        if boot_before and boot_before == _local_boot_id():
            job.line("target is this host — the UI goes down for the "
                     "reboot; leaving a verification marker for startup")
            try:
                _selfreboot_marker().write_text(json.dumps({
                    "host": host.name,
                    "boot_id_before": boot_before,
                    "ts": time.time(),
                }))
            except Exception:  # noqa: BLE001
                pass
        # reboot-aware offline alerts: record the reboot so the outage
        # clock defers the offline alert inside the grace window (and
        # escalates past it). File-backed — a self-reboot kills the
        # process mid-flight, same as the verification marker above.
        _reboot_marks[host.name] = {"started_at": time.time()}
        _persist_reboot_marks()
        job.line(f"issuing reboot on {host.name}")
        try:
            rc = h.stream("reboot", job.line, sudo=True)
            job.line(f"reboot command exited {rc}")
        except Exception as exc:  # noqa: BLE001
            job.line(f"connection closed ({type(exc).__name__}) — expected during reboot")
        job.line("waiting for host to come back (up to 15 min)")
        if not h.wait_online(timeout=900, interval=20):
            job.line("host did not come back within 15 minutes — check it manually")
            job.verified = False
            job.rc = 1
            hist.record(host.name, "reboot",
                        reason="auto" if job.auto else "manual",
                        verified=False)
            return
        job.line("host is back online")
        # a host reboot reloads everything — clear any pending core restart
        # and the flagged-reboot state (a qnap check cannot see it, so the
        # reboot job is what clears it — v0.81.0)
        st = states.get(host.name)
        if st is not None and (st.restart_pending or st.reboot_required):
            st.restart_pending = False
            st.restart_kind = "host"
            st.restart_flagged_at = None
            st.reboot_required = False
            st.reboot_pkgs = []
            persist_states()
        verified = True
        # 1. did it actually reboot?
        boot_after = None
        try:
            rc, out, _ = h.run(apt.BOOT_ID_CMD, timeout=15, sudo=False)
            if rc == 0 and out.strip():
                boot_after = out.strip()
        except Exception:  # noqa: BLE001
            pass
        if boot_before and boot_after:
            if boot_before != boot_after:
                job.line(
                    f"verified reboot: boot id changed "
                    f"({boot_before[:8]}… → {boot_after[:8]}…)"
                )
            else:
                job.line("VERIFY FAILED: boot id unchanged — host did not actually reboot")
                verified = False
        else:
            job.line("boot id unavailable before/after — reboot not independently verified")
        # 2. reboot-required flag (apt hosts)
        if backend.type_name == "apt":
            try:
                _, out, _ = h.run(apt.REBOOT_CHECK, sudo=False)
                if out.strip():
                    job.reboot_required = True
                    job.line(f"still reboot-required: {out.strip()}")
                    verified = False
                else:
                    job.line("reboot-required flag cleared")
            except Exception as exc:  # noqa: BLE001
                job.line(f"post-reboot check failed: {exc}")
        # 3. refresh listing so the host page shows post-reboot reality
        try:
            result = backend.check(job)
            store_result(job, host, result)
            job.line(f"post-reboot: {len(result.items)} item(s) still upgradable")
        except Exception as exc:  # noqa: BLE001
            job.line(f"post-reboot refresh failed: {exc}")
        job.verified = verified
        hist.record(host.name, "reboot",
                    reason="auto" if job.auto else "manual",
                    verified=verified)

    def job_core_restart(job) -> None:
        """Restart HA Core (the container) — the light reboot path, for an
        applied update that needs Core to reload it (integrations, add-ons).
        The Supervisor brings the container back; the job watches the Core
        API cycle down and up to prove it, then clears the pending flag."""
        host = job.host_obj
        st = states.get(job.host)
        backend = get_backend(host)
        job.line("restarting Home Assistant Core…")
        ok, detail = backend.core_restart(job)
        job.line(detail)
        if st is not None and ok:
            st.restart_pending = False
            st.restart_kind = "host"
            st.restart_flagged_at = None
            persist_states()
        job.verified = ok
        hist.record(host.name, "core_restart", verified=ok, detail=detail)

    def job_selfupdate(job) -> None:
        """Update updata itself from the public repo, then restart.

        git fetch + reset run as the service user (no sudo — the checkout is
        theirs); only the restart needs root. The restart kills this process
        mid-job, so a marker records old -> new and the next startup verifies
        it from the current HEAD.
        """
        host = job.host_obj
        repo = os.environ.get("UPDATA_SELF_REPO") or str(BASE_DIR)
        job.line(f"updata self-update — repo {repo}")
        rc, old_sha, _ = _git(["rev-parse", "--short", "HEAD"], repo)
        old_sha = old_sha.strip()
        if rc != 0:
            job.line("cannot read HEAD — not a git checkout?")
            job.rc = 1
            return
        job.line(f"current {old_sha} — fetching origin…")
        rc, out, err = _git(["fetch", "origin"], repo)
        for ln in (out + err).splitlines():
            if ln.strip():
                job.line(ln)
        if rc != 0:
            job.line(f"git fetch exited {rc}")
            job.rc = rc
            return
        rc, new_sha, _ = _git(["rev-parse", "--short", "origin/main"], repo)
        new_sha = new_sha.strip()
        if rc != 0:
            job.line("cannot resolve origin/main")
            job.rc = 1
            return
        job.line(f"origin/main is at {new_sha}")
        if old_sha == new_sha:
            job.line("already up to date — nothing to do")
            job.verified = True
            return
        job.line(f"resetting {old_sha} -> {new_sha}…")
        rc, out, err = _git(["reset", "--hard", "origin/main"], repo)
        for ln in (out + err).splitlines():
            if ln.strip():
                job.line(ln)
        if rc != 0:
            job.line(f"git reset exited {rc}")
            job.rc = rc
            return
        try:
            _selfupdate_marker().write_text(json.dumps({
                "host": host.name, "old": old_sha, "new": new_sha,
                "ts": time.time(),
            }))
        except Exception:  # noqa: BLE001
            pass
        job.line(f"restarting updata ({old_sha} -> {new_sha})…")
        h = ssh.SSHHost(host)
        try:
            rc, out, err = h.run("systemctl restart updata", timeout=60)
        except Exception as exc:  # noqa: BLE001
            job.line(f"restart failed: {type(exc).__name__}: {exc}")
            job.rc = 1
            return
        if rc != 0:
            job.line(f"restart failed (rc {rc}): {(err or out).strip()}")
            job.line("restart manually: sudo systemctl restart updata")
            job.rc = 1
            return
        job.line("restart issued — updata comes back on the new version")
        job.verified = True

    # -- dashboard / host pages ----------------------------------------------------

    @app.route("/")
    def dashboard():
        active = {name: mgr.active_for_host(name) for name in store.hosts}
        active[self_host.name] = mgr.active_for_host(self_host.name)
        # the fleet grid — the updata host gets its own panel, not a card
        hosts = [h for h in store.all() if not getattr(h, "self", False)]
        # dashboard ordering: custom (drag order), name, or type
        dash_sort = settings.dashboard_sort()
        if dash_sort == "name":
            hosts.sort(key=lambda h: h.name.lower())
        elif dash_sort == "type":
            hosts.sort(key=lambda h: (h.type, h.name.lower()))
        else:
            order = settings.dashboard_order()
            idx = {n: i for i, n in enumerate(order)}
            hosts.sort(key=lambda h: idx.get(h.name, len(idx)))
        # per-host effective alert thresholds drive the dashboard meter colours
        thresholds = {}
        for h in hosts + [self_host]:
            th = notify.effective_thresholds(h)
            thresholds[h.name] = {
                "cpu": th.get("cpu_pct") or 85,
                "mem": th.get("mem_pct") or 90,
                "disk": th.get("disk_pct") or 90,
            }
        # fleet summary widgets (the updata host is its own panel)
        offline = set(app.extensions["offline_since"])
        online = upgrades = reboot_flagged = security = 0
        for h in hosts:
            st = states[h.name]
            if h.name not in offline and (st.system is not None or st.checked_at):
                online += 1
            upgrades += sum(1 for i in st.items if i.updatable)
            security += sum(1 for i in st.items if i.security and i.updatable)
            if (st.reboot_required or st.restart_pending) and not st.error:
                reboot_flagged += 1
        summary = {
            "total": len(hosts),
            "online": online,
            "offline": len(hosts) - online,
            "upgrades": upgrades,
            "security": security,
            "reboot_flagged": reboot_flagged,
        }
        # the view's revision: the newest checked_at — base.html reloads
        # the page when the ping reports a newer one
        states_rev = max((st.checked_at for st in states.values()
                          if st.checked_at), default=0)
        return render_template(
            "dashboard.html",
            hosts=hosts,
            dash_sort=dash_sort,
            states=states,
            active=active,
            thresholds=thresholds,
            summary=summary,
            offline=offline,
            self_host=self_host,
            selfupdate_available=_selfupdate_state["behind"] is not False,
            states_rev=states_rev,
            git_head=git_head,
            now=time.time(),
        )

    @app.route("/h/<name>")
    def host_page(name):
        h = get_host(name)
        history = hist.recent(name, limit=30)
        installed_events = [
            {"ts": e["ts"], "packages": e["detail"].get("installed") or []}
            for e in history
            if e["kind"] == "upgrade" and e["detail"].get("installed")
        ]
        # effective alert thresholds drive the syspanel bar colours — the same
        # tiers the dashboard meters use (the dashboard is canonical)
        th = notify.effective_thresholds(h)
        thresholds = {
            "cpu": th.get("cpu_pct") or 85,
            "mem": th.get("mem_pct") or 90,
            "disk": th.get("disk_pct") or 90,
        }
        # updates-table order is a per-host preference applied at render
        # time — changing it takes effect without a re-check, and a stale
        # stored order gets corrected on view
        st = states[name]
        if getattr(h, "sort", "security") == "alpha":
            st.items = sorted(st.items, key=lambda i: i.name.lower())
        else:
            st.items = sorted(st.items,
                              key=lambda i: (not i.security, i.name.lower()))
        return render_template(
            "host.html",
            host=h,
            state=st,
            active=mgr.active_for_host(name),
            history=history,
            installed_events=installed_events,
            th=thresholds,
            selfupdate_available=_selfupdate_state["behind"] is not False,
            git_head=git_head,
            now=time.time(),
        )

    # -- host management ------------------------------------------------------------

    @app.route("/hosts")
    def hosts_page():
        return render_template(
            "hosts.html",
            hosts=store.all(),
            msg=request.args.get("msg"),
        )

    @app.route("/hosts/new")
    def hosts_new():
        return render_template("host_new.html", host=None, errors={}, form={})

    @app.route("/hosts", methods=["POST"])
    def hosts_create():
        f = request.form
        host, errors = parse_host_form(f)
        if host is None:
            return render_template(
                "host_new.html", host=None, errors=errors, form=f), 400
        try:
            store.add(host)
        except ValueError as exc:
            return render_template(
                "host_new.html", host=None, errors={"name": str(exc)}, form=f
            ), 400
        audit.info("host added: %s (%s)", host.name, host.type)
        states[host.name] = HostState()
        persist_states()
        return redirect(url_for("hosts_page", msg=f"added {host.name}"))

    def _host_source_options(h) -> list:
        """Source (origin) labels the auto-update picker offers.

        ha and qnap carry a static vocabulary (the backends' origin
        labels); apt's origins are the repo names a check ever found —
        state.seen accumulates them, so the list never shrinks."""
        t = getattr(h, "type", None) or "apt"
        if t == "ha":
            from .backends.ha import _ORIGIN
            return sorted(set(_ORIGIN.values()))
        if t == "qnap":
            return ["app center", "plex feed", "qnap firmware"]
        st = states.get(h.name)
        srcs: set = set()
        for p in ((st.seen if st else None) or []):
            if isinstance(p, (list, tuple)) and len(p) > 2:
                srcs |= {o.strip() for o in (p[2] or "").split(",")
                         if o.strip()}
        for i in ((st.items if st else None) or []):
            srcs |= {o.strip() for o in (i.origin or "").split(",")
                     if o.strip()}
        return sorted(srcs)

    @app.route("/hosts/<name>/edit")
    def hosts_edit(name):
        h = get_host(name)
        return render_template("host_edit.html", host=h, errors={}, form={},
                               source_options=_host_source_options(h))

    @app.route("/hosts/<name>", methods=["POST"])
    def hosts_update(name):
        existing = get_host(name)
        host, errors = parse_host_form(request.form, existing=existing)
        if host is None:
            return render_template(
                "host_edit.html", host=existing, errors=errors,
                form=request.form,
                source_options=_host_source_options(existing)
            ), 400
        if host.name != name:
            return render_template(
                "host_edit.html",
                host=existing,
                errors={"name": "name is immutable — remove and re-add to rename"},
                form=request.form,
                source_options=_host_source_options(existing),
            ), 400
        store.update(name, host)
        audit.info("host edited: %s", name)
        states.setdefault(name, HostState())
        persist_states()
        return redirect(url_for("hosts_page", msg=f"updated {name}"))

    @app.route("/hosts/<name>/delete", methods=["POST"])
    def hosts_delete(name):
        get_host(name)
        if mgr.active_for_host(name):
            abort(409, "a job is running on this host")
        store.remove(name)
        audit.info("host removed: %s", name)
        states.pop(name, None)
        persist_states()
        return redirect(url_for("hosts_page", msg=f"removed {name}"))

    # -- check / upgrade / reboot ------------------------------------------------------

    @app.route("/h/<name>/check", methods=["POST"])
    def host_check(name):
        h = get_host(name)
        if mgr.active_for_host(h.name):
            abort(409, "a job is already running on this host")
        job = mgr.submit(h.name, "check", job_check, host_obj=h)
        return jsonify(job=job.to_dict())

    @app.route("/h/<name>/upgrade", methods=["POST"])
    def host_upgrade(name):
        h = get_host(name)
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            data = {}
        pkgs = data.get("packages") or []
        if not data.get("all") and not pkgs:
            abort(400, "no packages selected")
        if mgr.active_for_host(h.name):
            abort(409, "a job is already running on this host")
        job = mgr.submit(h.name, "upgrade", job_upgrade, host_obj=h, packages=pkgs)
        return jsonify(job=job.to_dict())

    @app.route("/h/<name>/reboot", methods=["POST"])
    def host_reboot(name):
        h = get_host(name)
        if not _ssh_reboot_spec(h):
            if h.type == "agh":
                abort(400, "AGH host — the update restarts AGH itself; there is "
                           "no SSH reboot path")
            if h.ha_token_only:
                abort(400, "token-only HA host — the reboot job issues reboot over "
                           "SSH; add an SSH key or password, or reboot from the HAOS UI")
            abort(400, "no backend on this host has an SSH reboot path")
        if mgr.active_for_host(h.name):
            abort(409, "a job is already running on this host")
        job = mgr.submit(h.name, "reboot", job_reboot, host_obj=h)
        return jsonify(job=job.to_dict())

    @app.route("/h/<name>/core-restart", methods=["POST"])
    def host_core_restart(name):
        """Restart HA Core — the light reboot path (HA hosts only). Goes
        through the Core API + token, so a token-only host works too."""
        h = get_host(name)
        if getattr(h, "type", "apt") != "ha":
            abort(400, "core restart applies to HA hosts — it restarts the "
                       "Core container through the Core API")
        if mgr.active_for_host(h.name):
            abort(409, "a job is already running on this host")
        job = mgr.submit(h.name, "core_restart", job_core_restart, host_obj=h)
        return jsonify(job=job.to_dict())

    @app.route("/h/<name>/restart-cleared", methods=["POST"])
    def host_restart_cleared(name):
        """Clear a stale restart flag — the restart already happened outside
        updata (the HA UI, `ha core restart`), so the drop detection's flag
        is out of date. HA hosts only; no job — just the flag."""
        h = get_host(name)
        if getattr(h, "type", "apt") != "ha":
            abort(400, "the restart flag applies to HA hosts")
        st = states.get(h.name)
        if st is None or not st.restart_pending:
            abort(409, "no restart pending on this host")
        st.restart_pending = False
        st.restart_kind = "host"
        st.restart_flagged_at = None
        persist_states()
        hist.record(h.name, "restart_cleared",
                    detail="flag cleared — restarted outside updata")
        return jsonify(ok=True)

    @app.route("/h/<name>/selfupdate", methods=["POST"])
    def host_selfupdate(name):
        """Pull origin/main + reset + restart — the updata host only."""
        h = get_host(name)
        if h.name != self_host.name:
            abort(400, "self-update applies to the updata host only")
        if in_container:
            abort(400, "updata runs in a container — updates arrive via "
                       "image pull/rebuild, not the self-update job")
        if mgr.active_for_host(h.name):
            abort(409, "a job is already running on this host")
        job = mgr.submit(h.name, "selfupdate", job_selfupdate, host_obj=h)
        return jsonify(job=job.to_dict())

    @app.route("/api/ping")
    def api_ping():
        """Open-page heartbeat (base.html) — an open tab means someone is
        connected, so the stats sampler keeps running. It also carries the
        state revision (the newest checked_at across all hosts): base.html
        reloads the view when it is older than the state, so a job's verify
        re-check reaches an open dashboard without a manual refresh."""
        rev = max((st.checked_at for st in states.values() if st.checked_at),
                  default=0)
        return jsonify(ok=True, rev=rev)

    @app.route("/api/stats")
    def api_stats():
        """This box's own snapshot — STATS_CMD read locally, no SSH
        round-trip — plus the sampler's latest per-host snapshots.
        Session-gated like the rest of the API, with one exception: a
        shared stats token (X-Updata-Stats-Key header, settings page)
        lets the homepage dashboard's Raspberry Pi card poll it without
        a session. Any request counts as activity, so an open consumer
        keeps the sampler in its active tick rate."""
        snap = None
        try:
            p = subprocess.run(STATS_CMD, shell=True, capture_output=True,
                               text=True, timeout=20)
            if p.returncode == 0:
                snap = parse_stats(p.stdout)
        except Exception:
            pass
        return jsonify(local=snap,
                       hosts={name: st.system for name, st in states.items()
                              if st.system})

    @app.route("/sw.js")
    def sw_js():
        """The service worker, served at the root so its scope covers the
        whole app — a /static/ copy would be scoped to /static/ only.
        Public like the static files: inert JS with no secrets, and the
        browser must fetch it before any login."""
        return send_from_directory(app.static_folder, "sw.js",
                                   mimetype="application/javascript")

    @app.route("/api/check-all", methods=["POST"])
    def check_all():
        submitted = []
        for h in store.all():
            if getattr(h, "self", False):
                continue  # the updata host is checked from its own panel
            if not mgr.active_for_host(h.name):
                job = mgr.submit(h.name, "check", job_check, host_obj=h)
                submitted.append(job.to_dict())
        return jsonify(jobs=submitted)

    @app.route("/api/fleet/upgrade", methods=["POST"])
    def fleet_upgrade():
        """Upgrade all pending updates on every idle host. Each backend gets
        an empty selection: job_upgrade expands it into the host's last-
        check listed items (all-mode only for a never-checked host)."""
        submitted = []
        for h in store.all():
            if getattr(h, "self", False):
                continue
            if not mgr.active_for_host(h.name):
                job = mgr.submit(h.name, "upgrade", job_upgrade,
                                 host_obj=h, packages=[])
                submitted.append(job.to_dict())
        return jsonify(jobs=submitted)

    @app.route("/api/fleet/reboot", methods=["POST"])
    def fleet_reboot():
        """Restart every idle host flagged for a restart. The same split the
        auto-restart chain uses: an HA host flagged core gets the light Core
        restart (through the Core API, so a token-only host works), and
        everything else — a host-flagged HA machine, an apt/qnap kernel flag
        — gets the SSH host reboot."""
        submitted = []
        for h in store.all():
            if getattr(h, "self", False):
                continue
            st = states[h.name]
            if not ((st.reboot_required or st.restart_pending) and not st.error
                    and not mgr.active_for_host(h.name)):
                continue
            if (st.restart_pending and st.restart_kind == "core"
                    and getattr(h, "type", "apt") == "ha"):
                job = mgr.submit(h.name, "core_restart",
                                 job_core_restart, host_obj=h)
            else:
                job = mgr.submit(h.name, "reboot", job_reboot, host_obj=h)
            submitted.append(job.to_dict())
        return jsonify(jobs=submitted)

    @app.route("/api/dashboard/sort", methods=["POST"])
    def api_dashboard_sort():
        mode = (request.get_json(silent=True) or {}).get("sort")
        if mode not in ("custom", "name", "type"):
            return jsonify(error="sort must be custom, name or type"), 400
        settings.set_dashboard_sort(mode)
        return jsonify(ok=True, sort=mode)

    @app.route("/api/dashboard/order", methods=["POST"])
    def api_dashboard_order():
        order = (request.get_json(silent=True) or {}).get("order")
        if not isinstance(order, list):
            return jsonify(error="order must be a list of host names"), 400
        known = [h.name for h in store.all() if not getattr(h, "self", False)]
        cleaned = [n for n in order if n in known]
        cleaned += [n for n in known if n not in cleaned]
        settings.set_dashboard_order(cleaned)
        settings.set_dashboard_sort("custom")
        return jsonify(ok=True, order=cleaned)

    @app.route("/api/host/<name>/active")
    def host_active(name):
        get_host(name)
        job = mgr.active_for_host(name)
        return jsonify(job=job.to_dict() if job else None)

    @app.route("/api/jobs/<jid>")
    def job_api(jid):
        job = mgr.jobs.get(jid)
        if job is None:
            abort(404)
        return jsonify(job=job.to_dict())

    @app.route("/job/<jid>")
    def job_page(jid):
        job = mgr.jobs.get(jid)
        if job is None:
            abort(404)
        return render_template("job.html", job=job)

    # -- endpoint access -----------------------------------------------------------

    @app.route("/access")
    def access_page():
        # the endpoint-access guide lives in the settings access tab now —
        # /access (and the legacy /keys chain) deep-link into it, and the
        # tab JS opens the panel from the hash
        return redirect(url_for("settings_page") + "#access")

    @app.route("/keys")
    def keys_redirect():
        return redirect(url_for("access_page"))

    @app.route("/access/generate", methods=["POST"])
    def access_generate():
        force = request.form.get("force") == "1"
        result = km.generate(force=force)
        msg = "key generated" if result.get("generated") else "key already existed"
        return redirect(url_for("settings_page", msg=msg) + "#access")

    @app.route("/api/host/<name>/ssh-test", methods=["POST"])
    def host_ssh_test(name):
        h = get_host(name)
        sh = ssh.SSHHost(h)
        try:
            rc, out, err = sh.run("echo updata-ok; uname -n", timeout=20, sudo=False)
            return jsonify(
                ok=(rc == 0 and "updata-ok" in out),
                detail=(out.strip() or err.strip())[:300],
                rc=rc,
            )
        except Exception as exc:  # noqa: BLE001
            return jsonify(ok=False, detail=f"{type(exc).__name__}: {exc}", rc=None)

    @app.route("/hosts/test", methods=["POST"])
    def hosts_test():
        """Test button on the add/edit host form: probe the entered values
        without saving. Same field names as the host form; on edit a blank
        password means "use the stored one" (parse_host_form merges)."""
        f = request.form
        name = (f.get("name") or "").strip()
        existing = None
        if name:
            # store.get, not get_host: an unknown name is the normal case
            # on the add form (get_host aborts 404)
            existing = store.get(name)
            if existing is None and name == self_host.name:
                existing = self_host
        h, errors = parse_host_form(f, existing=existing)
        if h is None:
            first = next(iter(errors.values())) if errors else "invalid form"
            return jsonify(ok=False, detail="form: %s" % first)
        ok, detail = _probe_host(h)
        return jsonify(ok=ok, detail=detail)

    # -- auth ---------------------------------------------------------------------

    @app.before_request
    def require_login():
        activity["ts"] = time.time()  # any request counts as "connected"
        if request.endpoint in ("static", "login", "sw_js"):
            return None
        if session.get("auth"):
            if sessions.active(session.get("sid")):
                return None
            session.clear()  # revoked or idle-expired: elsewhere-login,
                             # password change, or 30 min of no requests
        # v0.95.0: /api/stats accepts a shared stats token instead of a
        # session — the homepage dashboard's Pi card polls it stateless
        # (X-Updata-Stats-Key header). Empty token = endpoint stays gated.
        if request.path == "/api/stats":
            tok = settings.stats_token()
            supplied = request.headers.get("X-Updata-Stats-Key") or ""
            if tok and hmac.compare_digest(supplied, tok):
                return None
        if request.path.startswith("/api/"):
            return jsonify(error="auth required"), 401
        return redirect(url_for("login"))

    # per-IP failed sign-in timestamps (login rate limiting)
    _login_fails: dict[str, list[float]] = {}

    @app.route("/login", methods=["GET", "POST"])
    def login():
        # v0.86.0: signing in always lands on the dashboard — the gate and
        # the ping-401 branch no longer carry a next param, and neither
        # redirect below honours one
        if session.get("auth") and sessions.active(session.get("sid")):
            return redirect(url_for("dashboard"))
        rec = auth.get()
        setup = rec is None
        user = settings.username()
        if request.method == "POST":
            # slow down repeated failures so a brute force from one
            # address can't hammer the password check: after 5 misses
            # in a minute, each attempt waits 2s (invisible when you
            # type it right the first time)
            _now = time.time()
            for _ip in list(_login_fails):  # prune stale entries
                _login_fails[_ip] = [t for t in _login_fails[_ip]
                                     if _now - t < 60]
                if not _login_fails[_ip]:
                    del _login_fails[_ip]
            _fails = _login_fails.get(request.remote_addr, [])
            _login_fails[request.remote_addr] = _fails
            if len(_fails) >= 5:
                time.sleep(2)

            def _bad(**kw):
                audit.info("login failed from %s (%s)",
                           request.remote_addr,
                           kw.get("error", "bad credentials"))
                _login_fails.setdefault(request.remote_addr, []).append(
                    time.time())
                return render_template("login.html", **kw), 401

            # v0.89.0: the username is required at sign-in too. A missing or
            # wrong one folds into a single 401 — no enumeration oracle; the
            # password error stays distinct because by then the username is
            # verified, so nothing new leaks.
            uname = (request.form.get("username") or "").strip()
            pw = request.form.get("password") or ""
            if setup:
                if not uname:
                    return render_template(
                        "login.html", setup=True, user=uname or user,
                        error="username is required",
                    ), 400
                pw2 = request.form.get("password2") or ""
                if len(pw) < 8:
                    return render_template(
                        "login.html", setup=True, user=uname or user,
                        error="password must be at least 8 characters",
                    ), 400
                if pw != pw2:
                    return render_template(
                        "login.html", setup=True, user=uname or user,
                        error="passwords do not match",
                    ), 400
                auth.set_password(pw)
                # first run picks the admin name — set_password writes
                # auth.json with the default user, so sync both stores after
                if uname != user:
                    settings.set_username(uname)
                    auth.set_username(uname)
            elif uname != user:
                return _bad(setup=False, user=user,
                            totp=auth.totp_enabled(),
                            error="wrong username or password")
            elif not auth.check(pw):
                return _bad(setup=False, user=user,
                            totp=auth.totp_enabled(), error="wrong password")
            secret = auth.totp_secret()
            if secret:
                raw = request.form.get("totp_code") or ""
                if not verify_totp(secret, raw) \
                        and not auth.use_recovery_code(raw):
                    return _bad(setup=False, user=user,
                                totp=True, error="invalid 2FA code")
            _login_fails.pop(request.remote_addr, None)
            audit.info("login ok from %s", request.remote_addr)
            session.clear()
            session["auth"] = True
            session["sid"] = sessions.issue()  # single-session: others revoked
            return redirect(url_for("dashboard"))
        return render_template(
            "login.html", setup=setup, user=user,
            totp=auth.totp_enabled(),
        )

    @app.route("/logout")
    def logout():
        sessions.revoke(session.get("sid"))
        session.clear()
        return redirect(url_for("login"))

    @app.route("/account", methods=["GET", "POST"])
    def account():
        user = settings.username()
        if request.method == "POST":
            old = request.form.get("old") or ""
            new = request.form.get("new") or ""
            new2 = request.form.get("new2") or ""
            if len(new) < 8:
                return render_template(
                    "account.html", user=user,
                    error="new password must be at least 8 characters",
                ), 400
            if new != new2:
                return render_template(
                    "account.html", user=user, error="new passwords do not match",
                ), 400
            if not auth.change(old, new):
                return render_template(
                    "account.html", user=user, error="current password is wrong",
                ), 401
            sessions.revoke_all()  # every session dies, including this one
            return render_template("account.html", user=user, msg="password changed")
        return redirect(url_for("settings_page"))

    # -- settings --------------------------------------------------------------------

    @app.route("/settings")
    def settings_page():
        # (label, path, exists) — the panel marks files that haven't been
        # created yet (notify.json / settings.json appear on first save)
        paths = [
            ("hosts.yaml", store.path),
            ("history.db", hist.path),
            ("state.json", statestore.path),
            ("ssh keys", km.dir),
            ("auth.json", auth.auth_path),
            ("session secret", auth.secret_path),
            ("notify.json", notify.path),
            ("sessions.json", sessions.path),
            ("settings.json", settings.path),
        ]
        paths = [(label, str(p), Path(str(p)).exists())
                 for label, p in paths]
        # the Notifications section lives here now — pass the same data the
        # old /notifications page used
        cfg = notify.config()
        state = notify.state()
        for st in state.values():
            st["counts_s"] = (
                ", ".join(f"{n} {k}" for k, n in st.get("counts", {}).items()) or "—"
            )
        # scheduled checks (v0.85.0): interval mode or day/time mode
        sched = cfg.get("schedule") or {}
        sched_mode = ("schedule" if sched.get("mode") == "schedule"
                      else "interval")
        sched_times = sched.get("times") or [""]
        sched_pattern = sched.get("pattern") or "daily"
        sched_days = sched.get("days") or []
        # the discord service's config feeds the settings form; offline
        # alerts get their own block
        svc_discord = next((s for s in cfg.get("services", [])
                            if s.get("type") == "discord"), {})
        svc_telegram = next((s for s in cfg.get("services", [])
                             if s.get("type") == "telegram"), {})
        # per-host notification tabs: the fleet hosts + the updata host, each
        # pre-filled with its effective (inherited) notification config
        notify_hosts = [self_host] + [h for h in store.all()
                                      if not getattr(h, "self", False)]
        host_eff = {
            h.name: {
                "categories": notify.effective_categories(h.name),
                "thresholds": notify.effective_thresholds(h),
                "offline": notify.effective_offline(h.name),
            }
            for h in notify_hosts
        }
        # each host tab's category checkboxes are filtered to what its type
        # can produce — a qnap host can't carry security/kernel/ha findings
        host_cats = {
            h.name: relevant_categories(getattr(h, "type", "apt"))
            for h in notify_hosts
        }
        return render_template(
            "settings.html",
            username=settings.username(),
            port=settings.port(),
            stats_token=settings.stats_token(),
            paths=paths,
            totp=auth.totp_enabled(),
            recovery_count=len(auth.recovery_codes()),
            cfg=cfg, state=state, categories=CATEGORIES,
            sa=cfg["system_alerts"], oa=cfg["offline_alerts"],
            svc_discord=svc_discord,
            svc_telegram=svc_telegram,
            sched_mode=sched_mode, sched_times=sched_times,
            sched_pattern=sched_pattern, sched_days=sched_days,
            notify_hosts=notify_hosts, host_eff=host_eff,
            host_cats=host_cats,
            # the endpoint-access guide lives in the settings access tab
            hosts=store.all(), keyinfo=km.info(),
            msg=request.args.get("msg"), err=request.args.get("err"),
        )

    @app.route("/settings", methods=["POST"])
    def settings_save():
        f = request.form
        action = f.get("action")
        if action in ("mfa_setup", "mfa_reset", "mfa_recover"):
            if not auth.check(f.get("password") or ""):
                return redirect(url_for("settings_page",
                                        err="2FA: current password is wrong"))
            if action == "mfa_recover":
                codes = generate_recovery_codes()
                auth.set_recovery_codes(
                    [recovery_code_hash(c) for c in codes])
                auth.set_recovery_pending(codes)
                return redirect(url_for("mfa_recovery_page"))
            if action == "mfa_reset":
                auth.disable_totp()
            auth.set_totp_pending(generate_totp_secret())
            return redirect(url_for("mfa_page"))
        if action == "accent":
            name = f.get("accent") or ""
            if name not in ACCENT_NAMES:
                return redirect(url_for("settings_page", err="unknown accent"))
            settings.set_accent(name)
            return redirect(url_for("settings_page", msg=f"accent: {name}"))
        if action == "stats_token":
            tok = (f.get("stats_token") or "").strip()
            if not tok:
                return redirect(url_for(
                    "settings_page",
                    err="stats token: enter a value or use Regenerate"))
            settings.set_stats_token(tok)
            return redirect(url_for("settings_page", msg="stats token saved"))
        if action == "stats_token_gen":
            settings.set_stats_token(secrets.token_urlsafe(24))
            return redirect(url_for("settings_page",
                                    msg="stats token regenerated"))
        if action == "server":
            try:
                port = int(f.get("port") or 0)
                if not 1 <= port <= 65535:
                    raise ValueError
            except ValueError:
                return redirect(url_for("settings_page",
                                        err="port must be 1-65535"))
            settings.set_port(port)
            return redirect(url_for(
                "settings_page", msg=f"port saved — restart updata to use {port}"))
        # account
        username = (f.get("username") or "").strip()
        if not username or len(username) > 32 or " " in username:
            return redirect(url_for("settings_page",
                                    err="username: 1-32 chars, no spaces"))
        old = f.get("old") or ""
        new = f.get("new") or ""
        new2 = f.get("new2") or ""
        if new or old or new2:
            if len(new) < 8:
                return redirect(url_for(
                    "settings_page",
                    err="new password must be at least 8 characters"))
            if new != new2:
                return redirect(url_for("settings_page",
                                        err="new passwords do not match"))
            if not auth.change(old, new):
                return redirect(url_for("settings_page",
                                        err="current password is wrong"))
            sessions.revoke_all()  # every session dies, including this one
        settings.set_username(username)
        auth.set_username(username)
        return redirect(url_for("settings_page", msg="account saved"))

    @app.route("/settings/mfa", methods=["GET", "POST"])
    def mfa_page():
        pending = auth.totp_pending()
        if not pending:
            return redirect(url_for("settings_page"))
        if request.method == "POST":
            if verify_totp(pending, request.form.get("code") or ""):
                auth.enable_totp()
                codes = generate_recovery_codes()
                auth.set_recovery_codes(
                    [recovery_code_hash(c) for c in codes])
                auth.set_recovery_pending(codes)
                return redirect(url_for("mfa_recovery_page"))
            return redirect(url_for(
                "mfa_page",
                err="invalid code — wait for the next window and retry"))
        uri = totp_uri(settings.username(), pending)
        return render_template(
            "mfa.html", secret=pending, uri=uri, qr=totp_qr_svg(uri),
            msg=request.args.get("msg"), err=request.args.get("err"),
        )

    @app.route("/settings/mfa/recovery")
    def mfa_recovery_page():
        codes = auth.take_recovery_pending()
        if codes is None:
            return redirect(url_for("settings_page"))
        return render_template("recovery.html", codes=codes)

    # -- notifications ----------------------------------------------------------------

    @app.route("/notifications")
    def notifications_page():
        # notifications moved into the settings page as their own section —
        # keep the route so old links/bookmarks land there
        return redirect(url_for("settings_page") + "#notifications")

    @app.route("/notifications", methods=["POST"])
    def notifications_save():
        f = request.form

        def _num(name, default, lo, hi):
            try:
                v = float(f.get(name) or default)
            except ValueError:
                return default
            return int(max(lo, min(hi, v)))

        cats = {c: f.get(f"cat_{c}") == "on" for c in CATEGORIES}
        # per-host notification overrides: a host's group is stored only when
        # its submitted values differ from the effective (inherited) ones, so
        # an untouched host keeps inheriting the fleet defaults
        notify_hosts = [self_host] + [h for h in store.all()
                                      if not getattr(h, "self", False)]
        hosts_cfg = {}
        for h in notify_hosts:
            name = h.name
            pre = f"h_{name}_"
            if f.get(pre + "submitted") != "1":
                continue  # this host's panel wasn't in the form — inherit
            eff_cats = notify.effective_categories(name)
            eff_sys = notify.effective_thresholds(h)
            eff_off = notify.effective_offline(name)
            entry = {}
            # only the categories this host's type can produce are on the
            # form — the rest inherit from the effective set, so an
            # untouched tab still stores nothing
            sub_cats = dict(eff_cats)
            for c in relevant_categories(getattr(h, "type", "apt")):
                sub_cats[c] = f.get(pre + f"cat_{c}") == "on"
            if sub_cats != eff_cats:
                entry["categories"] = sub_cats
            sub_sys = {
                "enabled": f.get(pre + "sys_enabled") == "on",
                "disk_pct": _num(pre + "sys_disk", eff_sys.get("disk_pct", 90), 1, 100),
                "cpu_pct": _num(pre + "sys_cpu", eff_sys.get("cpu_pct", 85), 1, 100),
                "cpu_minutes": _num(pre + "sys_cpu_min", eff_sys.get("cpu_minutes", 5), 1, 1440),
                "mem_pct": _num(pre + "sys_mem", eff_sys.get("mem_pct", 90), 1, 100),
            }
            if sub_sys != eff_sys:
                entry["system_alerts"] = sub_sys
            sub_off = {
                "enabled": f.get(pre + "offline_enabled") == "on",
                "after_minutes": _num(pre + "offline_after", eff_off.get("after_minutes", 5), 1, 1440),
                "reboot_grace": _num(pre + "offline_grace", eff_off.get("reboot_grace", 15), 1, 1440),
            }
            if sub_off != eff_off:
                entry["offline_alerts"] = sub_off
            if entry:
                hosts_cfg[name] = entry
        try:
            interval = float(f.get("interval_hours") or 0)
            if interval < 0:
                raise ValueError
        except ValueError:
            interval = 0
        # -- scheduled checks (v0.85.0): mode, slot times, day pattern ---
        sched_mode = f.get("sched_mode")
        if sched_mode not in ("interval", "schedule"):
            sched_mode = "interval"
        times = sorted({t.strip() for t in f.getlist("sched_times")
                        if _TIME_RE.match((t or "").strip())})
        pattern = f.get("sched_pattern") or "daily"
        if pattern not in ("daily", "every2", "weekdays", "weekends",
                           "custom"):
            pattern = "daily"
        days = sorted({int(d) for d in f.getlist("sched_days")
                       if d.isdigit() and 0 <= int(d) <= 6})
        sched = {"mode": sched_mode, "times": times,
                 "pattern": pattern, "days": days}
        if pattern == "every2":
            # parity anchor — every 2 days counts from the day saved
            sched["anchor"] = datetime.date.today().toordinal()
        try:
            stats_iv = int(max(15, min(3600,
                                       float(f.get("stats_interval") or 60))))
        except ValueError:
            stats_iv = 60
        # blank bot token = keep the stored one (the form renders it
        # blank so it never sits in the page source)
        _cur_tg = next((s for s in (notify.config().get("services") or [])
                        if s.get("type") == "telegram"), {})
        _tg_token = (f.get("tg_token") or "").strip() \
            or _cur_tg.get("bot_token", "")
        cfg = {
            "enabled": f.get("enabled") == "on",
            "interval_hours": interval,
            "schedule": sched,
            "stats_interval": stats_iv,
            "idle_stats_interval": _num("idle_stats_interval", 300, 60, 3600),
            "categories": cats,
            # services: discord webhook + telegram bot — every enabled,
            # configured service receives each alert; the list is the
            # extension point for more
            "services": [
                {"type": "discord",
                 "webhook_url": (f.get("webhook_url") or "").strip(),
                 "enabled": True},
                {"type": "telegram",
                 "bot_token": _tg_token,
                 "chat_id": (f.get("tg_chat") or "").strip(),
                 "enabled": True},
            ],
            "system_alerts": {
                "enabled": f.get("sys_enabled") == "on",
                "disk_pct": _num("sys_disk", 90, 1, 100),
                "cpu_pct": _num("sys_cpu", 85, 1, 100),
                "cpu_minutes": _num("sys_cpu_min", 5, 1, 1440),
                "mem_pct": _num("sys_mem", 90, 1, 100),
            },
            "offline_alerts": {
                "enabled": f.get("offline_enabled") == "on",
                "after_minutes": _num("offline_after", 5, 1, 1440),
                "reboot_grace": _num("offline_grace", 15, 1, 1440),
            },
            "hosts": hosts_cfg,
        }
        notify.save(cfg)
        if f.get("action") == "test":
            if not notify.services_configured(cfg):
                return redirect(url_for(
                    "settings_page", err="no notification service configured")
                    + "#notifications")
            results = notify.send_test(cfg)
            ok = any(r[1] for r in results)
            detail = "; ".join(f"{r[0]}: {r[2]}" for r in results if not r[1])
            return redirect(url_for(
                "settings_page",
                msg="test sent ✓" if ok else f"test failed: {detail}")
                + "#notifications")
        return redirect(url_for("settings_page", msg="saved") + "#notifications")

    # -- scheduled checks --------------------------------------------------
    # Two modes: interval (every N hours — the original) and day/time
    # (fixed local times × a day pattern). The loop ticks every 30s either
    # way; interval mode keeps its first-tick-fires behaviour.

    def _scheduler_loop() -> None:
        """Every 30s: fire due scheduled checks across idle hosts."""
        next_run = 0.0
        last_fire: dict = {}
        while True:
            time.sleep(30)
            try:
                cfg = notify.config()
            except Exception:  # noqa: BLE001
                continue
            sched = cfg.get("schedule") or {}
            due = False
            due_slots: list[str] = []
            if sched.get("mode") == "schedule":
                due_slots = _sched_due(sched, last_fire)
                due = bool(due_slots)
            else:
                try:
                    ih = float(cfg.get("interval_hours") or 0)
                except (TypeError, ValueError):
                    ih = 0.0
                if ih > 0:
                    now = time.time()
                    if now >= next_run:
                        next_run = now + ih * 3600
                        due = True
            if due:
                submitted = False
                for h in store.all():
                    if getattr(h, "self", False):
                        continue
                    if not mgr.active_for_host(h.name):
                        mgr.submit(h.name, "check", job_check, host_obj=h)
                        submitted = True
                # only mark the slot fired when a check actually went
                # out — if every host was busy, the next tick retries
                if submitted and due_slots:
                    for slot in due_slots:
                        last_fire[slot] = time.time()

    threading.Thread(target=_scheduler_loop, daemon=True,
                     name="updata-scheduler").start()

    # self-update availability: the poll thread refreshes first, then
    # every 5 minutes — startup no longer blocks on a git fetch
    app.extensions["selfupdate_state"] = _selfupdate_state
    threading.Thread(target=_selfupdate_poll_loop, daemon=True,
                     name="updata-selfupdate-poll").start()

    # host -> the time it was first seen unreachable in a row. Drives the
    # offline alerts: a host is "down" once it has missed samples for
    # offline_alerts.after_minutes; a successful sample clears the clock.
    _offline_since: dict[str, float] = {}

    # reboot-aware offline alerts: job_reboot records each host it reboots
    # (file-backed — a self-reboot kills the process mid-flight); the
    # outage clock defers the offline alert inside the reboot-grace window
    # and escalates past it. Entries older than 24h are pruned on load.
    def _load_reboot_marks() -> dict:
        try:
            rec = json.loads(_reboot_marks_path().read_text())
        except Exception:  # noqa: BLE001
            return {}
        now = time.time()
        return {k: v for k, v in (rec or {}).items()
                if isinstance(v, dict)
                and now - float(v.get("started_at") or 0) < 86400}

    def _persist_reboot_marks() -> None:
        try:
            _reboot_marks_path().write_text(json.dumps(_reboot_marks))
        except Exception:  # noqa: BLE001
            pass

    _reboot_marks = _load_reboot_marks()
    app.extensions["reboot_marks"] = _reboot_marks

    def _offline_threshold_s(host_name: str | None = None) -> float:
        """Offline-alert threshold in seconds — the fleet default, or a
        host's own override when host_name is given."""
        oa = (notify.effective_offline(host_name) if host_name is not None
              else notify.config().get("offline_alerts", {}))
        try:
            return float(oa.get("after_minutes", 5)) * 60
        except (TypeError, ValueError):
            return 300.0

    def _stats_cycle() -> None:
        """One sampling pass: stats + threshold + offline alerts per host.

        Runs always — headless alerts (storage full / CPU maxed / a host
        gone offline) notify the services even when nobody's connected.
        """
        # the updata host is sampled too — it runs locally, no SSH needed
        sampled = [self_host] + [x for x in store.all()
                                 if not getattr(x, "self", False)]
        for h in sampled:
            if (getattr(h, "type", "apt") == "ha"
                    and not ha_wants_stats(h)):
                continue  # API-monitored; stats need SSH credentials
            if getattr(h, "type", "apt") == "agh":
                continue  # API-monitored over HTTP; no SSH at all
            try:
                snap = sampler.sample(h)
            except Exception:  # noqa: BLE001
                snap = None
            now = time.time()
            if snap is None:
                # unreachable: start (or continue) the outage clock and
                # alert once it has been down for at least the threshold —
                # unless updata rebooted this host recently and the reboot
                # grace window hasn't elapsed (a reboot is expected
                # downtime; past the grace, one "still offline after
                # reboot" alert fires instead)
                since = _offline_since.setdefault(h.name, now)
                if now - since >= _offline_threshold_s(h.name):
                    rb = _reboot_marks.get(h.name)
                    try:
                        grace_s = float(notify.effective_offline(h.name)
                                        .get("reboot_grace", 15)) * 60
                    except (TypeError, ValueError):
                        grace_s = 900.0
                    if rb and now - float(rb.get("started_at") or 0) < grace_s:
                        pass  # inside the expected reboot window — deferred
                    else:
                        try:
                            notify.notify_offline(
                                h.name, now - since, rebooted=bool(rb),
                                since_reboot_s=(now
                                                - float(rb.get("started_at") or 0))
                                if rb else None,
                                grace_s=grace_s)
                        except Exception:  # noqa: BLE001
                            pass
                continue
            # reachable: clear the reboot marker (the window is over) and
            # the outage clock + a recovery note if this outage had
            # actually alerted
            rb = _reboot_marks.pop(h.name, None)
            if rb is not None:
                _persist_reboot_marks()
            if h.name in _offline_since:
                down_for = now - _offline_since.pop(h.name)
                try:
                    notify.notify_online(h.name, down_for,
                                         rebooted=rb is not None)
                except Exception:  # noqa: BLE001
                    pass
            try:
                states[h.name].system = snap
                viols = sampler.violations(
                    h.name, snap, notify.effective_thresholds(h))
                notify.notify_system(h.name, viols)
            except Exception:  # noqa: BLE001
                pass

    app.extensions["stats_cycle"] = _stats_cycle
    # the outage clock, exposed for tests (and future offline tooling)
    app.extensions["offline_since"] = _offline_since

    def _stats_loop() -> None:
        last_idle = 0.0
        while True:
            cfg = notify.config()
            now = time.time()
            # Two-tier rate: sample every tick while the UI is active,
            # slower while idle — never sparser than the sustained-CPU
            # window can tolerate (idle_interval guards that).
            if not stats_idle(activity) or now - last_idle >= idle_interval(cfg):
                _stats_cycle()
                last_idle = now
            try:
                iv = float(cfg.get("stats_interval") or 60)
            except (TypeError, ValueError):
                iv = 60.0
            time.sleep(max(15.0, min(3600.0, iv)))

    threading.Thread(target=_stats_loop, daemon=True,
                     name="updata-stats").start()

    # -- template helpers -------------------------------------------------------------

    @app.context_processor
    def inject_version():
        # cache-bust the stylesheet: every release gets a fresh style.css
        # URL, so a stale cached copy can't shadow a CSS fix
        return {"app_version": __version__, "in_container": in_container,
                "accent": settings.accent(), "accent_choices": ACCENTS}

    @app.template_filter("reltime")
    def reltime(ts):
        if not ts:
            return "never"
        delta = max(0, time.time() - ts)
        if delta < 60:
            return "just now"
        if delta < 3600:
            return f"{int(delta // 60)}m ago"
        if delta < 86400:
            return f"{int(delta // 3600)}h ago"
        return f"{int(delta // 86400)}d ago"

    @app.template_filter("uptime")
    def uptime_fmt(s):
        """Seconds since boot -> "5d 3h" / "3h 32m" / "12m"."""
        if not s:
            return ""
        s = int(s)
        d, rem = divmod(s, 86400)
        h, rem = divmod(rem, 3600)
        m = rem // 60
        parts = []
        if d:
            parts.append(f"{d}d")
        if h:
            parts.append(f"{h}h")
        if m or not parts:
            parts.append(f"{m}m")
        return " ".join(parts)

    @app.template_filter("dt")
    def dt(ts):
        if not ts:
            return "—"
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))

    return app