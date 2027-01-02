"""Notification services for updata — findings, system alerts, offline.

A *service* is a destination that receives notifications: a Discord webhook
or a Telegram bot today. Every alert is built as a service-agnostic
`Message` (title + body lines + accent colour) and dispatched to each enabled,
configured service, which renders it in its own format. Discord delegates the
webhook POST to NotifyManager.send; Telegram owns its own transport (the bot
API, chunked to the 4096-char message cap).

Noise control: a check produces N findings, but only *high-priority* ones
count — security updates, kernel updates, pending reboots, QNAP firmware
and qpkg updates (each toggleable). Findings are fingerprinted per host;
you're notified when the set changes, not on every check. Offline alerts fire
once a host has been unreachable for `offline_alerts.after_minutes` and clear
(with a recovery note) when it answers the sampler again.

Config lives in data/notify.json (0600, gitignored):
  enabled, interval_hours (0 = manual only),
  services [{type: discord, webhook_url, enabled} |
            {type: telegram, bot_token, chat_id, enabled}, …],
  categories {security, kernel, reboot, firmware, qpkg, plex, ha, agh},
  system_alerts {enabled, disk_pct, cpu_pct, cpu_minutes, mem_pct},
  offline_alerts {enabled, after_minutes},
  hosts {name: {categories, system_alerts, offline_alerts}} — per-host
    overrides; a host with no entry inherits the fleet defaults,
  state {host: {fingerprint, ts, ok, counts, sys_fp, sys_ts, off_fp, …}}

A legacy top-level `webhook_url` (pre-services config) is migrated to a
discord service on load, so existing notify.json files keep working.
"""

import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .stats import alert_thresholds

BASE_DIR = Path(__file__).resolve().parent.parent

CATEGORIES = ("security", "kernel", "reboot", "firmware", "qpkg", "plex",
              "ha", "agh")

KERNEL_RE = re.compile(
    r"^(linux-image|linux-headers|linux-modules|linux-generic|pve-kernel|kernel)"
)

# which high-priority categories each host type can produce — classify()
# draws security/kernel from apt packages, firmware/qpkg from the QNAP
# backend, ha releases from the HA backend, and the reboot flag from apt
# and qnap. The per-host notification tabs show only their type's set;
# the fleet tab keeps all of them.
CATEGORY_TYPES = {
    "apt": ("security", "kernel", "reboot"),
    "qnap": ("firmware", "qpkg", "plex", "reboot"),
    "ha": ("ha",),
    "agh": ("agh",),
}


def relevant_categories(host_type: str) -> tuple:
    """The categories a host type can produce (unknown types: all)."""
    return CATEGORY_TYPES.get(host_type, CATEGORIES)

ORANGE = 0xE8823C
RED = 0xF0604D
GREEN = 0x3FB950

DEFAULTS = {
    "enabled": True,
    "interval_hours": 0,
    "stats_interval": 60,
    "idle_stats_interval": 300,
    "categories": {c: True for c in CATEGORIES},
    "system_alerts": {"enabled": True, "disk_pct": 90, "cpu_pct": 85,
                      "cpu_minutes": 5, "mem_pct": 90},
    "offline_alerts": {"enabled": True, "after_minutes": 5,
                       "reboot_grace": 15},
    "services": [],
    # per-host notification overrides: {name: {categories, system_alerts,
    # offline_alerts}} — a host with no entry inherits the fleet defaults
    "hosts": {},
}


@dataclass
class Message:
    """A service-agnostic notification: title + body lines + accent colour."""
    title: str
    lines: list = field(default_factory=list)
    color: int = ORANGE

    @property
    def body(self) -> str:
        return "\n".join(self.lines)


# -- services --------------------------------------------------------------------
# A service renders a Message and delivers it; send() returns (ok, detail).
# Services register by type_name. Discord delegates the HTTP POST to
# NotifyManager.send (the webhook transport); Telegram implements its own
# transport in send() — the bot API, chunked to the 4096-char cap.

SERVICES: dict = {}


def _register(cls):
    SERVICES[cls.type_name] = cls
    return cls


@_register
class DiscordService:
    type_name = "discord"
    label = "Discord webhook"

    def __init__(self, cfg: dict, manager):
        self.cfg = cfg
        self.manager = manager
        self.webhook_url = (cfg.get("webhook_url") or "").strip()

    def configured(self) -> bool:
        return bool(self.webhook_url)

    def send(self, msg: Message):
        if not self.webhook_url:
            return False, "no webhook URL"
        embed = {
            "title": msg.title,
            "description": msg.body[:4000],
            "color": msg.color,
            "footer": {"text": "updata"},
        }
        return self.manager.send(self.webhook_url, [embed])


@_register
class TelegramService:
    """A Telegram bot chat. Setup: a @BotFather bot token plus the chat id
    of wherever alerts should land — the settings page walks an end user
    through both. No embeds on this side: the Message renders as markdown
    and chunks to the bot API's 4096-char message cap."""

    type_name = "telegram"
    label = "Telegram bot"

    def __init__(self, cfg: dict, manager):
        self.cfg = cfg
        self.manager = manager
        self.bot_token = (cfg.get("bot_token") or "").strip()
        self.chat_id = str(cfg.get("chat_id") or "").strip()

    def configured(self) -> bool:
        return bool(self.bot_token and self.chat_id)

    @staticmethod
    def render(msg: Message) -> str:
        """Message -> telegram text: bold title, body below."""
        parts = []
        if msg.title:
            parts.append(f"**{msg.title}**")
        if msg.body:
            parts.append(msg.body)
        return "\n\n".join(parts) or "updata"

    def send(self, msg: Message):
        if not self.bot_token:
            return False, "no bot token set"
        if not self.chat_id:
            return False, ("no chat id set — message your bot first, then "
                           "read the chat id from getUpdates")
        text = self.render(msg)
        while text:
            ok, detail = self._post(text[:4096])
            if not ok:
                return ok, detail
            text = text[4096:]
        return True, "HTTP 200"

    def _post(self, text: str):
        """One sendMessage call. The bot API answers errors with a JSON
        body describing them — surface the description in the detail."""
        url = ("https://api.telegram.org/bot" + self.bot_token
               + "/sendMessage")
        payload = json.dumps({"chat_id": self.chat_id, "text": text}).encode()
        req = urllib.request.Request(
            url, data=payload,
            headers={"Content-Type": "application/json",
                     "User-Agent": "updata"},
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return (200 <= resp.status < 300), f"HTTP {resp.status}"
        except urllib.error.HTTPError as exc:
            desc = ""
            try:
                body = json.loads(exc.read().decode("utf-8", "replace"))
                desc = body.get("description") or ""
            except Exception:  # noqa: BLE001
                pass
            return False, f"HTTP {exc.code}" + (f": {desc}" if desc else "")
        except Exception as exc:  # noqa: BLE001
            return False, f"{type(exc).__name__}: {exc}"


def _fmt_duration(seconds: float) -> str:
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    h, m = seconds // 3600, (seconds % 3600) // 60
    return f"{h}h {m}m" if m else f"{h}h"


class NotifyManager:
    def __init__(self, path: str | None = None):
        self.path = Path(
            path or os.environ.get("UPDATA_NOTIFY") or BASE_DIR / "data" / "notify.json"
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._cache: dict | None = None

    # -- config / state -------------------------------------------------------

    def config(self) -> dict:
        with self._lock:
            if self._cache is None:
                if self.path.exists():
                    try:
                        self._cache = json.loads(self.path.read_text())
                    except Exception:  # noqa: BLE001
                        self._cache = {}
                else:
                    self._cache = {}
        cfg = {**DEFAULTS, **{k: v for k, v in self._cache.items() if k != "state"}}
        cfg["categories"] = {**DEFAULTS["categories"], **cfg.get("categories", {})}
        cfg["system_alerts"] = {**DEFAULTS["system_alerts"],
                                **cfg.get("system_alerts", {})}
        cfg["offline_alerts"] = {**DEFAULTS["offline_alerts"],
                                 **cfg.get("offline_alerts", {})}
        # services: a legacy top-level webhook_url migrates to a discord service
        services = cfg.get("services") or []
        if not services and cfg.get("webhook_url"):
            services = [{"type": "discord",
                         "webhook_url": cfg["webhook_url"],
                         "enabled": True}]
        cfg["services"] = services
        return cfg

    # -- per-host overrides --------------------------------------------------

    def host_overrides(self, host_name: str) -> dict:
        """This host's per-host notification overrides (may be empty)."""
        return (self.config().get("hosts") or {}).get(host_name) or {}

    def effective_categories(self, host_name: str) -> dict:
        """Fleet high-priority categories with this host's overrides applied."""
        cats = dict(self.config().get("categories", {}))
        for k, v in self.host_overrides(host_name).get("categories", {}).items():
            if v is not None:
                cats[k] = v
        return cats

    def effective_thresholds(self, host) -> dict:
        """Effective system-alert thresholds for a host: the fleet set, with
        the host-form `alerts` and any notify.json per-host override applied
        (the per-host override wins over both)."""
        sa = alert_thresholds(host, self.config().get("system_alerts", {}))
        for k, v in self.host_overrides(host.name).get("system_alerts", {}).items():
            if v is not None:
                sa[k] = v
        return sa

    def effective_offline(self, host_name: str) -> dict:
        """Fleet offline-alert config with this host's overrides applied."""
        oa = dict(self.config().get("offline_alerts", {}))
        for k, v in self.host_overrides(host_name).get("offline_alerts", {}).items():
            if v is not None:
                oa[k] = v
        return oa

    def save(self, cfg: dict) -> None:
        with self._lock:
            state = (self._cache or {}).get("state", {})
            self._cache = {**cfg, "state": state}
            self._write()

    def state(self) -> dict:
        self.config()  # ensure the file has been loaded into the cache
        with self._lock:
            return dict((self._cache or {}).get("state", {}))

    def _write(self) -> None:
        """Persist (caller holds the lock)."""
        tmp = self.path.parent / (self.path.name + ".tmp")
        tmp.write_text(json.dumps(self._cache, indent=2))
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def _set_state(self, host: str, entry: dict) -> None:
        with self._lock:
            st = (self._cache or {}).setdefault("state", {})
            st[host] = entry
            self._write()

    def _patch_state(self, host: str, **fields) -> None:
        """Merge fields into one host's state entry, preserving the rest."""
        with self._lock:
            st = (self._cache or {}).setdefault("state", {}).setdefault(host, {})
            st.update(fields)
            self._write()

    # -- services --------------------------------------------------------------

    def build_services(self, cfg: dict) -> list:
        """Enabled, registered service instances from the config."""
        out = []
        for scfg in cfg.get("services", []):
            if not scfg.get("enabled", True):
                continue
            cls = SERVICES.get(scfg.get("type"))
            if cls is None:
                continue
            out.append(cls(scfg, self))
        return out

    def services_configured(self, cfg: dict | None = None) -> bool:
        """Is there at least one enabled service with the config it needs?"""
        cfg = cfg or self.config()
        return any(s.configured() for s in self.build_services(cfg))

    def dispatch(self, msg: Message, cfg: dict | None = None) -> list:
        """Deliver a Message to every enabled service.
        Returns [(type_name, ok, detail), …]."""
        cfg = cfg or self.config()
        results = []
        for svc in self.build_services(cfg):
            try:
                ok, detail = svc.send(msg)
            except Exception as exc:  # noqa: BLE001
                ok, detail = False, f"{type(exc).__name__}: {exc}"
            results.append((svc.type_name, ok, detail))
        return results

    # -- classification ---------------------------------------------------------

    @staticmethod
    def classify(result, cats: dict) -> dict:
        """High-priority findings from a CheckResult: {category: [items]}."""
        findings: dict[str, list] = {}
        if cats.get("security"):
            sec = [i.name for i in result.items if i.security and i.updatable]
            if sec:
                findings["security"] = sec
        if cats.get("kernel"):
            ker = [
                i.name for i in result.items
                if i.kind == "package" and i.updatable and KERNEL_RE.match(i.name)
            ]
            if ker:
                findings["kernel"] = ker
        if cats.get("reboot") and result.reboot_required:
            findings["reboot"] = result.reboot_pkgs or ["reboot required"]
        if cats.get("firmware"):
            fw = [i for i in result.items if i.kind == "firmware" and i.updatable]
            if fw:
                findings["firmware"] = [
                    f"{i.name} {i.old_version} → {i.new_version}" for i in fw
                ]
        if cats.get("qpkg"):
            qk = [i for i in result.items if i.kind == "qpkg" and i.updatable
                  and i.origin != "plex feed"]
            if qk:
                findings["qpkg"] = [
                    f"{i.name} {i.old_version} → {i.new_version}" for i in qk
                ]
        if cats.get("plex"):
            # Plex ships qpkgs on its own CDN ahead of the App Center
            # catalog — its own source, its own category
            pk = [i for i in result.items if i.kind == "qpkg" and i.updatable
                  and i.origin == "plex feed"]
            if pk:
                findings["plex"] = [
                    f"{i.name} {i.old_version} → {i.new_version}" for i in pk
                ]
        if cats.get("ha"):
            ha = [i for i in result.items if i.kind == "ha" and i.updatable]
            if ha:
                findings["ha"] = [
                    f"{i.name} {i.old_version} → {i.new_version}" for i in ha
                ]
        if cats.get("agh"):
            ag = [i for i in result.items if i.kind == "agh" and i.updatable]
            if ag:
                findings["agh"] = [
                    f"{i.name} {i.old_version} → {i.new_version}" for i in ag
                ]
        return findings

    @staticmethod
    def fingerprint(host: str, findings: dict) -> str:
        parts = [host]
        for cat in sorted(findings):
            parts.append(cat)
            parts.extend(sorted(findings[cat]))
        return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16]

    # -- discord transport -------------------------------------------------------

    def send(self, webhook_url: str, embeds: list) -> tuple[bool, str]:
        payload = json.dumps({"embeds": embeds}).encode()
        req = urllib.request.Request(
            webhook_url,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "updata/0.10"},
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return (200 <= resp.status < 300), f"HTTP {resp.status}"
        except Exception as exc:  # noqa: BLE001
            return False, f"{type(exc).__name__}: {exc}"

    # -- message builders ----------------------------------------------------------

    @staticmethod
    def findings_message(host: str, findings: dict) -> Message:
        counts = " · ".join(f"{len(v)} {k}" for k, v in findings.items())
        lines = [f"High-priority updates available: {counts}", ""]
        for cat, items in findings.items():
            lines.append(f"**{cat}** ({len(items)})")
            for it in items[:12]:
                lines.append(f"• {it}")
            if len(items) > 12:
                lines.append(f"• +{len(items) - 12} more")
        return Message(title=f"updata — {host}", lines=lines, color=ORANGE)

    @staticmethod
    def system_message(host: str, violations: list) -> Message:
        return Message(
            title=f"updata — {host} ⚠ system",
            lines=["System threshold alerts:", ""]
                  + [f"• {v}" for v in violations[:20]],
            color=ORANGE,
        )

    @staticmethod
    def offline_message(host: str, down_s: float, rebooted: bool = False,
                        since_reboot_s: float | None = None,
                        grace_s: float | None = None) -> Message:
        if rebooted and since_reboot_s is not None:
            window = (f" — past the {_fmt_duration(grace_s)} grace window"
                      if grace_s else "")
            return Message(
                title=f"updata — {host} ⚠ offline after reboot",
                lines=[f"**{host}** has been down "
                       f"**{_fmt_duration(since_reboot_s)}** after a "
                       f"reboot{window}.",
                       "",
                       "The stats sampler got no response — no SSH or stats "
                       "from the host."],
                color=RED,
            )
        return Message(
            title=f"updata — {host} ⚠ offline",
            lines=[f"**{host}** has been unreachable for "
                   f"{_fmt_duration(down_s)}.",
                   "",
                   "The stats sampler got no response — no SSH or stats "
                   "from the host."],
            color=RED,
        )

    @staticmethod
    def online_message(host: str, down_s: float,
                       rebooted: bool = False) -> Message:
        return Message(
            title=f"updata — {host} ✓ back online",
            lines=[f"**{host}** is answering again "
                   f"(was unreachable for {_fmt_duration(down_s)})"
                   + (" — back after a reboot." if rebooted else ".")],
            color=GREEN,
        )

    @staticmethod
    def test_message() -> Message:
        return Message(
            title="updata — test",
            lines=["Test notification from updata — the services work."],
            color=ORANGE,
        )

    # -- notify ---------------------------------------------------------------------

    def _result_line(self, results: list, ok_line: str, fail_line: str) -> str:
        ok = any(r[1] for r in results)
        if ok:
            return ok_line
        detail = "; ".join(f"{r[0]}: {r[2]}" for r in results if not r[1])
        return f"{fail_line} — {detail}"

    def notify_system(self, host: str, violations: list) -> str | None:
        """Dedupe + send system threshold alerts ('sys:' fingerprint
        namespace). Empty violations = recovery: clears the fingerprint so
        a recurrence re-alerts."""
        cfg = self.config()
        sa = cfg.get("system_alerts", {})
        if not cfg.get("enabled", True):
            return None
        if not sa.get("enabled", True):
            return None
        if not self.services_configured(cfg):
            return None
        st = self.state().get(host) or {}
        if not violations:
            if st.get("sys_fp"):
                self._patch_state(host, sys_fp=None, sys_violations=[])
            return None
        fp = self.fingerprint("sys:" + host, {"v": sorted(violations)})
        if st.get("sys_fp") == fp:
            return None  # same violations as last alert
        results = self.dispatch(self.system_message(host, violations), cfg)
        ok = any(r[1] for r in results)
        self._patch_state(host, sys_fp=fp, sys_ts=time.time(),
                          sys_ok=ok, sys_violations=violations)
        return self._result_line(
            results,
            f"system alert ({len(violations)} violation(s))",
            "system alert FAILED")

    def notify_findings(self, host: str, findings: dict) -> str | None:
        """Dedupe + send. Returns a job-log line, or None if nothing to do."""
        cfg = self.config()
        if not cfg.get("enabled", True):
            return None
        if not findings:
            return None
        if not self.services_configured(cfg):
            return None
        fp = self.fingerprint(host, findings)
        st = self.state().get(host)
        if st and st.get("fingerprint") == fp:
            return None  # same set as last time — already notified
        results = self.dispatch(self.findings_message(host, findings), cfg)
        ok = any(r[1] for r in results)
        self._patch_state(host, fingerprint=fp, ts=time.time(), ok=ok,
                          counts={k: len(v) for k, v in findings.items()})
        summary = ", ".join(f"{len(v)} {k}" for k, v in findings.items())
        return self._result_line(
            results, f"notified ({summary})", "SEND FAILED")

    def notify_offline(self, host: str, down_s: float, rebooted: bool = False,
                       since_reboot_s: float | None = None,
                       grace_s: float | None = None) -> str | None:
        """A host has been unreachable for at least offline_alerts.
        after_minutes. Deduped per outage: off_fp is set on send and cleared
        by notify_online, so one long outage alerts exactly once. With
        `rebooted` (updata rebooted this host and it is still down past the
        grace window) the message escalates to "still offline after reboot"."""
        cfg = self.config()
        oa = self.effective_offline(host)
        if not cfg.get("enabled", True):
            return None
        if not oa.get("enabled", True):
            return None
        if not self.services_configured(cfg):
            return None
        st = self.state().get(host) or {}
        if st.get("off_fp"):
            return None  # already alerted for this outage
        fp = self.fingerprint("off:" + host, {"state": "down"})
        results = self.dispatch(
            self.offline_message(host, down_s, rebooted=rebooted,
                                 since_reboot_s=since_reboot_s,
                                 grace_s=grace_s), cfg)
        ok = any(r[1] for r in results)
        self._patch_state(host, off_fp=fp, off_ts=time.time(), off_ok=ok,
                          off_down_s=down_s, ok=ok)
        if rebooted and since_reboot_s is not None:
            ok_line = (f"still offline: {host} "
                       f"{_fmt_duration(since_reboot_s)} after reboot")
        else:
            ok_line = f"offline: {host} unreachable {_fmt_duration(down_s)}"
        return self._result_line(results, ok_line, "offline alert FAILED")

    def notify_online(self, host: str, down_s: float,
                      rebooted: bool = False) -> str | None:
        """A host answers again. Sends a recovery note only if an offline
        alert was actually sent for this outage; always clears the offline
        state so a future outage re-alerts. `rebooted` notes the return
        came after a reboot updata issued."""
        cfg = self.config()
        oa = self.effective_offline(host)
        st = self.state().get(host) or {}
        was_alerted = bool(st.get("off_fp"))
        if was_alerted:
            self._patch_state(host, off_fp=None, off_recovered_ts=time.time())
        if not was_alerted:
            return None  # no alert was sent — nothing to recover from
        if not cfg.get("enabled", True):
            return None
        if not oa.get("enabled", True):
            return None
        if not self.services_configured(cfg):
            return None
        results = self.dispatch(
            self.online_message(host, down_s, rebooted=rebooted), cfg)
        return self._result_line(
            results,
            f"back online ({_fmt_duration(down_s)} down)",
            "recovery note FAILED")

    def send_test(self, cfg: dict | None = None) -> list:
        """Dispatch a test Message to every service. Returns the dispatch
        results [(type_name, ok, detail), …]."""
        cfg = cfg or self.config()
        return self.dispatch(self.test_message(), cfg)