"""Discord webhook notifications for high-priority update findings.

Noise control: a check produces N findings, but only *high-priority* ones
count — security updates, kernel updates, pending reboots, QNAP firmware
and qpkg updates (each toggleable). Findings are fingerprinted per host;
you're notified when the set changes, not on every check.

Config lives in data/notify.json (0600, gitignored):
  webhook_url, enabled, interval_hours (0 = manual only),
  categories {security, kernel, reboot, firmware, qpkg},
  state {host: {fingerprint, ts, ok, counts}}
"""

import hashlib
import json
import os
import re
import threading
import time
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

CATEGORIES = ("security", "kernel", "reboot", "firmware", "qpkg", "ha")

KERNEL_RE = re.compile(
    r"^(linux-image|linux-headers|linux-modules|linux-generic|pve-kernel|kernel)"
)

DEFAULTS = {
    "webhook_url": "",
    "enabled": True,
    "interval_hours": 0,
    "stats_interval": 60,
    "idle_stats_interval": 300,
    "categories": {c: True for c in CATEGORIES},
    "system_alerts": {"enabled": True, "disk_pct": 90, "cpu_pct": 85,
                      "cpu_minutes": 5, "mem_pct": 90},
}

ORANGE = 0xE8823C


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
        return cfg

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
        self.path.write_text(json.dumps(self._cache, indent=2))
        os.chmod(self.path, 0o600)

    def _set_state(self, host: str, entry: dict) -> None:
        with self._lock:
            st = (self._cache or {}).setdefault("state", {})
            st[host] = entry
            self._write()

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
            qk = [i for i in result.items if i.kind == "qpkg" and i.updatable]
            if qk:
                findings["qpkg"] = [
                    f"{i.name} {i.old_version} → {i.new_version}" for i in qk
                ]
        if cats.get("ha"):
            ha = [i for i in result.items if i.kind == "ha" and i.updatable]
            if ha:
                findings["ha"] = [
                    f"{i.name} {i.old_version} → {i.new_version}" for i in ha
                ]
        return findings

    @staticmethod
    def fingerprint(host: str, findings: dict) -> str:
        parts = [host]
        for cat in sorted(findings):
            parts.append(cat)
            parts.extend(sorted(findings[cat]))
        return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16]

    # -- discord -----------------------------------------------------------------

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

    @staticmethod
    def embed(host: str, findings: dict) -> dict:
        counts = " · ".join(f"{len(v)} {k}" for k, v in findings.items())
        lines = []
        for cat, items in findings.items():
            lines.append(f"**{cat}** ({len(items)})")
            for it in items[:12]:
                lines.append(f"• {it}")
            if len(items) > 12:
                lines.append(f"• +{len(items) - 12} more")
        return {
            "title": f"updata — {host}",
            "description": (
                f"High-priority updates available: {counts}\n\n"
                + "\n".join(lines)
            )[:4000],
            "color": ORANGE,
            "footer": {"text": "updata"},
        }

    @staticmethod
    def system_embed(host: str, violations: list[str]) -> dict:
        return {
            "title": f"updata — {host} ⚠ system",
            "description": "System threshold alerts:\n\n"
                           + "\n".join(f"• {v}" for v in violations[:20])[:4000],
            "color": ORANGE,
            "footer": {"text": "updata"},
        }

    def notify_system(self, host: str, violations: list[str]) -> str | None:
        """Dedupe + send system threshold alerts ('sys:' fingerprint
        namespace). Empty violations = recovery: clears the fingerprint so
        a recurrence re-alerts."""
        cfg = self.config()
        sa = cfg.get("system_alerts", {})
        if not cfg.get("webhook_url") or not cfg.get("enabled", True):
            return None
        if not sa.get("enabled", True):
            return None
        st = self.state().get(host) or {}
        if not violations:
            if st.get("sys_fp"):
                with self._lock:
                    st2 = (self._cache or {}).setdefault(
                        "state", {}).setdefault(host, {})
                    st2["sys_fp"] = None
                    st2["sys_violations"] = []
                    self._write()
            return None
        fp = self.fingerprint("sys:" + host, {"v": sorted(violations)})
        if st.get("sys_fp") == fp:
            return None  # same violations as last alert
        ok, detail = self.send(
            cfg["webhook_url"], [self.system_embed(host, violations)])
        with self._lock:
            st2 = (self._cache or {}).setdefault(
                "state", {}).setdefault(host, {})
            st2["sys_fp"] = fp
            st2["sys_ts"] = time.time()
            st2["sys_ok"] = ok
            st2["sys_violations"] = violations
            self._write()
        if ok:
            return f"discord: system alert ({len(violations)} violation(s))"
        return f"discord: system alert FAILED — {detail}"

    def notify_findings(self, host: str, findings: dict) -> str | None:
        """Dedupe + send. Returns a job-log line, or None if nothing to do."""
        cfg = self.config()
        if not cfg.get("webhook_url") or not cfg.get("enabled", True):
            return None
        if not findings:
            return None
        fp = self.fingerprint(host, findings)
        st = self.state().get(host)
        if st and st.get("fingerprint") == fp:
            return None  # same set as last time — already notified
        ok, detail = self.send(cfg["webhook_url"], [self.embed(host, findings)])
        self._set_state(host, {
            "fingerprint": fp,
            "ts": time.time(),
            "ok": ok,
            "counts": {k: len(v) for k, v in findings.items()},
        })
        summary = ", ".join(f"{len(v)} {k}" for k, v in findings.items())
        if ok:
            return f"discord: notified ({summary})"
        return f"discord: SEND FAILED — {detail}"