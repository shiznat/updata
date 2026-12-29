"""Persistent event history (SQLite): upgrades, reboots, checks per host."""

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def summarize(kind: str, d: dict) -> str:
    """Human one-liner for an event."""
    if kind == "upgrade":
        pkgs = d.get("packages")
        if pkgs == "all":
            what = "all pending"
        elif isinstance(pkgs, list) and pkgs:
            what = ", ".join(pkgs[:8])
            if len(pkgs) > 8:
                what += f" +{len(pkgs) - 8} more"
        else:
            what = str(pkgs or "?")
        bits = [what]
        inst = d.get("installed")
        if isinstance(inst, list) and inst:
            names = ", ".join(i.get("name", "?") for i in inst[:6])
            if len(inst) > 6:
                names += f" +{len(inst) - 6} more"
            bits.append(f"{len(inst)} installed: {names}")
        if d.get("rc") is not None:
            bits.append(f"rc={d['rc']}")
        if d.get("reboot_required"):
            bits.append("reboot required")
        rem = d.get("remaining")
        if rem is not None:
            bits.append(f"{rem} remaining")
        v = d.get("verified")
        if v is True:
            bits.append("verified")
        elif v is False:
            bits.append("UNVERIFIED")
        ds = d.get("docker_socket")
        if isinstance(ds, dict) and ds.get("recreated"):
            rs = ds.get("restarted") or []
            if rs:
                bits.append(f"docker sock recreated · restarted: "
                            f"{', '.join(rs[:6])}")
            elif ds.get("ready"):
                bits.append("docker sock recreated · no consumers")
            else:
                bits.append("docker sock recreated · docker not answering — "
                            "restart consumers manually")
        return " · ".join(bits)
    if kind == "reboot":
        s = f"reboot ({d.get('reason', 'manual')})"
        v = d.get("verified")
        if v is True:
            s += " · verified"
        elif v is False:
            s += " · unverified"
        return s
    if kind == "check":
        s = f"{d.get('count', 0)} update item(s) available"
        if d.get("reboot_required"):
            s += " · reboot pending"
        return s
    if kind == "re-check":
        rem = d.get("count")
        if rem == 0:
            return "re-check · stack is up to date"
        return "re-check · %s item(s) still pending" % rem
    if kind == "autoremove":
        s = "autoremove"
        if d.get("rc") is not None:
            s += f" · rc={d['rc']}"
        return s
    if kind == "selfupdate":
        s = f"self-update {d.get('old', '?')} -> {d.get('new', '?')}"
        v = d.get("verified")
        if v is True:
            s += " · verified"
        elif v is False:
            s += " · unverified"
        return s
    return json.dumps(d)


class History:
    def __init__(self, path: str | None = None):
        self.path = Path(
            path
            or os.environ.get("UPDATA_DB")
            or BASE_DIR / "data" / "history.db"
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        with self._lock:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS events ("
                " id INTEGER PRIMARY KEY AUTOINCREMENT,"
                " host TEXT NOT NULL,"
                " ts REAL NOT NULL,"
                " kind TEXT NOT NULL,"
                " detail TEXT)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_host ON events(host, ts)"
            )
            self._conn.commit()

    def record(self, host: str, kind: str, **detail) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO events (host, ts, kind, detail) VALUES (?,?,?,?)",
                (host, time.time(), kind, json.dumps(detail)),
            )
            # prune: keep at most 180 days of history
            self._conn.execute(
                "DELETE FROM events WHERE ts < ?",
                (time.time() - 180 * 86400,),
            )
            self._conn.commit()

    def recent(self, host: str | None = None, limit: int = 50) -> list[dict]:
        with self._lock:
            if host:
                rows = self._conn.execute(
                    "SELECT ts, kind, detail FROM events WHERE host=? "
                    "ORDER BY ts DESC LIMIT ?",
                    (host, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT ts, kind, detail FROM events ORDER BY ts DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        out = []
        for ts, kind, detail_s in rows:
            detail = json.loads(detail_s) if detail_s else {}
            out.append(
                {"ts": ts, "kind": kind, "detail": detail,
                 "summary": summarize(kind, detail)}
            )
        return out