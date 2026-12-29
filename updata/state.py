"""Persistent host state across restarts.

The live check state — each host's last check result (the item list,
`checked_at`, the reboot-required flag) — lives in memory in app.py's
`states` dict, so a restart wiped it and every card fell back to
"checked never". This mirrors it to `data/state.json` (atomic replace)
and restores it at startup, so a restart — or the self-reboot cycle —
keeps the last known picture instead of blanking it.

The sampler's `system` snapshot is deliberately NOT persisted: it
repopulates within one stats interval, and a stale one would mislead.
"""

import json
import logging
import os
import threading
from pathlib import Path

log = logging.getLogger("updata.state")

BASE_DIR = Path(__file__).resolve().parent.parent


class StateStore:
    def __init__(self, path: str | None = None):
        if path:
            self.path = Path(path)
        else:
            env = os.environ.get("UPDATA_STATE")
            if env:
                self.path = Path(env)
            else:
                base = os.environ.get("UPDATA_DATA") or str(BASE_DIR / "data")
                self.path = Path(base) / "state.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last_good: dict = {}

    def load(self) -> dict:
        """{host: state_dict} from disk. On a corrupt file, warn and
        return the last good copy read (or {} if none was ever read)
        instead of blanking every host's last-known state."""
        try:
            raw = json.loads(self.path.read_text())
        except Exception as exc:  # noqa: BLE001
            log.warning("state.json unreadable (%s) — keeping last good "
                        "state (%d host(s))", exc, len(self._last_good))
            return self._last_good
        if not isinstance(raw, dict):
            log.warning("state.json is not an object — keeping last good "
                        "state (%d host(s))", len(self._last_good))
            return self._last_good
        self._last_good = raw
        return raw

    def save(self, states: dict) -> None:
        """Mirror the live states dict to disk. The sampler's `system`
        snapshot is left out — it repopulates from the next sample."""
        out = {}
        for name, st in states.items():
            out[name] = {
                "items": [i.to_dict() for i in st.items],
                "info": st.info,
                "checked_at": st.checked_at,
                "error": st.error,
                "reboot_required": st.reboot_required,
                "reboot_pkgs": st.reboot_pkgs,
                "restart_pending": st.restart_pending,
                "restart_kind": st.restart_kind,
                "restart_flagged_at": st.restart_flagged_at,
                "seen": st.seen,
            }
        tmp = self.path.with_name(self.path.name + ".tmp")
        with self._lock:
            tmp.write_text(json.dumps(out))
            tmp.replace(self.path)