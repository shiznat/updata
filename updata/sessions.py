"""Server-side session registry.

The login cookie alone doesn't grant access: every login issues a session
ID that lives here (data/sessions.json, 0600 — revocations survive app
restarts). Single-active-session policy: issuing a new session revokes
all others, so a duplicate login kicks the previous one. Logout revokes
one session; a password change revokes all.

Idle timeout: a session untouched for IDLE_TIMEOUT (30 min) expires on
its next check — every hit slides the clock, so an open page (the 30s
heartbeat keeps it warm) never expires, and a closed one forces a fresh
login 30 minutes later. UPDATA_SESSION_IDLE (seconds) overrides.
"""

import json
import os
import secrets
import threading
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

IDLE_TIMEOUT = 30 * 60.0  # seconds of inactivity before a session expires


class SessionManager:
    def __init__(self, data_dir: str | None = None,
                 idle_timeout: float | None = None):
        self.dir = Path(
            data_dir or os.environ.get("UPDATA_DATA") or BASE_DIR / "data"
        )
        self.path = self.dir / "sessions.json"
        # 30 min idle default; UPDATA_SESSION_IDLE (seconds) overrides
        try:
            self.idle_timeout = float(
                idle_timeout if idle_timeout is not None
                else os.environ.get("UPDATA_SESSION_IDLE") or IDLE_TIMEOUT
            )
        except (TypeError, ValueError):
            self.idle_timeout = IDLE_TIMEOUT
        self._lock = threading.Lock()
        self._cache: dict | None = None

    def _load(self) -> dict:
        if self._cache is None:
            if self.path.exists():
                try:
                    self._cache = json.loads(self.path.read_text())
                except Exception:  # noqa: BLE001
                    self._cache = {}
            else:
                self._cache = {}
        return self._cache

    def _save(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.dir / (self.path.name + ".tmp")
        tmp.write_text(json.dumps(self._cache or {}))
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def issue(self) -> str:
        """New session ID. Single-session policy: the registry is replaced,
        so every other session is revoked."""
        with self._lock:
            self._load()
            sid = secrets.token_hex(24)
            self._cache = {sid: time.time()}
            self._save()
            return sid

    def active(self, sid: str | None) -> bool:
        """Membership + idle check. A live hit slides the clock (sliding
        window); an expired session is purged lazily — the caller sees the
        same False as a revocation."""
        if not sid:
            return False
        with self._lock:
            rec = self._load()
            ts = rec.get(sid)
            if not isinstance(ts, (int, float)):
                return False
            now = time.time()
            if now - ts > self.idle_timeout:
                del rec[sid]  # idle too long — lazy expiry
                self._save()
                return False
            rec[sid] = now  # sliding window: every hit resets the clock
            self._save()
            return True

    def revoke(self, sid: str | None) -> None:
        with self._lock:
            rec = self._load()
            if sid and sid in rec:
                del rec[sid]
                self._save()

    def revoke_all(self) -> None:
        with self._lock:
            self._cache = {}
            self._save()

    def count(self) -> int:
        with self._lock:
            return len(self._load())