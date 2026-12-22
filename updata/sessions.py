"""Server-side session registry.

The login cookie alone doesn't grant access: every login issues a session
ID that lives here (data/sessions.json, 0600 — revocations survive app
restarts). Single-active-session policy: issuing a new session revokes
all others, so a duplicate login kicks the previous one. Logout revokes
one session; a password change revokes all.
"""

import json
import os
import secrets
import threading
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class SessionManager:
    def __init__(self, data_dir: str | None = None):
        self.dir = Path(
            data_dir or os.environ.get("UPDATA_DATA") or BASE_DIR / "data"
        )
        self.path = self.dir / "sessions.json"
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
        self.path.write_text(json.dumps(self._cache or {}))
        os.chmod(self.path, 0o600)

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
        if not sid:
            return False
        with self._lock:
            return sid in self._load()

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