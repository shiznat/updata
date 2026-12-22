"""Single-admin auth: password hashing + Flask session gating.

Stdlib only (pbkdf2-sha256 via hashlib) — the Pi runs distro packages,
so no bcrypt/passlib. State lives in data/:
  - secret       persisted Flask session-signing key (0600, generated once)
  - auth.json    {"user": ..., "password_hash": "pbkdf2:sha256:600000$salt$dk"}

First run (no auth.json): the /login page doubles as the setup page.
Headless bootstrap: UPDATA_PASSWORD=*** seeds the password on first
boot (user: UPDATA_USER, default "admin").
"""

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

USER = os.environ.get("UPDATA_USER", "admin")
ITERATIONS = 600_000


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, ITERATIONS)
    return f"pbkdf2:sha256:{ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        algo, salt_hex, dk_hex = stored.split("$")
        if not algo.startswith("pbkdf2:sha256:"):
            return False
        iters = int(algo.split(":")[-1])
        dk = hashlib.pbkdf2_hmac(
            "sha256", pw.encode(), bytes.fromhex(salt_hex), iters
        )
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:  # noqa: BLE001
        return False


class AuthManager:
    def __init__(self, data_dir: str | None = None):
        self.dir = Path(
            data_dir or os.environ.get("UPDATA_DATA") or BASE_DIR / "data"
        )
        self.auth_path = self.dir / "auth.json"
        self.secret_path = self.dir / "secret"

    def secret_key(self) -> bytes:
        """Persisted Flask session signing key (generated on first use)."""
        if self.secret_path.exists():
            return self.secret_path.read_bytes()
        self.dir.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(32)
        self.secret_path.write_bytes(key)
        os.chmod(self.secret_path, 0o600)
        return key

    def configured(self) -> bool:
        return self.auth_path.exists()

    def get(self) -> dict | None:
        """The stored record, bootstrapping from UPDATA_PASSWORD if unset."""
        if self.auth_path.exists():
            return json.loads(self.auth_path.read_text())
        envpw = os.environ.get("UPDATA_PASSWORD")
        if envpw:
            self.set_password(envpw)
            return json.loads(self.auth_path.read_text())
        return None

    def set_password(self, pw: str) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        rec: dict = {}
        if self.auth_path.exists():
            try:
                rec = json.loads(self.auth_path.read_text())
            except Exception:  # noqa: BLE001
                rec = {}
        rec["password_hash"] = hash_password(pw)
        rec.setdefault("user", USER)
        self.auth_path.write_text(json.dumps(rec))
        os.chmod(self.auth_path, 0o600)

    def set_username(self, name: str) -> None:
        """Keep the auth.json record in sync (settings.json is the source
        of truth for the username)."""
        if not self.auth_path.exists():
            return
        try:
            rec = json.loads(self.auth_path.read_text())
        except Exception:  # noqa: BLE001
            return
        rec["user"] = name
        self.auth_path.write_text(json.dumps(rec))

    def check(self, pw: str) -> bool:
        rec = self.get()
        return bool(rec) and verify_password(pw, rec["password_hash"])

    def change(self, old: str, new: str) -> bool:
        if self.check(old):
            self.set_password(new)
            return True
        return False