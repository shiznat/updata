"""Single-admin auth: password hashing + Flask session gating.

Stdlib only (pbkdf2-sha256 via hashlib) — the Pi runs distro packages,
so no bcrypt/passlib. State lives in data/:
  - secret       persisted Flask session-signing key (0600, generated once)
  - auth.json    {"user": ..., "password_hash": "pbkdf2:sha256:600000$salt$dk"}

First run (no auth.json): the /login page doubles as the setup page.
Headless bootstrap: set UPDATA_PASSWORD in the environment to seed the
password on first boot (user: UPDATA_USER, default "admin").
"""

import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import struct
import time
from pathlib import Path
from urllib.parse import quote

BASE_DIR = Path(__file__).resolve().parent.parent

USER = os.environ.get("UPDATA_USER", "admin")
ITERATIONS = 600_000


def _atomic_write(path, text: str) -> None:
    """Write via a temp file + rename, so a crash never leaves a
    half-written record behind."""
    tmp = path.parent / (path.name + ".tmp")
    tmp.write_text(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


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


# -- TOTP (RFC 6238) -----------------------------------------------------------
# Standard 6-digit / 30-second / SHA1 codes — what 2FAS, Authy, Google
# Authenticator and Aegis all speak. Stdlib only: hmac + hashlib.

TOTP_STEP = 30
TOTP_DIGITS = 6


def generate_totp_secret() -> str:
    """20 random bytes as unpadded base32 (32 chars)."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_code(secret_b32: str, t: float | None = None,
              digits: int = TOTP_DIGITS) -> str:
    """The TOTP code for time `t` (default: now)."""
    t = time.time() if t is None else t
    counter = int(t // TOTP_STEP)
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    bincode = (struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(bincode).zfill(digits)


def verify_totp(secret_b32: str, code: str, window: int = 1) -> bool:
    """Accept the current step plus adjacent steps (clock drift)."""
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != TOTP_DIGITS:
        return False
    now = time.time()
    for offset in range(-window, window + 1):
        try:
            expected = totp_code(secret_b32, now + offset * TOTP_STEP)
        except Exception:  # noqa: BLE001 - corrupt secret: never matches
            return False
        if hmac.compare_digest(expected, code):
            return True
    return False


def totp_uri(username: str, secret_b32: str, issuer: str = "updata") -> str:
    # literal colon between issuer and account (conventional otpauth label;
    # a colon is legal in a path segment — quote each part, not the join)
    label = f"{quote(issuer)}:{quote(username)}"
    return (f"otpauth://totp/{label}?secret={secret_b32}"
            f"&issuer={quote(issuer)}&digits={TOTP_DIGITS}"
            f"&period={TOTP_STEP}&algorithm=SHA1")


def totp_qr_svg(uri: str) -> str | None:
    """QR code as inline SVG. Needs the pure-python `qrcode` package;
    returns None when it's missing (the setup page degrades to manual
    key entry)."""
    try:
        import qrcode
        import qrcode.image.svg
        img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage)
        # ElementTree.write(encoding="UTF-8") emits bytes — BytesIO, then decode
        buf = io.BytesIO()
        img.save(buf)
        return buf.getvalue().decode("utf-8")
    except Exception:  # noqa: BLE001
        return None


# -- recovery codes -------------------------------------------------------------
# Single-use stand-ins for a TOTP code when the authenticator is gone.
# Display form XXXXX-XXXXX; stored as SHA-256 hashes of the canonical
# (uppercase, alphanumeric-only) form.

RECOVERY_COUNT = 10


def generate_recovery_codes(n: int = RECOVERY_COUNT) -> list[str]:
    out = []
    for _ in range(n):
        h = secrets.token_hex(5).upper()
        out.append(f"{h[:5]}-{h[5:]}")
    return out


def recovery_code_hash(code: str) -> str:
    canon = re.sub(r"[^A-Z0-9]", "", code.upper())
    return hashlib.sha256(canon.encode()).hexdigest()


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
        _atomic_write(self.auth_path, json.dumps(rec))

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
        _atomic_write(self.auth_path, json.dumps(rec))

    def check(self, pw: str) -> bool:
        rec = self.get()
        return bool(rec) and verify_password(pw, rec["password_hash"])

    def change(self, old: str, new: str) -> bool:
        if self.check(old):
            self.set_password(new)
            return True
        return False

    # -- TOTP enrollment ----------------------------------------------------

    def _rec(self) -> dict:
        if self.auth_path.exists():
            try:
                return json.loads(self.auth_path.read_text())
            except Exception:  # noqa: BLE001
                return {}
        return {}

    def _write_rec(self, rec: dict) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        _atomic_write(self.auth_path, json.dumps(rec))

    def totp_secret(self) -> str | None:
        return self._rec().get("totp_secret") or None

    def totp_pending(self) -> str | None:
        return self._rec().get("totp_pending") or None

    def totp_enabled(self) -> bool:
        return bool(self.totp_secret())

    def set_totp_pending(self, secret: str) -> None:
        rec = self._rec()
        rec["totp_pending"] = secret
        self._write_rec(rec)

    def enable_totp(self) -> bool:
        """Promote the pending secret to active. False if none pending."""
        rec = self._rec()
        pending = rec.pop("totp_pending", None)
        if not pending:
            return False
        rec["totp_secret"] = pending
        self._write_rec(rec)
        return True

    def disable_totp(self) -> None:
        rec = self._rec()
        rec.pop("totp_secret", None)
        rec.pop("totp_pending", None)
        rec.pop("recovery_codes", None)
        rec.pop("recovery_pending", None)
        self._write_rec(rec)

    # -- recovery codes ----------------------------------------------------

    def recovery_codes(self) -> list[str]:
        return self._rec().get("recovery_codes", [])

    def set_recovery_codes(self, hashes: list[str]) -> None:
        rec = self._rec()
        rec["recovery_codes"] = hashes
        self._write_rec(rec)

    def has_recovery_codes(self) -> bool:
        return bool(self._rec().get("recovery_codes"))

    def recovery_pending(self) -> list[str] | None:
        return self._rec().get("recovery_pending") or None

    def set_recovery_pending(self, codes: list[str]) -> None:
        rec = self._rec()
        rec["recovery_pending"] = codes
        self._write_rec(rec)

    def take_recovery_pending(self) -> list[str] | None:
        """Read + clear — the one-time display of freshly generated codes."""
        rec = self._rec()
        codes = rec.pop("recovery_pending", None)
        if codes is not None:
            self._write_rec(rec)
        return codes

    def use_recovery_code(self, code: str) -> bool:
        """Consume a recovery code if it matches. True = used."""
        if not code or not code.strip():
            return False
        h = recovery_code_hash(code)
        rec = self._rec()
        stored = rec.get("recovery_codes", [])
        if h in stored:
            stored.remove(h)
            rec["recovery_codes"] = stored
            self._write_rec(rec)
            return True
        return False