"""SSH key generation for the runner.

Prefers the system `ssh-keygen` (present on Pi OS / most Linux); falls back
to paramiko's native ed25519 generation when the binary is missing (e.g. a
slim container). Keys live in data/keys/ (gitignored) by default.
"""

import os
import shutil
import subprocess
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class KeyManager:
    def __init__(self, keys_dir: str | None = None):
        self.dir = Path(
            keys_dir
            or os.environ.get("UPDATA_KEYS")
            or BASE_DIR / "data" / "keys"
        )
        self.name = "updata_ed25519"

    @property
    def private_path(self) -> Path:
        return self.dir / self.name

    @property
    def public_path(self) -> Path:
        return self.dir / (self.name + ".pub")

    def exists(self) -> bool:
        return self.private_path.exists() and self.public_path.exists()

    def public_key(self) -> str | None:
        if self.public_path.exists():
            return self.public_path.read_text().strip()
        return None

    def fingerprint(self) -> str | None:
        if not self.exists():
            return None
        if shutil.which("ssh-keygen"):
            try:
                out = subprocess.run(
                    ["ssh-keygen", "-lf", str(self.public_path)],
                    capture_output=True, text=True, timeout=10,
                ).stdout
                parts = out.split()
                if len(parts) >= 2:
                    return parts[1]  # SHA256:...
            except Exception:  # noqa: BLE001
                pass
        try:
            import paramiko

            k = paramiko.Ed25519Key.from_private_key_file(str(self.private_path))
            return k.get_fingerprint()
        except Exception:  # noqa: BLE001
            return None

    def generate(self, force: bool = False) -> dict:
        """Generate the keypair (or return info for an existing one).

        With force=False and a key already present, nothing is regenerated.
        """
        if self.exists() and not force:
            return {"generated": False, **self.info()}
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)  # the dir holds the private key
        comment = f"updata@{os.uname().nodename}"
        # ssh-keygen prompts on existing files — clear them first
        self.private_path.unlink(missing_ok=True)
        self.public_path.unlink(missing_ok=True)
        if shutil.which("ssh-keygen"):
            try:
                subprocess.run(
                    ["ssh-keygen", "-t", "ed25519", "-f", str(self.private_path),
                     "-N", "", "-C", comment],
                    check=True, capture_output=True, text=True, timeout=30,
                )
            except subprocess.CalledProcessError as exc:
                raise RuntimeError(
                    f"ssh-keygen failed (rc={exc.returncode}): "
                    f"{(exc.stderr or '').strip()[:200]}") from exc
        else:
            self._generate_cryptography(comment)
        os.chmod(self.private_path, 0o600)
        return {"generated": True, **self.info()}

    def _generate_cryptography(self, comment: str) -> None:
        """Fallback when ssh-keygen is absent: generate with cryptography
        (a paramiko dependency, always present)."""
        import base64

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        k = Ed25519PrivateKey.generate()
        priv = k.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
        self.private_path.write_bytes(priv)
        pub_blob = k.public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        )
        pub = "ssh-ed25519 " + base64.b64encode(pub_blob).decode() + " " + comment
        self.public_path.write_text(pub + "\n")

    def info(self) -> dict:
        return {
            "private": str(self.private_path),
            "public": str(self.public_path),
            "public_key": self.public_key(),
            "fingerprint": self.fingerprint(),
        }