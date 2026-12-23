"""Server-level settings: data/settings.json (username, port).

Everything the UI can't express through hosts/keys/notifications lives
here. Priority for username: settings.json -> auth.json record ->
UPDATA_USER env -> "admin". Port: settings.json -> UPDATA_PORT env -> 8099.
"""

import json
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class SettingsManager:
    def __init__(self, data_dir: str | None = None):
        self.dir = Path(
            data_dir or os.environ.get("UPDATA_DATA") or BASE_DIR / "data"
        )
        self.path = self.dir / "settings.json"

    def _load(self) -> dict:
        if self.path.exists():
            try:
                return json.loads(self.path.read_text())
            except Exception:  # noqa: BLE001
                return {}
        return {}

    def _save(self, cfg: dict) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(cfg, indent=2))
        os.chmod(self.path, 0o600)

    # -- username ----------------------------------------------------------------

    def username(self) -> str:
        u = self._load().get("username")
        if u:
            return u
        auth_path = self.dir / "auth.json"
        if auth_path.exists():
            try:
                u = json.loads(auth_path.read_text()).get("user")
                if u:
                    return u
            except Exception:  # noqa: BLE001
                pass
        return os.environ.get("UPDATA_USER") or "admin"

    def set_username(self, name: str) -> None:
        cfg = self._load()
        cfg["username"] = name
        self._save(cfg)

    # -- port ---------------------------------------------------------------------

    def port(self) -> int:
        p = self._load().get("port")
        if p:
            try:
                return int(p)
            except (TypeError, ValueError):
                pass
        try:
            return int(os.environ.get("UPDATA_PORT") or 8099)
        except ValueError:
            return 8099

    def set_port(self, port: int) -> None:
        cfg = self._load()
        cfg["port"] = port
        self._save(cfg)

    # -- dashboard layout --------------------------------------------------------

    def dashboard_sort(self) -> str:
        s = self._load().get("dashboard_sort", "custom")
        return s if s in ("custom", "name", "type") else "custom"

    def set_dashboard_sort(self, mode: str) -> None:
        cfg = self._load()
        cfg["dashboard_sort"] = mode
        self._save(cfg)

    def dashboard_order(self) -> list[str]:
        o = self._load().get("dashboard_order")
        return [str(n) for n in o] if isinstance(o, list) else []

    def set_dashboard_order(self, order) -> None:
        cfg = self._load()
        cfg["dashboard_order"] = [str(n) for n in order]
        self._save(cfg)