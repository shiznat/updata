"""External qpkg version feeds — apps whose own download page runs ahead of
the App Center catalog cache.

App Center's local catalog (/etc/config/rssdoc/qpkgcenter_eng.xml) lags:
Plex ships QNAP qpkgs on its own CDN and only lands in the App Center
catalog days later. Each feed maps a qpkg to a JSON endpoint returning the
current release per platform; the qnap backend consults feeds first and
falls back to the catalog cache.

Plex feed: https://plex.tv/api/downloads/5.json (no token required)
  .nas.QNAP.releases[] — each {build, version, url, checksum, release_date}
  build slugs: linux-x86_64 / linux-aarch64 / linux-armv7hf / linux-armv7neon
  (url is the full .qpkg file; checksum is SHA-1)
"""

import json
import time
import urllib.request

PLEX_FEED = "https://plex.tv/api/downloads/5.json"
FEED_TTL = 6 * 3600  # latest-version cache, same idea as the HA backend

# qpkg arch token -> Plex build slug
PLEX_BUILD_FOR_ARCH = {
    "i64": "linux-x86_64",
    "a64": "linux-aarch64",
    "a31": "linux-armv7hf",
    "a41": "linux-armv7neon",
}

_feed_cache: dict = {}


def reset_cache() -> None:
    _feed_cache.clear()


def _fetch_json(url: str, timeout: int = 15):
    req = urllib.request.Request(url, headers={"User-Agent": "updata/0.2"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode(errors="replace"))


def _cached(url: str):
    now = time.time()
    hit = _feed_cache.get(url)
    if hit and now - hit[0] < FEED_TTL:
        return hit[1]
    data = _fetch_json(url)
    _feed_cache[url] = (now, data)
    return data


def plex_release(arch: str):
    """{version, url, checksum, label} for the NAS arch, or None."""
    slug = PLEX_BUILD_FOR_ARCH.get(arch)
    if not slug:
        return None
    try:
        data = _cached(PLEX_FEED)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(data, dict):
        return None
    for r in data.get("nas", {}).get("QNAP", {}).get("releases", []):
        if r.get("build") == slug:
            return {
                "version": r.get("version"),
                "url": r.get("url"),
                "checksum": r.get("checksum"),
                "label": r.get("label"),
            }
    return None


# (matcher(internal, disp) -> bool, resolver(arch) -> source | None)
FEEDS = [
    (lambda i, d: "plex" in (i + " " + (d or "")).lower(), plex_release),
]


def feed_source(internal: str, disp, arch: str):
    """External-feed release for a qpkg, or None if it has no feed."""
    for match, resolve in FEEDS:
        if match(internal, disp):
            try:
                return resolve(arch)
            except Exception:  # noqa: BLE001
                return None
    return None