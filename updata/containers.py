"""Docker container listing — `docker ps -a` with a Container Station fallback.

Works on any host type: on Ubuntu/PVE the plain `docker` CLI answers; on
QNAP (Container Station) the binary may only live under the qpkg path, so
that's tried second. Parsed into {name, image, status, ports} dicts.
"""

DOCKER_PS_FORMAT = "{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"

DOCKER_CMDS = [
    "docker ps -a --format '" + DOCKER_PS_FORMAT + "'",
    "/share/CACHEDEV1_DATA/.qpkg/container-station/bin/docker ps -a "
    "--format '" + DOCKER_PS_FORMAT + "'",
]


def parse_containers(out: str) -> list[dict]:
    """Parse tab-delimited `docker ps --format` output."""
    rows = []
    for ln in out.strip().splitlines():
        parts = ln.split("\t")
        if not parts or not parts[0].strip():
            continue
        rows.append({
            "name": parts[0].strip(),
            "image": parts[1].strip() if len(parts) > 1 else "?",
            "status": parts[2].strip() if len(parts) > 2 else "?",
            "ports": parts[3].strip() if len(parts) > 3 else "",
        })
    return rows


def list_containers(sh) -> tuple[list[dict], str | None]:
    """Try each DOCKER_CMDS in order. Returns (containers, error); error is
    set when no docker CLI responded (both commands failed)."""
    last_err = None
    for cmd in DOCKER_CMDS:
        try:
            rc, out, err = sh.run(cmd, timeout=20)
        except Exception as exc:  # noqa: BLE001
            last_err = f"{type(exc).__name__}: {exc}"
            continue
        if rc == 0:
            return parse_containers(out), None
        last_err = (err or out).strip()[:200] or f"rc {rc}"
    return [], last_err


def running_count(containers: list[dict]) -> int:
    return sum(1 for c in containers if c["status"].lower().startswith("up"))