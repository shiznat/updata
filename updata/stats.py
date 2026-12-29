"""System stats: CPU / memory / storage per host, one SSH round-trip.

Everything is POSIX /proc + `df -P`, so the same collector works on
Debian/Ubuntu/PVE and QNAP alike. A sampler thread samples every host on
an interval, keeps the latest snapshot on HostState.system, and feeds
threshold violations (low storage, sustained-high CPU, high memory) to
the notifier.
"""

import re
import time
from collections import deque

STATS_CMD = (
    "echo UPDATA_STATS_V1; "
    "head -1 /proc/stat; sleep 1; head -1 /proc/stat; "
    "cat /proc/loadavg; "
    "grep -E '^(MemTotal|MemAvailable):' /proc/meminfo; "
    "df -P; "
    "echo; "
    "cat /proc/uptime"
)

# df -P devices that are never worth alerting on (mount "/" is kept as a
# safety net for hosts whose root is unusual)
PSEUDO_DEVICE_RE = re.compile(
    r"^(tmpfs|devtmpfs|devfs|efivarfs|overlay|shm|udev|cgroup.*|proc|"
    r"sysfs|none|rootfs|iso.*|loop.*|sr[0-9].*|fd[0-9].*|ram[0-9]+|anon|"
    r".*fuse.*)$"
)

# network filesystems — CIFS/SMB ("//server/share") and NFS
# ("server:/export", and the bare root export "server:/") report the
# share, not the disk behind it, so they are never worth charting or
# alerting on
NETWORK_DEVICE_RE = re.compile(r"^(//|[^/]+:/)")

# QNAP/QTS: the system partitions (md RAID + the mmc boot config) and the
# small tmpfs root are never storage worth charting or alerting on — the
# real volumes are the /share/CACHEDEV*_DATA mounts. Applied in sample()
# for qnap-type hosts only; /mnt/* on other hosts may be a real mount.
QNAP_SYS_MOUNT_RE = re.compile(r"^/mnt(/|$)")
QNAP_ROOT_DEVICES = frozenset({"none", "tmpfs", "rootfs"})


def _qnap_system_disk(d: dict) -> bool:
    """True if a parsed df entry is QTS system/pseudo, not a volume."""
    mount, dev = d["mount"], d["device"]
    if QNAP_SYS_MOUNT_RE.match(mount):
        return True
    return mount == "/" and dev in QNAP_ROOT_DEVICES

LOAD_RE = re.compile(r"^([\d.]+) ([\d.]+) ([\d.]+) \d+/\d+")
UPTIME_RE = re.compile(r"^([\d.]+) [\d.]+$")


def _fmt_size(kb: int) -> str:
    if kb >= 1024 * 1024:
        return f"{kb / (1024 * 1024):.0f}G"
    if kb >= 1024:
        return f"{kb // 1024}M"
    return f"{kb}K"


def cpu_pct(samples: list) -> float | None:
    """CPU busy % between two /proc/stat 'cpu ...' samples."""
    if len(samples) < 2:
        return None
    a, b = samples[-2][:8], samples[-1][:8]
    dt = sum(b) - sum(a)
    if dt <= 0:
        return None
    didle = (b[3] + b[4]) - (a[3] + a[4])
    return round((1 - didle / dt) * 100, 1)


def parse_stats(out: str) -> dict | None:
    """Parse the sectioned STATS_CMD output. None if unrecognizable."""
    if "UPDATA_STATS_V1" not in out:
        return None
    cpu_samples, mem, disks = [], {}, []
    load1 = uptime = None
    in_df = False
    for line in out.splitlines():
        s = line.strip()
        if not s:
            in_df = False
            continue
        if s.startswith("cpu "):
            try:
                cpu_samples.append([int(x) for x in s.split()[1:]])
            except ValueError:
                continue  # a malformed cpu line shouldn't void the sample
            continue
        if s.startswith("MemTotal:"):
            try:
                mem["total"] = int(s.split()[1])
            except (IndexError, ValueError):
                pass
            continue
        if s.startswith("MemAvailable:"):
            try:
                mem["avail"] = int(s.split()[1])
            except (IndexError, ValueError):
                pass
            continue
        m = LOAD_RE.match(s)
        if m and load1 is None:
            load1 = float(m.group(1))
            continue
        if s.startswith("Filesystem"):
            in_df = True
            continue
        if in_df:
            parts = s.split(None, 5)
            if len(parts) == 6:
                dev, blocks, used, avail, cap, mount = parts
                # strip a /dev/ prefix before the pseudo match so the
                # block-device patterns (loop0, sr0, ram…) are caught —
                # df -P reports them as "/dev/loop0", not "loop0"
                if mount != "/" and (PSEUDO_DEVICE_RE.match(
                        dev.removeprefix("/dev/"))
                        or NETWORK_DEVICE_RE.match(dev)):
                    continue
                try:
                    blocks, used, avail = int(blocks), int(used), int(avail)
                except ValueError:
                    continue
                if blocks <= 0:
                    continue
                # df's own Capacity column (used/(used+avail), rounded up)
                # so the number matches `df -h`; fall back to used/blocks
                # if the column is unusable ("-")
                used_pct = round(used / blocks * 100, 1)
                if cap.endswith("%"):
                    try:
                        used_pct = float(cap[:-1])
                    except ValueError:
                        pass
                disks.append({
                    "device": dev, "mount": mount,
                    "size_kb": blocks, "used_kb": used, "avail_kb": avail,
                    "used_pct": used_pct,
                    "size_h": _fmt_size(blocks),
                })
                continue
            in_df = False  # not a df line — fall through (uptime etc.)
        m = UPTIME_RE.match(s)
        if m:
            uptime = float(m.group(1))
    total = mem.get("total")
    avail = mem.get("avail")
    mem_pct = (round((1 - avail / total) * 100, 1)
               if total and avail is not None else None)
    # one row per device: the same block device mounted at several points
    # (the ASWT addon container df's /dev/sda8 fifteen ways — bind mounts
    # of the host data partition) is one filesystem, and repeating it would
    # repeat the card rows and fire the disk alert once per mount.
    # Representative: skip file-level binds (/etc/*, /run/*), then the
    # shortest mount — "/" wins on normal hosts, /ssl here.
    def _rep_key(d: dict) -> tuple:
        m = d["mount"]
        return (m.startswith("/etc/") or m.startswith("/run/"), len(m))

    by_dev: dict[str, dict] = {}
    for d in disks:
        cur = by_dev.get(d["device"])
        if cur is None or _rep_key(d) < _rep_key(cur):
            by_dev[d["device"]] = d
    disks = list(by_dev.values())
    return {
        "cpu_pct": cpu_pct(cpu_samples),
        "load1": load1,
        "mem_total_kb": total,
        "mem_used_pct": mem_pct,
        "disks": sorted(disks, key=lambda d: d["mount"]),
        "uptime_s": uptime,
        "ts": time.time(),
    }


def idle_interval(cfg: dict) -> float:
    """Effective idle sampling interval, guarded for the CPU check.

    The sustained-CPU violation needs >= 2 samples inside the cpu_minutes
    window spanning >= 0.8 of it. With a sampling interval iv, 2 samples
    land a full window apart only when iv is in [0.8W, W] (W =
    cpu_minutes*60); denser bands exist below W/2. A configured idle
    interval is therefore clamped into the upper band so a slow rate never
    sits in a dead zone where the CPU alert would silently stop firing.
    """
    try:
        iv = float(cfg.get("idle_stats_interval") or 300)
    except (TypeError, ValueError):
        iv = 300.0
    iv = max(60.0, min(3600.0, iv))
    sa = cfg.get("system_alerts", {})
    try:
        minutes = float(sa.get("cpu_minutes", 5))
    except (TypeError, ValueError):
        minutes = 5.0
    w = max(60.0, minutes * 60)
    if iv > w:
        iv = w
    elif w / 2 < iv < 0.8 * w:
        iv = 0.8 * w
    return iv


def alert_thresholds(host, global_sa: dict) -> dict:
    """Global system-alert thresholds with this host's overrides applied.

    A host's optional `alerts` (disk_pct / cpu_pct / cpu_minutes / mem_pct)
    win over the global set; anything blank or absent falls through to the
    global value. The sampler applies it before violations().
    """
    sa = dict(global_sa)
    for k, v in (getattr(host, "alerts", None) or {}).items():
        if v is not None:
            sa[k] = v
    return sa


def ha_wants_stats(host) -> bool:
    """An ha host is sampled for stats only when it also carries SSH
    credentials.

    The long-lived token covers updates, not the box's own CPU / memory /
    disk — the Supervisor's stats endpoint lives on HAOS's internal Docker
    network and its /api/hassio/* proxy 401s external callers — so stats
    need an SSH path. A token-only ha host is skipped by the sampler (which
    also keeps it out of the offline clock); an ha host with a key or
    password is sampled like any other.
    """
    return bool(getattr(host, "key_file", None)
                or getattr(host, "password", None))


class StatsSampler:
    """Samples hosts on an interval; keeps CPU history for sustained checks."""

    def __init__(self, ssh_factory, interval: int = 60):
        self.ssh_factory = ssh_factory
        self.interval = interval
        self.cpu_history: dict[str, deque] = {}

    def sample(self, host) -> dict | None:
        try:
            rc, out, _ = self.ssh_factory(host).run(STATS_CMD, timeout=30, sudo=False)
        except Exception:  # noqa: BLE001
            return None
        if rc != 0:
            return None
        snap = parse_stats(out)
        if snap is None:
            return None
        if getattr(host, "type", None) == "qnap":
            # QTS system mounts + the tmpfs root aren't storage — keep
            # only the real volumes (and stop them firing disk alerts)
            snap["disks"] = [d for d in snap["disks"]
                             if not _qnap_system_disk(d)]
        if snap["cpu_pct"] is not None:
            hist = self.cpu_history.setdefault(host.name, deque(maxlen=600))
            hist.append((time.time(), snap["cpu_pct"]))
        return snap

    def violations(self, host: str, snap: dict, cfg: dict) -> list[str]:
        """Threshold violations for one snapshot.

        cfg: disk_pct, mem_pct, cpu_pct, cpu_minutes. CPU must be at or
        above cpu_pct across a window of at least cpu_minutes (80% of it
        counted, with >= 2 samples) to count as "sustained".
        """
        out = []
        disk_pct = float(cfg.get("disk_pct", 90))
        for d in snap.get("disks", []):
            if d["used_pct"] >= disk_pct:
                out.append(f"disk {d['mount']} at {d['used_pct']}% ({d['size_h']})")
        mem_pct = float(cfg.get("mem_pct", 90))
        if snap.get("mem_used_pct") is not None and snap["mem_used_pct"] >= mem_pct:
            out.append(f"memory at {snap['mem_used_pct']}%")
        cpu_th = float(cfg.get("cpu_pct", 85))
        minutes = float(cfg.get("cpu_minutes", 5))
        now = time.time()
        window = [(ts, p) for ts, p in self.cpu_history.get(host, ())
                  if now - ts <= minutes * 60]
        if len(window) >= 2:
            span = window[-1][0] - window[0][0]
            if span >= minutes * 60 * 0.8 and all(p >= cpu_th for _, p in window):
                avg = sum(p for _, p in window) / len(window)
                out.append(f"cpu {avg:.0f}% avg for {minutes:.0f}m")
        return out