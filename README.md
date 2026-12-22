# updata

Web UI for updating a small fleet of machines — **Proxmox VE 1/2, an Ubuntu
VM, and optionally the QNAP NAS itself** — run from an isolated device
(QNAP via Container Station, or a Raspberry Pi 3B you don't otherwise use).

Lists every upgradable package per host (with security flags), lets you tick
individual items or hit *Update all*, and streams the output live.

## Features (v0.2)

- Dashboard with per-host status, upgradable counts, security counts
- **Pluggable backends** (`type:` per host):
  - `apt` — Debian/Ubuntu/Proxmox VE: package table (old → new, origin,
    security badge), per-package selection → `apt-get --only-upgrade`,
    *Update all* → `dist-upgrade` (noninteractive, keeps conffiles)
  - `qnap` — QTS/QuTS hero: firmware version/build/model via `getcfg`,
    latest release from QNAP's live-update XML (the same source the QTS web
    UI uses), Container Station containers listed, firmware flash via the
    official SSH procedure (`/etc/init.d/update.sh`)
- Live job logs (background thread per job, polled every 2s)
- Host info panel: distro, kernel, hostname (apt) / model, firmware (qnap)
- `apt-get update` before listing; reboot-required detection after upgrades
- SSH key or password auth, optional sudo wrapping
- One job per host at a time; duplicates rejected with 409

## Layout

```
updata/
  hosts.yaml            # host inventory (edit this)
  deploy/updata.service # systemd unit (Pi/NAS install)
  updata/
    app.py              # Flask routes + job bodies
    hosts.py            # hosts.yaml loader
    ssh.py              # paramiko wrapper (run + stream, sudo wrap)
    apt.py              # apt list parser + command builders
    jobs.py             # in-memory job manager
    backends/
      __init__.py       # Backend interface + registry
      apt.py            # Debian/Ubuntu/Proxmox VE backend
      qnap.py           # QTS/QuTS hero firmware backend
    templates/          # dashboard, host detail, job log
    static/style.css
  tests/test_smoke.py   # no-pytest smoke suite
```

## Running

### Bare Python (any Linux box with python3)

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m updata          # listens on :8099
```

Env vars: `UPDATA_PORT` (default 8099), `UPDATA_HOSTS` (path to hosts.yaml),
`UPDATA_DEBUG=1`.

### Docker / QNAP Container Station

```sh
docker compose up -d
```

Mounts `hosts.yaml` read-only and `~/.ssh` for keys.

### Raspberry Pi 3B (isolated runner)

The Pi is a fine runner — the app is just Flask + paramiko (~60 MB RAM), and
it only makes **outbound SSH connections**, so the Pi needs no inbound access
and the primary hosts never need to reach it.

- **Use 64-bit Raspberry Pi OS** (Bookworm): `cryptography` and `PyNaCl`
  (paramiko deps) ship aarch64 wheels, so `pip install` is painless. On 32-bit
  armv7l you may need `build-essential` + `libsodium-dev` to compile PyNaCl.
- Install:

```sh
sudo apt install python3-venv git
git clone <repo> updata && cd updata
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

- Run as a service:

```sh
sudo cp deploy/updata.service /etc/systemd/system/
# adjust User / WorkingDirectory if not /home/pi/updata
sudo systemctl daemon-reload
sudo systemctl enable --now updata
```

## Hosts

### apt hosts (Debian / Ubuntu / Proxmox VE)

Default `type: apt`. Check runs `apt-get update` then lists upgradables;
upgrade selects `--only-upgrade install …` or full `dist-upgrade`.

### QNAP (type: qnap)

- **Check** reads the current firmware (`getcfg system version`, with
  uLinux.conf fallbacks for QuTS hero h5.3+), finds the latest release in the
  same series from QNAP's live-update XML (URL read from the NAS's own
  config), and lists Container Station containers (informational for now).
- **Update** flashes firmware using the official QNAP SSH procedure:

```sh
ln -sf /mnt/HDA_ROOT/update /mnt/update
/etc/init.d/update.sh /share/Public/<firmware>.img
reboot
```

  The `.img` must already be on the NAS (QNAP Download Center → upload), and
  its path goes in `firmware_image:` in hosts.yaml. If the image is missing,
  the job tells you instead of guessing. The NAS reboots after flashing —
  the job flags `reboot required`.

## SSH access

The app connects as the configured user. For sudo hosts, prefer a NOPASSWD
sudoers entry scoped to apt:

```
# /etc/sudoers.d/updata  (on the target)
youruser ALL=(root) NOPASSWD: /usr/bin/apt-get, /usr/bin/apt, /bin/cat
```

QNAP: enable SSH (Console Management → telnet/ssh → allow), admin user works.

## Roadmap (iteration candidates)

- [ ] Persistent job history (SQLite) + on-disk check cache
- [ ] Proxmox-aware: `pveversion`, subscription/no-subscription repos,
      kernel grouping, reboot-node button
- [ ] QNAP: automatic firmware image download, container update/recreate,
      reboot button
- [ ] Scheduled checks (cron-style) + Discord/webhook notifications
- [ ] Auth (the UI can run apt as root / flash a NAS — don't expose it raw)
- [ ] Holds/pins (`apt-mark hold`), download-size preview (`apt-get -s`)
- [ ] Reboot button per host

## Notes

- Jobs are in-memory: restarting the app loses history, not config.
- The QNAP live-update XML format is parsed defensively (regex for versions
  in the current series); if QNAP changes it, the check degrades to
  "latest: unknown" rather than failing.
- Smoke tests: `.venv/bin/python tests/test_smoke.py` (no pytest needed).