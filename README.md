# updata

Web UI for updating a small fleet of Debian-based machines — built for
**Proxmox VE 1/2 + an Ubuntu VM**, run from a **QNAP NAS**.

Lists every upgradable package per host (with security-update flags), lets you
tick individual packages or hit *Update all*, and streams the apt output live.

## Features (v0.1)

- Dashboard with per-host status, upgradable counts, security counts
- Per-host package table: name, old → new version, origin, security badge
- Granular control: select any subset of packages → `apt-get --only-upgrade install …`
- *Update all* → `apt-get dist-upgrade` (kernel/meta-transition safe, noninteractive,
  keeps existing conffiles)
- Live job log (background thread per job, polled every 2s)
- `apt-get update` before listing; reboot-required detection after upgrades
- SSH key or password auth, optional sudo wrapping

## Layout

```
updata/
  hosts.yaml            # host inventory (edit this)
  updata/
    app.py              # Flask routes + job bodies
    hosts.py            # hosts.yaml loader
    ssh.py              # paramiko wrapper (run + stream, sudo wrap)
    apt.py              # apt list parser + command builders
    jobs.py             # in-memory job manager
    templates/          # dashboard, host detail, job log
    static/style.css
```

## Running

### Bare Python (QNAP with python3, or any Linux box)

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m updata          # listens on :8099
```

Env vars: `UPDATA_PORT` (default 8099), `UPDATA_HOSTS` (path to hosts.yaml),
`UPDATA_DEBUG=1`.

### Docker / QNAP Container Station

```sh
docker build -t updata .
docker run -d --name updata -p 8099:8099 \
  -v $PWD/hosts.yaml:/app/hosts.yaml:ro \
  -v $HOME/.ssh:/root/.ssh:ro \
  updata
```

or `docker compose up -d`. Mount the directory containing the SSH key used in
`hosts.yaml`.

## SSH access

The app connects as the configured user. For sudo hosts, prefer a NOPASSWD
sudoers entry scoped to apt:

```
# /etc/sudoers.d/updata  (on the target)
youruser ALL=(root) NOPASSWD: /usr/bin/apt-get, /usr/bin/apt, /bin/cat
```

## Roadmap (iteration candidates)

- [ ] Persistent job history (SQLite) + host check cache on disk
- [ ] Proxmox-aware: `pveversion`, subscription/no-subscription repo handling,
      kernel package grouping, "reboot node" button
- [ ] Scheduled checks (cron-style) + Discord/webhook notifications
- [ ] Auth (the UI can run apt as root — don't expose it raw)
- [ ] Diff view / changelog links per package
- [ ] Hold/pin support (`apt-mark hold`)
- [ ] Partial-update preview (`apt-get -s`) with download sizes

## Notes

- One job per host at a time (check or upgrade); the UI blocks duplicates with 409.
- Jobs are in-memory: restarting the app loses history, not config.
- `--only-upgrade` per selection; `dist-upgrade` for "all".