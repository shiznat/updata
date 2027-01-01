# updata

Lightweight web UI for updating a small fleet of hosts — **Proxmox VE,
Debian/Ubuntu, QNAP NAS, Home Assistant, AdGuard Home** — driven from an
isolated device (optionally the Updata host can also be updated). Built to
run bare-metal on a **Raspberry Pi 3B**: no Docker required, no compiler,
~60 MB RAM, outbound connections only.

Lists every upgradable item per host, lets you tick individual ones or hit
*Update all*, and streams the output live.

> **Status: public, field-tested.** Smoke-tested and running live from a
> Raspberry Pi 3B against a real fleet — Proxmox VE, Ubuntu, QNAP, HAOS
> and AdGuard Home. Expect rough edges; try it read-only first and pin a
> release once you've exercised it on your own hosts.

## Screenshots

Dark theme with an orange accent, shot from a demo instance with
placeholder hosts (`10.0.0.x`).

![Dashboard](docs/screenshots/01-dashboard.png)

*Dashboard — per-host status pills, upgradable/security counts, the fleet
toolbar, and the runner's own card below the grid.*

![Host page](docs/screenshots/02-host.png)

*Host page — update tables with per-item selection, a filter, and the
reboot control.*

![Host edit](docs/screenshots/03-host-edit.png)

*The add/edit-host form — connection, backend type, keys and passwords,
per-host auto-update sources, and the Test connection button.*

## Features

**Fleet dashboard**

- Per-host status cards: a health pill (`ok` / `offline` / `error` /
  `working…`, plus `⟳ reboot` when a reboot is required), label tags
  beside the name (the head row wraps — they drop below only when they
  don't fit), upgradable + security counts as centred colour-coded chips
  (a pending-updates card also carries an accent bar on its right edge —
  the reboot-flagged amber bar owns the left — and the upgradable count
  goes hero: accent number on a dark accent border), and CPU/mem/disk
  meters tiered in the same green/amber/red palette
- Summary widgets (systems / online / offline / upgrades / security /
  reboot-flagged) above the grid, and a fleet toolbar: *Check all*,
  *Upgrade all* (every backend's all-mode — apt upgrades also
  autoremove), *Reboot flagged*
- Card ordering — drag by the grip (⠿) for a custom order, or **Name A–Z** /
  **Type** from the Sort control; the order persists. Under 640px the
  summary widgets compact to a 3-column grid

**Pluggable backends** (`type:` per host in `hosts.yaml`)

- `apt` — Debian/Ubuntu/Proxmox VE: package table (current → available,
  origin, security badge), per-package selection, *Update all* →
  `dist-upgrade`. Proxmox VE auto-detected (`pveversion`): version/build/
  running kernel in the info panel, enterprise-vs-no-subscription repo
  detection, `pve-kernel-*`/`pve-headers-*` grouped into one item
- `qnap` — QTS/QuTS hero: firmware version/build/model via `getcfg`, latest
  release from the edition-matched QNAP live-update XML, flash via the
  official SSH procedure;
  App Center qpkgs enumerated from `qpkg.conf` with prefix-aware version
  comparison against an external feed (Plex) or the local catalog. Catalog
  downloads are zips wrapping the real `.qpkg` — extracted before install;
  `qpkg_cli -m` (QuTS hero 5.2.11+) queues the install in qpkgd and the job
  polls the registry until the versions move. Without `qpkg_cli` (older QTS)
  the file stays staged for App Center → Install Manually
- `ha` — Home Assistant: the whole stack (Core, HAOS, Supervisor, add-ons,
  Marketplace repos, device firmware) over the REST API's `update.*`
  entities behind a Bearer long-lived token — no SSH. See **Home Assistant**
- `agh` — AdGuard Home: version check + in-place auto-upgrade over the
  AGH REST API (basic-auth web user) — no SSH. See **AdGuard Home**

**Updates, jobs & verification**

- Tick individual items or hit *Update all*; output streams live in a
  terminal-style **live shell** overlay — closing it minimizes, the job
  keeps running
- **Security-first ordering** by default (per-host preference: security
  first or alphabetical), sorted at render time so a change needs no re-check
- **Update history** — a persistent SQLite event log (upgrades with package
  lists, reboots, checks); upgrades capture what was actually installed from
  the apt stream
- **Verification** — after an upgrade the listing is re-read to confirm the
  packages left; reboots are proven via the kernel boot id
- **Reboot control** — reboot-required detection on every check, amber
  badges, a per-host *Reboot now* button, and wait-for-recovery (polls SSH
  until the host answers, then re-checks the flag). A token-only HA host
  has no reboot path — the Core API restarts Core, not the host — so its
  Reboot host button explains itself and the route refuses with a 400
- **Auto-update** — opt-in per host: a check that finds items queues an
  upgrade automatically; optionally auto-reboot once it applies (only when
  an installed update requires one). The
  add/edit host form picks **sources** — the updates table's Origin
  vocabulary (repo origins on apt, App Center / Plex / QTS firmware on
  QNAP, Core / add-ons / Marketplace / device firmware on HA) — and an
  item applies when its source is ticked (nothing ticked = all
  updatable; QNAP firmware stays manual unless its source is ticked)
- Check state persists across restarts (`data/state.json`); one job per host
  at a time (duplicates rejected with 409)

**Self-update** — the machine updata runs on gets its own **updata host**
panel below the fleet grid (local exec, off the fleet list): *Update updata*
pulls `origin/main`, resets the checkout and restarts the service. The
restart runs `sudo -n systemctl restart updata` — when the service doesn't
run as root, the service user needs a tight NOPASSWD sudoers rule for
exactly that command (one file in `/etc/sudoers.d/`); without it the job
still lands the checkout, reports the restart failure and leaves a manual
hint. A self-reboot is verified by boot id on the next startup. See
**Self-hosting**

**Hosts & endpoint access** — add/edit/remove hosts at `/hosts` (writes
`hosts.yaml` back atomically); the runner's ed25519 key is generated in
the settings **Endpoint access** tab with a per-host install guide, a
*Test SSH* check, the add/edit form's *Test connection* button (probes
the typed credentials before saving) and a least-privilege update-user
guide. SSH key or password auth, optional sudo wrapping. See **Hosts**
and **Endpoint access**

**Auth, 2FA & sessions** — single-admin password gate (pbkdf2-sha256,
first-run setup page), TOTP two-factor with recovery codes, and a
server-side session registry (single active session, 30-min idle expiry,
revocation on logout / password change). See **Auth**, **Two-factor authentication**, **Sessions**

**Notifications & alerts** — high-priority findings (security / kernel /
reboot / firmware / qpkg / ha) pushed to a Discord webhook with per-host
fingerprint dedupe; scheduled checks; offline alerts when a host stops
answering the sampler. The service list is the extension point for more
(Telegram, …). See **Notifications**

**System stats & threshold alerts** — a configurable sampler (default 60s)
reads CPU/mem/disk/uptime over one SSH round-trip; stat bars on host pages;
Discord alerts on disk/mem/CPU-sustained thresholds with per-host overrides.
See **System info & threshold alerts**

**Interface** — dark theme with an orange accent; the stacked-arrow logo is
the favicon; an installable **PWA** (manifest + icons + service worker —
HTTPS required for the install prompt, see *HTTPS via Caddy*); a
mobile layout that stacks the tables into cards under 640px — the hosts
table's actions drop to their own row, Edit left and Remove right; host
names and the wordmark render in the accent colour — and the accent
itself is themeable: six swatches in Settings → Appearance (orange, blue,
green, amber, purple, pink) re-tint the mark, links and highlights
instantly; the favicon and PWA icons stay orange

## Run on a Raspberry Pi (primary path)

Any Pi that can run Debian-family OS + python3. On **Raspberry Pi OS
Bookworm** (64- or 32-bit) everything installs from distro packages —
`python3-flask`, `python3-paramiko`, `python3-yaml` are all prebuilt in the
repos, so there is no pip and no compiling:

```sh
sudo apt update && sudo apt install -y git python3
git clone <your-repo-url> updata && cd updata
sudo ./install.sh          # deps + systemd service + start
```

Then edit `hosts.yaml` and restart:

```sh
$EDITOR hosts.yaml
sudo systemctl restart updata
```

Open `http://<pi-ip>:8099`.

`install.sh` prefers distro packages and falls back to `venv + pip` if they
are missing; it wires up `deploy/updata.service` (correct user/paths/python)
and enables it. `./install.sh --dry-run` shows what it would do.

**Isolation:** the Pi only makes *outbound* connections to your hosts —
SSH, or the REST APIs of the token-based backends — nothing needs to reach
the Pi except your browser. It doesn't have to live on the same segment as
the fleet, and the fleet never calls home.

## Run manually (any Linux)

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m updata            # or: ./run.sh
```

CLI: `python -m updata [--port N] [--bind ADDR] [--debug]`
Env: `UPDATA_PORT`, `UPDATA_BIND`, `UPDATA_HOSTS` (path to hosts.yaml),
`UPDATA_DEBUG=1`.

## Hosts

`hosts.yaml` is your **live inventory** (gitignored) — start from the
example: `cp hosts.yaml.example hosts.yaml`. Hosts are managed in the UI
at `/hosts` (add/edit/remove) or by hand. The store is the source of
truth at runtime; UI edits write `hosts.yaml` back atomically — since
YAML dumps drop comments, saves regenerate a fixed header documenting
the fields. Host names are immutable (remove + re-add to rename); blank
password fields on edit mean "keep".

Both the add and edit forms carry a **Test connection** button that
probes the entered values without saving: `agh`/`ha` hosts hit their
REST API with the typed credentials (a 401 is reported as a credential
problem, not a connection one), `apt`/`qnap` hosts run the same SSH
echo handshake as the per-host ssh-test route.

### apt hosts (Debian / Ubuntu / Proxmox VE)

Default `type: apt`. Check runs `apt-get update` then lists upgradables;
upgrade selects `--only-upgrade install …` or full `dist-upgrade`.

### QNAP (type: qnap)

- **Check** reads the current firmware (`getcfg system version`, with
  uLinux.conf fallbacks for QuTS hero h5.3+), finds the latest release for
  the model from QNAP's live-update XML (URL read from the NAS's own
  config, **edition-matched** — a standard NAS reads the QTS catalog, a
  hero NAS the hero one; the wrong edition's image is rejected by the
  flash) — the XML is a per-model catalog, so each NAS gets its own
  release line (matched through the marketing/internal name mapping),
  not the series maximum.
- **Update** flashes firmware using the official QNAP SSH procedure:

```sh
ln -sf /mnt/HDA_ROOT/update /mnt/update
/etc/init.d/update.sh <firmware>.img
reboot
```

  The backend **downloads the image itself** — the live-update XML carries
  per-model download mirrors, `wget` on the NAS stages the zip under
  `<volume>/.updata`, `unzip` extracts the `.img`, and a successful flash
  cleans both up. `update.sh` hands the flash to a background worker and
  exits at once — even when QTS rejects the image moments later — so the
  job polls the NAS's error markers and reports a rejection (code +
  message) instead of a silent success. The NAS reboots after flashing —
  the job flags `reboot required`. In *Update all*, updata applies exactly
  what the last check listed as updatable — a release that lands after the
  check won't surprise the click (Check again to pick it up).

### AdGuard Home (type: agh)

- **Check** reads the installed version from `/control/status` and the
  latest release from `/control/version.json` (the server caches that
  check for a few hours; updata forces a refresh with `recheck_now`).
  The REST API is served under `/control` — the OpenAPI spec's server
  prefix — not at the web UI's root paths.
- **Update** fires `POST /control/update` — AGH's own in-place
  auto-upgrade: binary swap + restart, with the old executable and config
  kept in a backup directory for rollback. The job polls `/control/status`
  until the version changes. DNS blips briefly while AGH restarts.

## Endpoint access

updata reaches each host one of four ways, chosen by endpoint type:

- **Linux / Proxmox VE / Ubuntu / Debian** — an **SSH key** (the runner's
  ed25519 key), or a password.
- **QNAP** — an **SSH password** (admin), or the key.
- **Home Assistant** — an **API token** (SSH only for optional host stats).
- **AdGuard Home** — an **AGH web user** (basic auth; the same
  username/password as the web UI login).

The web UI's **Endpoint access** tab (settings; `/access` deep-links into
it) generates the runner key, shows per-host install commands, and carries
the least-privilege setup for each type.

### The runner key

The tab generates the runner's ed25519 keypair (`data/keys/updata_ed25519`,
gitignored; uses `ssh-keygen` when present, paramiko otherwise) and shows the
public key with a copy button + fingerprint, a per-host install guide, and a
**Test SSH** button per host. Set the host's `key_file:` to the generated
private key path. Regenerating invalidates every host until the new public key
is reinstalled — the UI warns you.

### Stats API token

`/api/stats` (the runner's own CPU/mem/disk snapshot + the sampler's latest
per-host snapshots) is session-gated like the rest of the API — except for
one consumer: the homepage dashboard's Raspberry Pi card, which polls it
stateless. Settings → **Stats API token** holds a shared secret for that
one endpoint: send it as the `X-Updata-Stats-Key` header and the request
passes without a session.

```
curl -s -H "X-Updata-Stats-Key: <token>" http://<updata>:8099/api/stats
```

An empty token keeps the endpoint fully gated (session only). The token is
editable or regenerable from the settings page; it is stored in
`data/settings.json`.

### Linux / Proxmox VE / Ubuntu / Debian

Recommended: a least-privilege `updata` user + the key. updata runs the
read-only work as that user and only sudo-wraps the four root operations
(`apt-get update`, `dist-upgrade`/`--only-upgrade`, `autoremove`, `reboot`).
Restrict sudo with a NOPASSWD entry scoped to those:

```
# /etc/sudoers.d/90-updata  (on the target)
Cmnd_Alias UPDATA = /usr/bin/apt-get *, /usr/bin/apt *, /usr/sbin/reboot
Defaults:updata env_keep += "DEBIAN_FRONTEND"
updata ALL=(root) NOPASSWD: UPDATA
```

The wrap is `sudo -n <cmd>` with no `sh -c`, so the alias only needs those
three paths — `sh` isn't required. The `env_keep` line preserves
`DEBIAN_FRONTEND`, which updata hoists in front of `sudo` for the upgrade
command. Validate with `visudo -cf` and confirm with `sudo -n -l`.

Alternative: root/admin + the key, or a password (the edit form's SSH password
field).

**Why not the Proxmox API:** PVE's REST API (:8006) with user/role or API-token
auth (`PVEAPIToken=user@pve!token=<UUID>`) can **list** upgradable packages and
**refresh** the index, but cannot **apply** them — there's no apply endpoint,
and a `POST /apt/upgrade` patch was rejected upstream ("the API only supports
the interactive upgrade through an html5 shell to keep a human admin in the
loop"). So apply is shell-only on PVE 9.x, and updata's flow is
check→upgrade→reboot — the last two need a shell. The API is a cleaner
sudo-free *read* path, but it can't replace the upgrade flow.

### QNAP

Enable SSH (**Console Management → telnet/ssh → allow**), then set
`user: admin` with the SSH password in the edit form. No sudoers file — the
qpkg/firmware tools run on the administrators group's privilege.

**Why password over the key:** QTS ships no `AuthorizedKeysFile` override, so
sshd looks for the admin's key relative to the admin home — which lives in a
*share* directory (`/share/homes/admin`), not `/root`, and the volume name
varies by NAS (`HDA_DATA` on classic builds, `CACHEDEV1_DATA` on SSD-cached
ones), so the usual `/share/HDA_DATA/.ssh` path is often a phantom. On the test
NAS the key was provably in the home `.ssh/authorized_keys` and sshd read it,
yet still answered `ED25519 key is not allowed` — an invisible path mismatch
(StrictModes passes; QTS ships no `strace`). Password sidesteps it.

### Home Assistant

An **API token**, not SSH: HA Core exposes every updatable component as an
`update.*` entity, readable and installable behind the same Bearer
long-lived token. Add the host with `type: ha`:

- **Address** — the HA instance (e.g. `10.0.0.50`). **Port** left at 22
  means the HA API port 8123; set it explicitly to override. (It is also
  the SSH port when host stats are enabled — 22 by default.)
- **Access token** — a Home Assistant *long-lived access token*
  (Profile → Security → Long-lived access tokens). The edit form masks it
  like the SSH password fields — leave it blank on a re-save to keep the
  stored token.
- **Host stats (optional)** — the token covers updates, not the box's own
  CPU / memory / disk: the Supervisor's stats endpoint lives on HAOS's
  internal Docker network and its `/api/hassio/*` proxy 401s external
  callers. To see stats, give the host SSH access too — install the runner
  key in the **Advanced SSH & Web Terminal** add-on (or set the SSH
  password), then fill in **User** + the key or password. updata samples it
  with the same POSIX collector as the other hosts; CPU and memory are
  host-wide, the disk list reflects what the SSH session sees. The
  tradeoff is a privileged SSH path into the box in exchange for stats —
  the token stays update-only.

What the check finds and how installs are applied is covered under
**Home Assistant** below.

### AdGuard Home

An **AGH web user**, not SSH: AGH serves its REST API on the same HTTP
port as the web UI, basic-auth protected by the users in
`AdGuardHome.yml`'s `users:` list. Add the host with `type: agh`:

- **Address** — the AGH instance (e.g. `10.0.0.60`). **Port** left at 22
  means the web port 80; set it explicitly to override.
- **User / AGH password** — a web user's login + password (the same
  credentials as the web UI login). AGH has no API tokens and no user
  management in the UI — users live in `AdGuardHome.yml` (`users:` list,
  bcrypt hashes): add one by editing the file inside the container/LXC
  and restarting AGH, or reuse your admin user.
- No host stats — the API is update-only and there is no SSH path.

## Auth

Single-admin password gate — pbkdf2-sha256 (600k iterations) via stdlib
hashlib, so the Pi needs no bcrypt/passlib:

- First visit redirects to `/login`, which doubles as the **setup page** —
  choose the admin password (min 8 chars), stored hashed in `data/auth.json`
- Session cookie (`HttpOnly`, `SameSite=Lax`) signed by a persisted secret
  in `data/secret` (0600, generated on first boot)
- `/account` (⚙ in the topbar) — change password, sign out
- Headless bootstrap: set the `UPDATA_PASSWORD` environment variable to
  seed the password on first boot (user defaults to `admin`, override
  with `UPDATA_USER`)
- `/api/*` returns 401 JSON instead of a redirect when unauthenticated,
  so the dashboard's fetch pollers fail cleanly
- `/api/stats` is the one open API endpoint (v0.79.0): the local box's own
  CPU/mem/disk/uptime snapshot (read locally, no SSH) plus the sampler's
  latest per-host snapshots — built for the homepage dashboard's
  Raspberry Pi card. Requests count as activity, so an open consumer also
  keeps the stats sampler in its active tick rate

## Notifications

High-priority findings go to a Discord webhook — noise-controlled:

- **Categories** (each toggleable in the Notifications section of Settings):
  security updates, kernel updates (`linux-image*`, `pve-kernel*`, …),
  pending reboot, QNAP firmware, QNAP App Center updates, Plex (its own
  CDN, ahead of the App Center catalog), Home Assistant releases. Each
  host tab shows only the categories its type can produce — apt hosts
  (Debian/Ubuntu/PVE) get security/kernel/reboot, QNAP gets
  firmware/qpkg/plex/reboot, HAOS gets ha; the Fleet tab keeps all seven
- **Per-host overrides**: the Notifications section lists every host as a
  tab after the enabled checkbox — **Fleet** holds the defaults, and a host
  tab overrides the high-priority categories, threshold alerts and offline
  alerts for that host alone; a group left unchanged keeps inheriting them
- **Deduplicated per host**: findings are fingerprinted; you're notified
  when the set *changes* (a new security update, a new kernel), not on
  every check — Proxmox's pile of point releases stays quiet
- Every check job logs its findings (`high priority: 2 security, 1 reboot`)
  regardless of webhook config
- **Scheduled checks**: set an interval (hours) in the Notifications
  section of Settings (0 = manual only) and the app checks every idle host
  on its own
  (daemon thread, 30s tick). One rate whether or not the UI is open —
  the field carries an inline hint to that effect
- **Stats sampling interval**: the system-alert sampler runs on its own
  interval (default 60s, 15–3600 — Settings), independent of the
  scheduled-check interval. Two-tier: every `stats_interval` while the UI
  is active, every `idle_stats_interval` (default 300s) while idle — the
  idle rate is guarded so the sustained-CPU alert keeps firing. Both
  fields carry inline hints explaining the two-tier behavior
- **Reboot-aware offline alerts**: a host updata reboots is expected to be
  down briefly — inside the **reboot grace** window (default 15 min,
  Settings → Notifications) the offline alert is deferred; past it, one
  "still offline after reboot" alert fires instead, and the recovery note
  says the host came back after a reboot. The grace field is per-host
  overridable like the rest of the offline-alerts group
- Config + last-notified state in `data/notify.json` (0600); the "Send
  test message" button verifies the webhook end to end
- Create the webhook: Discord channel → Settings → Integrations →
  Webhooks → New Webhook → copy the URL

## Settings

`/settings` (⚙ in the topbar) — server-level config, no file digging,
in three tabs: **Network** (account, two-factor, accent colour, server
port, where the state files live), **Endpoint access**, and
**Notifications**:

- **Account** — username + password change in one form (username lives
  in `data/settings.json`; priority: settings.json → auth.json record →
  `UPDATA_USER` env → "admin")
- **Server** — web UI port (restart required; priority: `--port` flag →
  settings.json → `UPDATA_PORT` env → 8099) + a read-only panel showing
  exactly where every state file lives
- **Endpoint access** — the runner's key generation, per-host install
  commands, and least-privilege setup, inline in the tab (`/access` and
  `/keys` deep-link into it)
- Hosts keeps its own page (Manage hosts); endpoint access and notifications
  live on this page; everything else is either here or in `data/settings.json`

## System info & threshold alerts

- **Sampler** — on the configured interval (default 60s — Settings) each
  host is sampled over one SSH round-trip
  (POSIX `/proc` + `df -P` — works on PVE, Ubuntu and QNAP alike): CPU
  busy % (two `/proc/stat` samples 1s apart), load average, memory,
  per-disk usage, uptime. Disk usage reads df's own Capacity column
  (matching `df -h`) and **network mounts are ignored** — CIFS/SMB and
  NFS shares report the share, not the disk behind them. Latest snapshot
  renders on the dashboard cards and as bars in the host page's System
  section.
- **Headless alerts** — stats + threshold alerts run always: a full disk
  or a maxed CPU notifies Discord even when nobody is connected. Sampling
  is two-tier — fast while the UI is active, slower while idle — but the
  idle rate never gets sparser than the sustained-CPU window can tolerate,
  so alerts stay useful headless. Idle means no requests for 2 minutes;
  open pages heartbeat every 30s, the dashboard reloads every 15s.
- **Threshold alerts** (Settings → Notifications → System alerts): disk
  ≥ X%, memory
  ≥ Y%, CPU ≥ Z% **sustained** for N minutes — the CPU check uses a
  ring buffer of samples, so a momentary spike doesn't page you.
  Thresholds are global, but any host can override them — the host's tab
  in the Notifications section carries per-host Disk/CPU/Mem/sustained-
  min fields (a group left unchanged keeps inheriting), for a NAS or
  small box that runs hotter or fuller than the rest.
- Same fingerprint dedupe as update notifications (`sys:` namespace):
  alert when the violation set changes; recovery clears the fingerprint
  so a recurrence re-alerts.
- `app.extensions["sampler"]` exposes the sampler for tests/debugging.

## Two-factor authentication (TOTP)

- Standard **RFC 6238** TOTP — 6 digits, 30-second window, SHA1: works
  with **2FAS**, Authy, Google Authenticator, Aegis. Stdlib only
  (`hmac` + `hashlib`); the QR uses the pure-python `qrcode` package
  when installed (the setup page degrades to manual key entry).
- Enroll from **Settings → Two-factor authentication** (current password
  required): a pending secret is generated, you scan the QR (or type the
  key), and the first valid code activates it. Reset re-enrolls.
- The secret lives in `data/auth.json` (`totp_secret`, 0600) alongside
  the password hash; verification accepts ±1 step for clock drift.
- **Recovery codes** — enabling 2FA generates 10 single-use recovery
  codes, shown once (`XXXXX-XXXXX`; stored as SHA-256 hashes in
  `data/auth.json`). Enter one in place of a 2FA code when your
  authenticator is gone — each works once. Regenerate from Settings
  (password required); the old set stops working immediately.
- Forgot 2FA? Use a recovery code, or delete `totp_secret` from
  `data/auth.json` (or the whole file) and re-run first-run setup.

## Sessions

- **Server-side registry** (`data/sessions.json`, 0600) — the login
  cookie alone grants nothing; every login issues a session ID checked
  against the registry on every request. Revocations survive app
  restarts.
- **Single active session** — a new login revokes every other session:
  logging in on your phone kicks the browser (and vice versa).
- **Idle timeout (30 min)** — every request slides the clock; a session
  untouched for 30 minutes expires on its next check (lazy purge, same
  redirect as a revocation). Open pages stay warm via the 30s heartbeat;
  `UPDATA_SESSION_IDLE` (seconds) overrides.
- **Logout** revokes that session. **Password change** revokes *all*
  sessions, including the one that changed it — re-login with the new
  password verifies the change took effect.
- **Old password is required** for any password change (settings form or
  `/account`): blank current-password means "keep current", and a new
  password without the old one is rejected.

## Self-hosting (updata as its own endpoint)

updata can update *itself* — and it does so **by default**: the machine the
process runs on gets its own **updata host** panel below the fleet grid, no
setup required. It sits off the fleet list (skipped by check-all,
upgrade-all and reboot-flagged) and runs its commands locally instead of
over SSH. Upgrades stream in-process as usual — the service and its venv
aren't package-managed, so apt won't kill updata mid-upgrade. **Update
updata** on the panel pulls `origin/main`, resets the checkout and restarts
the service, with a startup marker verifying the new code loaded.

To pin the self-host to a named inventory entry instead of the synthesized
`updata` / `localhost` default, mark that host `self: true` in `hosts.yaml`.

The **reboot** is the event: the reboot job's wait-for-recovery poller dies
*with the process* when the target is the host itself. So before rebooting
itself, updata writes a verification marker (`data/pending_reboot.json`,
holding the pre-reboot boot id); on the next startup it compares the local
boot id — changed → the reboot is recorded as **verified** in history,
unchanged → unverified. The UI is down for the ~60–90s reboot, the panel
self-clears (the reboot-required flag is gone), and history carries the
verdict.

Detection is by **boot id, not address**: the job compares the SSH-read boot
id against the local one — equal means the same machine, however the host is
addressed (127.0.0.1, LAN IP, or hostname).

## Home Assistant

updata can watch a Home Assistant instance and check/update the whole stack
— HA Core, the host OS, the Supervisor, add-ons, Marketplace repositories
and device firmware — over the HA Core REST API's `update.*` entities. No SSH
to the HAOS install and no Supervisor API access: HA Core exposes every
updatable component as an `update.*` entity, readable and installable
behind the same Bearer long-lived token (the access method — address, port,
token, optional host stats — is covered under **Endpoint access**).

The check reads `GET /api/states`, filters the `update.*` entities and
lists the ones carrying an update, categorised as **Core/Supervisor/OS**,
**add-ons**, **Marketplace**, **device firmware** or **Integrations**.
*Update selected* fires
`POST /api/services/update/install` on the chosen entities; Home Assistant
applies installs asynchronously, so a re-check right after may still list
them. (The Supervisor API itself lives on HAOS's internal Docker network
and its `/api/hassio/*` proxy blocks external callers, so the entities
route is the way in — the same token works for both.) Anything pending
fires the **ha** Discord notification category (on by default, deduped per
host).

Device firmware (Shelly, UniFi, Zigbee, …) shows up as its own category,
so you can update a handful of devices without flashing the whole stack —
or leave it and update only Core, add-ons and Marketplace.

Community repos ride the same route: since HA 2026.11 HACS is the built-in
**Marketplace** integration, and it exposes one `update.*` entity per
installed repo — integrations and cards alike — so Marketplace updates are
checked and installed like any other category. Two notes: a headless
`update.install` (a long-lived token carries no user context) needs the
first-run Marketplace warning to have been accepted by some user in the UI
at least once; and a batch install attempts every entity and reports the
first failure — a re-check shows what is still pending. An update entity
with neither a title nor a release link (the Plex integration's server
update, for example) is categorised **Integrations**, not Marketplace.

## Layout

```
updata/
  install.sh            # bare-metal installer (Pi/Debian) + systemd
  run.sh                # manual launcher
  hosts.yaml            # host inventory (edit this)
  requirements.txt      # only needed for the pip path
  deploy/
    updata.service      # systemd template (install.sh fills it in)
    Dockerfile          # optional container path
    docker-compose.yml  # optional container path (data volume)
  updata/
    app.py              # Flask routes + job bodies
    hosts.py            # hosts.yaml loader
    store.py            # host registry + YAML write-back (UI CRUD)
    ssh.py              # paramiko wrapper (run + stream, sudo wrap)
    apt.py              # apt list parser + command builders
    jobs.py             # in-memory job manager
    history.py          # SQLite event log (upgrades/reboots/checks)
    keys.py             # runner SSH key generation (ssh-keygen/paramiko)
    auth.py             # single-admin password gate (pbkdf2-sha256)
    sessions.py         # server-side session registry (single active session)
    settings.py         # server settings (username, port)
    notify.py           # Discord webhook notifications + fingerprint dedupe
    stats.py            # system stats sampler (CPU/mem/disk) + thresholds
    qpkg.py             # qpkg platform detection + catalog parsing
    qpkg_feeds.py       # external qpkg version feeds (Plex — ahead of App Center)
    backends/
      __init__.py       # Backend interface + registry
      apt.py            # Debian/Ubuntu/Proxmox VE backend
      qnap.py           # QTS/QuTS hero firmware backend
      ha.py             # Home Assistant backend (Core REST API update.* entities)
      agh.py            # AdGuard Home backend (REST API, basic auth)
    templates/          # dashboard, host, job, hosts, host form/edit,
                        # keys, login, account, mfa, recovery,
                        # settings
    static/style.css
  tests/test_smoke.py   # no-pytest smoke suite
  scripts/
    sweep.sh            # public-repo sensitive-pattern sweep
    pre-push            # pre-push hook (runs the sweep; core.hooksPath)
  docs/screenshots/     # README screenshots (demo instance)
```

## Docker (optional)

Bare metal (`install.sh`, Pi/Debian) is the primary path; this is for
running updata as a container on any Linux host that already has
Docker + compose. (It works on QNAP Container Station too — nothing
here is QNAP-specific.)

**Quickstart** — from a checkout of the repo:

```sh
cp hosts.yaml.example hosts.yaml   # live inventory (gitignored) — edit hosts
cd deploy && docker compose up -d --build
```

Open `http://<host>:8099` — the first visit lands on the **first-run
setup page** (admin password), exactly like the bare-metal path.

**The compose file** — `deploy/docker-compose.yml`, repeated here so
you can copy it onto a host without the checkout (adjust the paths to
wherever your `hosts.yaml` lives):

```yaml
services:
  updata:
    build:
      context: ..
      dockerfile: deploy/Dockerfile
    container_name: updata
    ports:
      - "8099:8099"
    volumes:
      - ../hosts.yaml:/app/hosts.yaml:ro
      - ${HOME}/.ssh:/root/.ssh:ro
      - updata-data:/app/data
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "python", "-c",
             "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8099/login', timeout=5)"]
      interval: 30s
      timeout: 8s
      retries: 3
      start_period: 10s

volumes:
  updata-data:
```

- **Create `hosts.yaml` before the first `up`** — it's bind-mounted
  read-only, and Docker would otherwise create a *directory* at that
  path.
- **State lives in the named volume** (`updata-data`): update history,
  runner SSH keys, the session secret, auth + MFA, notification config,
  and sessions survive rebuilds. `docker compose down` keeps it;
  `down -v` (or `docker volume rm deploy_updata-data`) wipes it.
- **SSH access to your hosts**: the compose mounts `${HOME}/.ssh`
  read-only so the container can use the runner user's existing keys —
  or drop that mount, generate a dedicated key from the UI (**Endpoint
  access** tab), and install it per host (it then lives in the data volume).
- **Health**: `docker compose ps` shows the container healthy/unhealthy
  — the healthcheck GETs `/login`.
- **The updata host card adapts** — `/.dockerenv` (or a cgroup marker;
  `UPDATA_CONTAINER=1/0` forces it) flips the updata host panel into
  container mode: the card drops *Check*
  and *Update updata* for a note that updates arrive via image
  pull/rebuild, the host page's self-update panel says the same, and the
  self-update route refuses — the image has no checkout to pull and no
  systemd to restart. Bare-metal installs keep everything.

## HTTPS via Caddy (PWA install)

The PWA stack is complete — manifest, icons, service worker — but a
service worker, and with it Chrome's install prompt, needs a **secure
context**. On the plain-HTTP LAN address a phone can only ever offer
"Add to Home screen" as a shortcut. Put Caddy in front and the install
prompt appears (plus the offline shell cache):

```sh
sudo apt install -y caddy
sudo caddy run --config deploy/Caddyfile   # or: caddy start ...
```

The Caddyfile proxies `updata.local` / a LAN IP to updata with
`tls internal` — Caddy's own CA, no domain needed. The one-time step:
**trust the root on each phone**. Copy it off the box:

```sh
sudo cat /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt
```

- **Android:** Settings → Security → Encryption & credentials → Install
  a certificate → CA certificate.
- **iOS:** mail the file to yourself, open it to install the profile,
  then Settings → General → About → Certificate Trust Settings →
  enable full trust.

Then open `https://updata.local/` — no warning, the service worker
registers, and Chrome's menu offers **Install app**. (iOS has no
install prompt — Add to Home Screen is the mechanism, and the manifest
makes it launch standalone.)

**Offline behaviour** — the worker is network-first for pages and never
serves a stale shell: when the server can't be reached it answers with
a self-contained *can't connect* page (logo, host, Try again), so an
open PWA off your wifi never masquerades as live. In-page, the
heartbeat ping (on load, every 30s, and on refocus) raises a
full-screen *can't connect* overlay over a left-open window — the
refocus ping is what catches a backgrounded PWA whose timers froze —
and clears on the next successful ping; Try again reloads once the
server answers. Any HTTP answer counts as reachable (a 401 on the
login page still means the server is up); only a network failure trips
it. On the plain-HTTP LAN address the worker stays dormant (service
workers need a secure context) — an offline open is then the browser's
own error page, and a left-open window gets the overlay from the same
heartbeat.

## Roadmap

**Landed** — recently shipped:

- **Accent theme picker** (v0.72) — six accent colours (orange default,
  blue, green, amber, purple, pink) in Settings → Appearance; click a
  swatch and the mark, wordmark, links and highlights re-tint instantly
  (the favicon and PWA icons stay orange)
- **Docker deployment, tightened** (v0.71) — the compose example lives
  inline in the README (tied to `deploy/docker-compose.yml` by a smoke
  check), the container carries a healthcheck (`docker compose ps` shows
  healthy/unhealthy), and the quickstart is two commands
- **Test connection** (v0.70) — the add/edit-host form probes the typed
  credentials before saving: `agh`/`ha` hit their REST API (a 401 is
  reported as a credential problem, not a connection one), `apt`/`qnap`
  run the SSH echo handshake
- **AdGuard Home backend** (v0.69) — version check + in-place auto-upgrade
  over the AGH REST API (`/control` prefix), basic-auth web user, no SSH
- **Autoremove folded into Upgrade all** (v0.68) — apt upgrades also
  autoremove; the standalone fleet button retired into the upgrade job

**Still to build** — the iteration candidates that haven't landed:

- **Holds / pins + download-size preview** — respect `apt-mark hold` when
  listing and upgrading, and preview the download size (`apt-get -s`) before
  committing
- **More notification services** — the dispatcher is service-agnostic today
  (Discord webhook); the service list is the extension point for Telegram,
  etc.

## Notes

- Jobs are in-memory: a restart drops any job mid-flight, but the persistent
  history (SQLite) and config survive.
- The QNAP live-update XML is parsed defensively (model blocks first,
  regex for versions in the current series as fallback); if QNAP changes
  it, the check degrades to "latest: unknown" rather than failing.
- Smoke tests: `.venv/bin/python tests/test_smoke.py` (no pytest needed).
- **Public-repo sweep** — `scripts/sweep.sh` checks every commit's blobs +
  messages against the sensitive-pattern list (real LAN IPs, handle, model,
  webhook URL/id, PAT prefixes, key material, runner hostname, dev password,
  bridge token) and exits 1 on hits. `scripts/pre-push` runs it on every
  push — enable per clone with `git config core.hooksPath scripts`; skip
  once with `git push --no-verify`.
