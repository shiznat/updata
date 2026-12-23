# updata

Lightweight web UI for updating a small fleet of hosts — **Proxmox VE,
Linux, QNAP NAS** — driven from an isolated device (optionally the Updata
host can also be updated). Built to run bare-metal on a **Raspberry Pi 3B**:
no Docker required, no compiler, ~60 MB RAM, outbound SSH only.

Lists every upgradable item per host, lets you tick individual ones or hit
*Update all*, and streams the output live.

> **Status: public, not yet field-tested.** Published as development
> progresses — the code is complete and smoke-tested (679 checks), but it
> has not yet been deployed and live-tested against a real fleet. Expect
> rough edges; try it read-only first and pin a release once you've
> exercised it on your own hosts.

## Screenshots

Dark theme with an orange accent, shot from a demo instance with
placeholder hosts (`10.0.0.x`).

![Dashboard](docs/screenshots/02-dashboard.png)

*Dashboard — per-host status pills, upgradable counts, check-all.*

![Host page](docs/screenshots/03-host-nas.png)

*Host page — update table with per-item selection, history, reboot control.*

![Host management](docs/screenshots/04-hosts.png)

*Host management — inventory list + add-host form.*

![Host edit](docs/screenshots/05-host-edit.png)

*Host edit — connection, backend type, key/password, and per-host alert
threshold overrides (blank = inherit the global set).*

![Notifications](docs/screenshots/06-notifications.png)

*Discord notifications — webhook, high-priority categories, sampling
intervals and system-alert thresholds.*

![SSH keys](docs/screenshots/08-keys.png)

*SSH keys — runner key generation + per-host install guide.*

![Settings](docs/screenshots/07-settings.png)

*Settings — account password, two-factor authentication, web UI port.*

![Login](docs/screenshots/01-login.png)

*Password-protected sign-in (single admin).*

## Features

- Dashboard with per-host status, upgradable counts, security counts
- **Fleet dashboard** — summary widgets (systems / online / offline /
  upgrades available / security updates pending / reboot-flagged) above the
  host grid, plus a fleet
  toolbar: *Check all*, *Upgrade all* (every backend's all-mode: apt
  dist-upgrade, qnap firmware + apps, ha supervisor), *Autoremove all*
  (apt hosts) and *Reboot flagged* (every host flagged reboot-required);
  reboot-flagged hosts carry an amber card accent + badge
- **Single health badge per host card** — each card carries one health pill
  in its header: `ok` (online, no errors), `offline` (the sampler's outage
  clock is set), `error`, or `working…`. The old pending pill on the
  connection-details row is gone — it only duplicated the upgradable stat
  chip below — except `⟳ reboot`, which still shows when a reboot is
  required. The dashboard's online count uses the same outage signal, so the
  summary widgets and the cards always agree.
- **PWA** — installable from the browser: a web app manifest (standalone
  display, dark `#0e1116` theme), PNG icons rendered from the logo mark
  (192 + 512, maskable-safe, plus an apple-touch-icon), and a service
  worker at `/sw.js` (root scope) — network-first for pages with a cached
  fallback, cache-first for static assets, `/api/` and POSTs never cached.
  Service workers need a secure context: on the plain-HTTP LAN address the
  registration stays dormant until updata is reached over HTTPS or
  localhost; the manifest + icons still power Add-to-Home-Screen either way.
- **Pluggable backends** (`type:` per host in `hosts.yaml`):
  - `apt` — Debian/Ubuntu/Proxmox VE: package table (current → available,
    origin, security badge), per-package selection → `apt-get --only-upgrade`,
    *Update all* → `dist-upgrade` (noninteractive, keeps conffiles).
    Proxmox VE is auto-detected (`pveversion`): version/build/running kernel
    in the info panel, `pve-enterprise` vs `pve-no-subscription` repo
    detection (the enterprise 401 trap), and `pve-kernel-*`/`pve-headers-*`
    grouped into a single updatable item
  - `qnap` — QTS/QuTS hero: firmware version/build/model via `getcfg`,
    latest release from QNAP's live-update XML (the same source the QTS web
    UI uses), firmware flash via the official SSH procedure
    (`/etc/init.d/update.sh`)
  - `ha` — Home Assistant: the whole stack over the HA REST API (Bearer
    long-lived token, no SSH) — HA Core, HAOS, Supervisor and add-ons via
    the Supervisor API, with a GitHub latest-release fallback for Core-only
    installs; anything pending fires the **ha** notification category
- Live job logs (background thread per job, polled every 2s) — plus a
  **live shell**: a terminal-style overlay streams the job output as it
  runs; it opens when an upgrade starts (any backend) and via the toolbar's
  **Live shell** button for any running job — closing it just minimizes
  (the job keeps running)
- **Reboot control** — reboot-required detection on every check (with the
  kernel packages that triggered it), amber badges on the dashboard, a
  per-host *Reboot now* button, and wait-for-recovery: the reboot job polls
  SSH until the host answers again (15 min cap) and re-checks the flag
- **Auto-update** — opt-in per host from the edit form: when a check finds
  updatable items, an upgrade is queued automatically (on the scheduled
  check interval or any manual *Check*). Name specific items (blank = all
  updatable), or leave it to take everything; on QNAP only App Center qpkgs
  are auto-applied — a firmware flash needs a staged `.img`, so it stays a
  deliberate manual action. Optionally **auto-reboot** once an update applies.
  Opted-in hosts carry a `⟳ auto-update` tag on the dashboard and host page
- **Update history** — persistent SQLite event log (upgrades with package
  lists, reboots, checks) shown per host; survives restarts. Upgrades also
  capture **what was actually installed** from the apt stream
  (`Unpacking <pkg> (new) over (old)` lines) — the host page gets an
  **Installed updates** section listing each upgrade's packages with their
  version transitions
- **Check state persists** — each host's last check result (items,
  timestamp, reboot-required flag) is mirrored to `data/state.json` and
  restored on startup, so a restart — or the self-reboot cycle — keeps the
  last known picture instead of blanking every card back to "checked never"
- **The "Where things live" panel is accurate** — the settings path list
  marks files that haven't been created yet (`notify.json` /
  `settings.json` appear on first save), and the footer no longer claims
  `hosts.yaml` lives under the data dir
- **Aligned stat chips** — the upgradable / security counts on the dashboard
  cards and the host summary render as matching colour-coded chips (number
  + label) instead of mismatched inline text
- **Self-update from the web UI** — the machine updata runs on gets its own
  "updata host" panel below the fleet grid (no card of its own, skipped by
  check-all / upgrade-all / reboot-flagged) and runs its commands locally
  instead of over SSH. **Update updata** pulls `origin/main`, resets the
  checkout and restarts the service, with a startup marker verifying the new
  code loaded. Mark a host `self: true` to make it the runner
- **Host management in the UI** — add/edit/remove hosts at `/hosts`; every
  change writes `hosts.yaml` back (atomic save, regenerated header)
- **SSH keys from the UI** — generate the runner's ed25519 key at `/access`,
  per-host install guide (incl. the QNAP authorized_keys location), copy
  button, a per-host *Test SSH* connection check, and a **least-privilege
  update-user** guide — dedicated user + tight sudoers drop-in, with the
  QNAP and HA-token notes
- **Verification** — after an upgrade the listing is re-read to confirm the
  packages actually left it; reboots are proven via the kernel boot id
  (`/proc/sys/kernel/random/boot_id` — changed means it really rebooted) and
  the reboot-required flag must clear; job pages carry a ✓/⚠ verified badge
  and history records the result
- **QNAP qpkg updates** — App Center apps (Plex, etc.) are enumerated from
  `/etc/config/qpkg.conf` — the registry carries each app's `Version` and
  `Display_Name` (most `qpkg.cfg` files carry none) — and compared against a
  version source: an
  **external feed** where the vendor ships ahead of App
  Center (Plex's `plex.tv/api/downloads/5.json` — the App Center catalog lags
  by days),  otherwise the local `qpkgcenter_eng.xml` catalog cache App Center
  maintains. Comparison is prefix-aware — a source version that only extends
  the installed version with build metadata (Plex's feed reports 1.43.6.11212
  against the registry's 1.43.6 for the very build already running) is the
  same release, not an update. Updated headlessly: download the `.qpkg`
  (SHA-1 verified when the
  feed ships a checksum), install with `qpkg_cli -m` (QTS 6.x). On older QTS
  without `qpkg_cli`, the file is left on the NAS for App Center → Install
  Manually. The QNAP host page groups these into an **App Center Updates**
  section listing only apps with a **pending update** — installed-and-current
  apps are noise; Plex is subtly flagged *direct from Plex* (feed, not catalog)
- **Auth gate** — single-admin login (pbkdf2-sha256), first-run setup page,
  session cookie; `/api/*` returns 401 JSON when unauthenticated
- **Two-factor authentication** — TOTP (2FAS / Authy / Google
  Authenticator), enrolled from Settings with a QR or manual key;
  login requires password + code; 10 single-use recovery codes for
  lockout
- **Session management** — server-side session registry (the cookie alone
  grants nothing), single active session per login, revocation on logout
  and password change; old password required for any password change
- **Discord notifications** — high-priority findings (security/kernel/
  reboot/firmware/qpkg/ha, each toggleable) pushed to a webhook with per-host
  fingerprint dedupe; findings are logged on every check regardless
- **Scheduled checks** — optional interval (hours) from the Notifications
  section in Settings; every
  idle host is checked automatically, findings deduped per host
- **Settings hub** — username, password, server port and the Discord
  notifications config from `/settings`; no config-file digging for the UI's
  own knobs
- **System info + threshold alerts** — configurable sampler (default 60s;
  CPU/mem/disk/uptime over one SSH round-trip), stat bars on host pages
  tiered in the same green/amber/red palette as the dashboard's
  threshold-coloured CPU/MEM/DISK **meters**, and Discord alerts on
  disk/mem/CPU-sustained thresholds
- **Mobile layout** — under 640px the package tables stack into cards
  (item + badge, then `current → available` flowing as one line), the
  hosts management table stacks the same way, the host system bars go
  full-width (label + pct on top, bar below), the settings grid collapses
  to one column, long mono paths and env-var names wrap instead of blowing
  out a narrow column, and the topbar sheds its sub-label and stops wrapping
  its buttons — every page fits a phone viewport without zooming out
- **Accent identity** — the updata wordmark and every host name (dashboard
  cards, the hosts table, the host page title, the SSH-key headers) render in
  the accent orange; the fleet **upgrades** badge moves off orange to a cool
  blue so host identity owns the accent
- **Security-first update ordering** — the host view lists security updates
  first (then alphabetical within each group), so the urgent ones sit at the
  top of the table instead of scattered by package name; the grouped PVE
  kernel item lands in its sorted position
- **Logo + favicon** — the stacked-arrow mark (an up-arrow over three data
  rows — "Updater + Data") sits in the topbar beside the wordmark, and the
  same icon is the favicon (`static/logo.svg`)
- **Notification services + offline alerts** — every alert is built as a
  service-agnostic message and dispatched to each configured service: the
  Discord webhook today, with the service list as the extension point for
  more (Telegram, …). A host that stops answering the stats sampler for
  `offline_alerts.after_minutes` (default 5) raises one offline alert per
  outage plus a recovery note when it answers again; a legacy top-level
  `webhook_url` migrates to a discord service on load
- **Update order per host** — the host view's updates table is sorted at
  render time by a per-host preference (edit form → "Update order"):
  **security first** (the default — priority updates on top, alphabetical
  within each group) or **alphabetical**. Render-time sorting means a change
  takes effect without a re-check and corrects a stale stored order on view
- **Dashboard card ordering** — drag a host card by its grip (⠿) to arrange
  the fleet grid in any order, or pick **Name A–Z** / **Type** from the Sort
  control in the fleet toolbar. The custom order and sort mode persist in
  `settings.json`; dragging always switches back to Custom order, and hosts
  added later append in inventory order.
- **Compact fleet summary on mobile** — under 640px the dashboard's stat
  widgets (systems / online / offline / upgrades / reboot flagged) tighten
  into a 3-column grid with smaller numbers and padding, so they stop eating
  half the screen; desktop is unchanged.
- **Self-hosting** — the runner can be its own host; a self-reboot is
  detected by boot id and verified on the next startup
- Host info panel: distro, kernel, hostname (apt) / model, firmware (qnap)
- `apt-get update` before listing; reboot-required detection after upgrades
- SSH key or password auth, optional sudo wrapping
- One job per host at a time; duplicates rejected with 409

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

**Isolation:** the Pi only makes *outbound* SSH connections to your hosts —
nothing needs to reach the Pi except your browser. It doesn't have to live on
the same segment as the fleet, and the fleet never calls home.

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

### apt hosts (Debian / Ubuntu / Proxmox VE)

Default `type: apt`. Check runs `apt-get update` then lists upgradables;
upgrade selects `--only-upgrade install …` or full `dist-upgrade`.

### QNAP (type: qnap)

- **Check** reads the current firmware (`getcfg system version`, with
  uLinux.conf fallbacks for QuTS hero h5.3+), finds the latest release in the
  same series from QNAP's live-update XML (URL read from the NAS's own
  config).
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

## Endpoint access

updata reaches each host one of three ways, chosen by endpoint type:

- **Linux / Proxmox VE / Ubuntu / Debian** — an **SSH key** (the runner's
  ed25519 key), or a password.
- **QNAP** — an **SSH password** (admin), or the key.
- **Home Assistant** — an **API token** (SSH only for optional host stats).

The web UI's **Endpoint access** page (`/access`) generates the runner key,
shows per-host install commands, and carries the least-privilege setup for
each type.

### The runner key

`/access` generates the runner's ed25519 keypair (`data/keys/updata_ed25519`,
gitignored; uses `ssh-keygen` when present, paramiko otherwise) and shows the
public key with a copy button + fingerprint, a per-host install guide, and a
**Test SSH** button per host. Set the host's `key_file:` to the generated
private key path. Regenerating invalidates every host until the new public key
is reinstalled — the UI warns you.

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

A long-lived access token — see the **Home Assistant** section.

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

## Notifications

High-priority findings go to a Discord webhook — noise-controlled:

- **Categories** (each toggleable in the Notifications section of Settings):
  security updates, kernel updates (`linux-image*`, `pve-kernel*`, …),
  pending reboot, QNAP firmware, QNAP qpkg updates, Home Assistant releases
- **Deduplicated per host**: findings are fingerprinted; you're notified
  when the set *changes* (a new security update, a new kernel), not on
  every check — Proxmox's pile of point releases stays quiet
- Every check job logs its findings (`high priority: 2 security, 1 reboot`)
  regardless of webhook config
- **Scheduled checks**: set an interval (hours) in the Notifications
  section of Settings (0 = manual only) and the app checks every idle host
  on its own
  (daemon thread, 30s tick)
- **Stats sampling interval**: the system-alert sampler runs on its own
  interval (default 60s, 15–3600 — Settings), independent of the
  scheduled-check interval. Two-tier: every `stats_interval` while the UI
  is active, every `idle_stats_interval` (default 300s) while idle — the
  idle rate is guarded so the sustained-CPU alert keeps firing
- Config + last-notified state in `data/notify.json` (0600); the "Send
  test message" button verifies the webhook end to end
- Create the webhook: Discord channel → Settings → Integrations →
  Webhooks → New Webhook → copy the URL

## Settings

`/settings` (⚙ in the topbar) — server-level config, no file digging:

- **Account** — username + password change in one form (username lives
  in `data/settings.json`; priority: settings.json → auth.json record →
  `UPDATA_USER` env → "admin")
- **Server** — web UI port (restart required; priority: `--port` flag →
  settings.json → `UPDATA_PORT` env → 8099) + a read-only panel showing
  exactly where every state file lives
- **SSH keys** — entry point to the runner's key generation, per-host
  install commands, and least-privilege setup (the `/access` page)
- Hosts keeps its own page (Manage hosts); SSH keys and notifications have
  their entry points on this page; everything else is either in those pages
  or in `data/settings.json`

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
  Thresholds are global, but any host can override them — the add/edit
  host form carries per-host Disk/CPU/Mem/sustained-min fields (blank =
  inherit the global set), for a NAS or small box that runs hotter or
  fuller than the rest.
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
- **Logout** revokes that session. **Password change** revokes *all*
  sessions, including the one that changed it — re-login with the new
  password verifies the change took effect.
- **Old password is required** for any password change (settings form or
  `/account`): blank current-password means "keep current", and a new
  password without the old one is rejected.

## Self-hosting (updata as its own endpoint)

updata can update *itself*: add the runner as a host (`host: 127.0.0.1`
or its LAN IP, `type: apt`). Upgrades stream in-process as usual — the
service and its venv aren't package-managed, so apt won't kill updata
mid-upgrade.

The **reboot** is the event: the reboot job's wait-for-recovery poller
dies *with the process* when the target is the host itself. So before
rebooting itself, updata writes a verification marker
(`data/pending_reboot.json`, holding the pre-reboot boot id); on the
next startup it compares the local boot id — changed → the reboot is
recorded as **verified** in history, unchanged → unverified. The UI is
down for the ~60–90s reboot, the host card self-clears (the
reboot-required flag is gone), and history carries the verdict.

Detection is by **boot id, not address**: the job compares the SSH-read
boot id against the local one — equal means the same machine, however
the host is addressed (127.0.0.1, LAN IP, or hostname).

## Home Assistant

updata can watch a Home Assistant instance and check/update the whole stack
— HA Core, the host OS, the Supervisor, add-ons, HACS repositories and device
firmware — over the HA Core REST API's `update.*` entities. No SSH to the
HAOS install and no Supervisor API access: HA Core exposes every updatable
component as an `update.*` entity, readable and installable behind the same
Bearer long-lived token.

Add it as a host with `type: ha`:

- **Address** — the HA instance (e.g. `10.0.0.50`). **Port** left at 22
  means the HA API port 8123; set it explicitly to override. (It is also
  the SSH port when host stats are enabled — 22 by default.)
- **Access token** — a Home Assistant *long-lived access token*
  (Profile → Security → Long-lived access tokens). The HA API is
  Bearer-authenticated, so the check needs one. The edit form masks it
  like the SSH password fields — leave it blank on a re-save to keep
  the stored token.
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

The check reads `GET /api/states`, filters the `update.*` entities and lists
the ones carrying an update, categorised as **Core/Supervisor/OS**,
**add-ons**, **HACS** or **device firmware**. *Update selected* fires
`POST /api/services/update/install` on the chosen entities; Home Assistant
applies installs asynchronously, so a re-check right after may still list
them. (The Supervisor API itself lives on HAOS's internal Docker network and
its `/api/hassio/*` proxy blocks external callers, so the entities route is
the way in — the same token works for both.) Anything pending fires the
**ha** Discord notification category (on by default, deduped per host).

Device firmware (Shelly, UniFi, Zigbee, …) shows up as its own category, so
you can update a handful of devices without flashing the whole stack — or
leave it and update only Core, add-ons and HACS.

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
      ha.py             # Home Assistant backend (supervisor API + GitHub fallback)
    templates/          # dashboard, host, job, hosts, host form/edit,
                        # keys, login, account, mfa, recovery,
                        # settings
    static/style.css
  tests/test_smoke.py   # no-pytest smoke suite (679 checks)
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

From a checkout of the repo:

```sh
cp hosts.yaml.example hosts.yaml   # live inventory (gitignored) — edit hosts
cd deploy && docker compose up -d  # build + start on :8099
```

- **Create `hosts.yaml` before the first `up`** — it's bind-mounted
  read-only, and Docker would otherwise create a *directory* at that
  path.
- **State lives in a named volume** (`updata-data`): update history,
  runner SSH keys, the session secret, auth + MFA, notification config,
  and sessions survive rebuilds. `docker compose down` keeps it;
  `down -v` (or `docker volume rm deploy_updata-data`) wipes it.
- **SSH access to your hosts**: the compose mounts `${HOME}/.ssh`
  read-only so the container can use the runner user's existing keys —
  or drop that mount, generate a dedicated key from the UI (**Keys**
  page), and install it per host (it then lives in the data volume).
- First visit lands on the **first-run setup page** (admin password),
  exactly like the bare-metal path.

## Roadmap (iteration candidates)

- [x] Persistent job history (SQLite) + update history per host
- [x] Reboot button per host + reboot-required detection
- [x] Proxmox-aware: `pveversion` (auto-detected), subscription/no-
      subscription repo detection, kernel grouping
- [ ] QNAP: automatic firmware image download
- [x] Scheduled checks (cron-style) + Discord/webhook notifications
- [x] Auth (the UI can run apt as root / flash a NAS / reboot — don't expose it raw)
- [x] System info + threshold alerts (disk/mem/CPU-sustained, 60s sampler)
- [x] Two-factor authentication (TOTP) on login
- [x] Session hardening (server-side registry, single session, revocation)
- [x] Self-hosting — updata as its own endpoint (boot-id self-reboot
      verification)
- [x] Home Assistant stack updates (`type: ha` — Core/HAOS/Supervisor/add-ons
      via the supervisor API: check + apply + notify)
- [ ] HACS (marketplace) + custom-integration updates (separate from the
      supervisor — not yet wired)
- [ ] Holds/pins (`apt-mark hold`), download-size preview (`apt-get -s`)

## Notes

- Jobs are in-memory: restarting the app loses history, not config.
- The QNAP live-update XML is parsed defensively (regex for versions in the
  current series); if QNAP changes it, the check degrades to
  "latest: unknown" rather than failing.
- Smoke tests: `.venv/bin/python tests/test_smoke.py` (no pytest needed).
- **Public-repo sweep** — `scripts/sweep.sh` checks every commit's blobs +
  messages against the sensitive-pattern list (real LAN IPs, handle, model,
  webhook URL/id, PAT prefixes, key material, runner hostname, dev password,
  bridge token) and exits 1 on hits. `scripts/pre-push` runs it on every
  push — enable per clone with `git config core.hooksPath scripts`; skip
  once with `git push --no-verify`.