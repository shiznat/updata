#!/bin/sh
# updata — bare-metal installer for Debian / Raspberry Pi OS (no Docker).
#
#   sudo ./install.sh            # deps + systemd service, start it
#   ./install.sh --dry-run       # show what would run
#
# Strategy: prefer distro packages (python3-flask, python3-paramiko,
# python3-yaml — all prebuilt on Pi OS, no compiler needed). Fall back to
# a venv + pip if the distro packages are missing or incomplete.
#
# Env overrides: UPDATA_PORT (default 8099)
set -eu

DIR=$(cd "$(dirname "$0")" && pwd)
DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1
PORT=${UPDATA_PORT:-8099}
RUN_USER=$(id -un)
SUDO=""
[ "$(id -u)" = "0" ] || SUDO="sudo"

run() {
    printf '  + %s\n' "$*"
    [ "$DRY_RUN" = 1 ] || "$@"
}

have_deps() {
    python3 -c "import flask, paramiko, yaml" >/dev/null 2>&1
}

echo "updata installer"
echo "  dir:      $DIR"
echo "  user:     $RUN_USER"
echo "  port:     $PORT"
echo "  dry-run:  $DRY_RUN"

# -- 1. python3 -----------------------------------------------------------------
if ! command -v python3 >/dev/null 2>&1; then
    echo "==> installing python3"
    run $SUDO apt-get update -qq
    run $SUDO apt-get install -y python3
fi

# -- 2. deps: distro packages first, venv+pip fallback ----------------------------
PY=python3
if have_deps; then
    echo "==> flask/paramiko/yaml already available"
else
    echo "==> installing deps from distro packages"
    run $SUDO apt-get install -y python3-flask python3-paramiko python3-yaml python3-qrcode || true
    if have_deps; then
        echo "==> system packages OK"
    else
        echo "==> distro packages incomplete — falling back to venv + pip"
        run $SUDO apt-get install -y python3-venv
        run python3 -m venv "$DIR/.venv"
        run "$DIR/.venv/bin/pip" install -r "$DIR/requirements.txt"
        PY="$DIR/.venv/bin/python"
    fi
fi

# -- 3. sanity checks ---------------------------------------------------------------
if [ ! -f "$DIR/hosts.yaml" ]; then
    if [ -f "$DIR/hosts.yaml.example" ]; then
        cp "$DIR/hosts.yaml.example" "$DIR/hosts.yaml"
        echo "==> created hosts.yaml from hosts.yaml.example — edit it"
    else
        echo "!! WARNING: no hosts.yaml in $DIR — create it before relying on the UI"
    fi
fi
if [ "$DRY_RUN" != 1 ]; then
    "$PY" -c "import updata" >/dev/null 2>&1 || {
        echo "!! WARNING: 'import updata' failed from $DIR — check the install"
    }
fi

# -- 4. systemd service ---------------------------------------------------------------
if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd ]; then
    echo "==> installing systemd service (updata.service)"
    TMP=$(mktemp)
    sed -e "s|__USER__|$RUN_USER|g" \
        -e "s|__DIR__|$DIR|g" \
        -e "s|__PYTHON__|$PY|g" \
        -e "s|__PORT__|$PORT|g" \
        "$DIR/deploy/updata.service" > "$TMP"
    run $SUDO cp "$TMP" /etc/systemd/system/updata.service
    rm -f "$TMP"
    run $SUDO systemctl daemon-reload
    run $SUDO systemctl enable updata
    run $SUDO systemctl restart updata
    echo "==> service installed"
else
    echo "==> no systemd — start manually:"
    echo "      cd $DIR && $PY -m updata"
fi

echo
echo "done. next steps:"
echo "  1. edit $DIR/hosts.yaml (real IPs, users, keys)"
echo "  2. open http://$(hostname -I 2>/dev/null | awk '{print $1}' || echo THIS-IP):$PORT"
[ "$DRY_RUN" = 1 ] && echo "  (dry run — nothing was executed)"
exit 0