#!/usr/bin/env bash
# sweep.sh — public-repo readiness sweep.
#
# Checks every commit's blobs AND every commit message against a list of
# sensitive patterns: real fleet LAN IPs, the runner box's IP, the handle,
# the NAS model, Discord webhook URL + id, PAT prefixes (fine-grained +
# classic), private-key blocks, public-key material, the runner's container
# hostname, the dev admin password, and the HA MCP bridge token path.
#
# Exits 1 on any hit. scripts/pre-push runs it before every push.
#
# The blob sweep excludes this script itself — it necessarily contains the
# patterns it greps for.
set -u
cd "$(git rev-parse --show-toplevel 2>/dev/null)" || exit 2

SELF='scripts/sweep.sh'

PATTERNS=(
  '10\.1\.0\.[0-9]+'                 # real fleet LAN IPs
  '172\.18\.0\.[0-9]+'               # runner box IP
  'shiznat'                          # handle (content; commit-author is fine)
  'TS-464'                           # NAS model
  'discord(app)?\.com/api/webhooks/[0-9]'  # webhook URL (numeric id; skips the form placeholder)
  '1584919665183035423'              # webhook id
  'github_pat_[A-Za-z0-9_]'          # fine-grained PAT
  'ghp_[A-Za-z0-9]{20,}'             # classic PAT
  'BEGIN [A-Z ]*PRIVATE KEY'         # private-key blocks
  'ssh-(ed25519|rsa) AAAA'           # public-key material
  '00659d0dd73b'                     # runner container hostname
  'updata-dev-2026'                  # dev admin password
  'updata@00659d0dd73b'              # runner key comment
  '9582/private_'                    # HA MCP bridge token path
)

REVLIST=$(git rev-list --all)
if [ -z "$REVLIST" ]; then
  echo "sweep: no commits found" >&2
  exit 2
fi
NREV=$(printf '%s\n' "$REVLIST" | wc -l | tr -d ' ')

echo "sweep: $NREV commits x ${#PATTERNS[@]} patterns"
echo

hits=0
for pat in "${PATTERNS[@]}"; do
  blob_hits=$(git grep -lE "$pat" $REVLIST 2>/dev/null \
              | grep -v ":${SELF}$" || true)
  msg_hits=$(git log --all -E --grep="$pat" --format='%h %s' 2>/dev/null || true)

  if [ -n "$blob_hits" ] || [ -n "$msg_hits" ]; then
    hits=$((hits + 1))
    echo "HIT  $pat"
    if [ -n "$blob_hits" ]; then
      printf '%s\n' "$blob_hits" | cut -d: -f2- | sort | uniq -c | sort -rn \
        | while read -r cnt path; do
            echo "      ${cnt}x  $path"
          done
    fi
    if [ -n "$msg_hits" ]; then
      printf '%s\n' "$msg_hits" | while read -r line; do
        echo "      msg  $line"
      done
    fi
  fi
done

echo
if [ "$hits" -gt 0 ]; then
  echo "sweep: $hits of ${#PATTERNS[@]} pattern(s) hit"
  exit 1
fi
echo "sweep: clean — $NREV commits, ${#PATTERNS[@]} patterns, no hits"