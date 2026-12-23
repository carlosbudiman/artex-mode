#!/usr/bin/env bash
# install.sh - install the artex-mode skill and its playbooks into a Hermes profile.
#
#   ./install.sh            copy into ~/.hermes/skills, backup anything replaced
#   ./install.sh --link     symlink instead, so `git pull` updates the live skills
#   ./install.sh --force    replace without asking
#   SKILLS_DIR=/path ./install.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="${SKILLS_DIR:-$HOME/.hermes/skills}"
BACKUP_DIR="${SKILLS_BACKUP_DIR:-$HOME/.hermes/skill-backups}"
MODE="copy"
FORCE=0
STAMP="$(date +%Y%m%dT%H%M%S)"

for arg in "$@"; do
  case "$arg" in
    --link) MODE="link" ;;
    --force) FORCE=1 ;;
    -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

[ -d "$HERE/artex-mode" ] || { echo "run from the repository root" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 2; }

install_tree() {
  local src="$1" dst="$2"
  if [ -e "$dst" ]; then
    if [ "$FORCE" -eq 0 ]; then
      printf '%s exists. Replace it? [y/N] ' "$dst"
      read -r reply
      case "$reply" in [yY]*) ;; *) echo "skipped $dst"; return 0 ;; esac
    fi
    mkdir -p "$BACKUP_DIR"
    local safe
    safe="$(printf '%s' "${dst#$DEST/}" | tr '/' '_')"
    mv "$dst" "$BACKUP_DIR/${safe}.bak-$STAMP"
    echo "backed up -> $BACKUP_DIR/${safe}.bak-$STAMP"
  fi
  if [ "$MODE" = "link" ]; then
    ln -s "$src" "$dst"
    echo "linked $dst -> $src"
  else
    mkdir -p "$(dirname "$dst")"
    rsync -a --exclude '__pycache__' --exclude '*.pyc' "$src/" "$dst/"
    echo "copied $dst"
  fi
}

mkdir -p "$DEST"
install_tree "$HERE/artex-mode" "$DEST/security/artex-mode"
install_tree "$HERE/artex-skills" "$DEST/artex-skills"
if [ -d "$HERE/recon-toolkit" ]; then
  install_tree "$HERE/recon-toolkit" "$DEST/artex-recon"
fi

echo
echo "self-test:"
bash "$DEST/security/artex-mode/scripts/selftest.sh" | tail -2

echo
echo "Installed into $DEST"
echo "  skill          $DEST/security/artex-mode"
echo "  playbooks      $DEST/artex-skills (includes recon, recon-init, recon-run, recon-triage)"
echo "  recon toolkit  $DEST/artex-recon (ARTEX_RECON)"
echo "Start a new Hermes session and ask it to run artex-mode for an authorized target."
echo "The skill asks for authorization and an agent count before it creates a workspace."
