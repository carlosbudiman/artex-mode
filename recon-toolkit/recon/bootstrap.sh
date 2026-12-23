#!/usr/bin/env bash
# Restores a `recon pack` bundle on a fresh machine and installs the toolchain there.
#   bash bootstrap.sh recon-bundle-XXXX.tgz [DEST_DIR] [--no-install] [--overwrite-prefs]
# DEST_DIR defaults to the path the bundle came from (keeps Claude's per-project memory key identical).
# Nothing binary is copied: tools come from recon/install.sh (brew / apt + go / pipx).
set -u
BUNDLE="${1:?bundle.tgz}"; shift || true
DEST=""; INSTALL=1; OVERWRITE=0
for arg in "$@"; do case "$arg" in --no-install) INSTALL=0;; --overwrite-prefs) OVERWRITE=1;; *) DEST="$arg";; esac; done
have() { command -v "$1" >/dev/null 2>&1; }
have python3 || { echo "python3 is required (macOS: xcode-select --install; Linux: apt-get install python3)"; exit 1; }
TMP="$(mktemp -d)"
tar -xzf "$BUNDLE" -C "$TMP" || { echo "cannot extract $BUNDLE"; exit 1; }
MANIFEST="$TMP/MANIFEST.json"
[ -f "$MANIFEST" ] || { echo "not a recon bundle (no MANIFEST.json)"; exit 1; }
mf() { python3 -c "import json,sys;v=json.load(open(sys.argv[1])).get(sys.argv[2],'');print(v if not isinstance(v,(list,dict)) else json.dumps(v))" "$MANIFEST" "$1"; }
if [ -z "$DEST" ]; then
  # same path as the source machine when its home exists here; otherwise the same folder name under this $HOME
  SRC="$(mf source_path)"
  DEST="$(python3 - "$SRC" "$HOME" <<'PY'
import os, re, sys
src, home = sys.argv[1], sys.argv[2]
m = re.match(r"^(/Users/[^/]+|/home/[^/]+|/root)(/.*)?$", src)
if m and m.group(1) != home and not os.path.isdir(m.group(1)):
    print(home + (m.group(2) or "/claude-skills"))
else:
    print(src)
PY
)"
fi
echo "bundle from $(mf source_host) ($(mf source_os)), created $(mf created_at)"
echo "programs: $(mf programs)"
echo "destination: $DEST"

# 1. workspace --------------------------------------------------------------
mkdir -p "$DEST" || { echo "cannot create $DEST - pass a destination: bash bootstrap.sh $BUNDLE ~/claude-skills"; exit 1; }
[ -w "$DEST" ] || { echo "$DEST is not writable - pass a destination: bash bootstrap.sh $BUNDLE ~/claude-skills"; exit 1; }
if [ -n "$(ls -A "$DEST" 2>/dev/null)" ]; then
  echo "NOTE: $DEST is not empty; files from the bundle overwrite same-named files, nothing else is touched"
fi
cp -R "$TMP/workspace/." "$DEST/"
chmod +x "$DEST/recon/recon" "$DEST/recon/install.sh" "$DEST/recon/bootstrap.sh" 2>/dev/null
for p in "$DEST"/programs/*/; do mkdir -p "$p/sessions"; chmod 700 "$p/sessions"; done

# 2. Claude Code preferences + per-project memory -----------------------------
CH="$HOME/.claude"; mkdir -p "$CH/projects"
if [ -f "$TMP/claude-home/CLAUDE.md" ]; then
  if [ -f "$CH/CLAUDE.md" ] && [ "$OVERWRITE" = 0 ] && ! cmp -s "$CH/CLAUDE.md" "$TMP/claude-home/CLAUDE.md"; then
    cp "$TMP/claude-home/CLAUDE.md" "$CH/CLAUDE.md.from-bundle"; echo "kept existing ~/.claude/CLAUDE.md; bundle copy at ~/.claude/CLAUDE.md.from-bundle (--overwrite-prefs to replace)"
  else
    cp "$TMP/claude-home/CLAUDE.md" "$CH/CLAUDE.md"; echo "restored ~/.claude/CLAUDE.md"
  fi
fi
PROJ="$(python3 -c "import re,os,sys;print(re.sub(r'[^A-Za-z0-9]','-',os.path.realpath(sys.argv[1])))" "$DEST")"
if [ -d "$TMP/claude-home/memory" ]; then
  mkdir -p "$CH/projects/$PROJ/memory"; cp -R "$TMP/claude-home/memory/." "$CH/projects/$PROJ/memory/"
  echo "restored Claude memory -> ~/.claude/projects/$PROJ/memory ($(ls "$TMP/claude-home/memory" | wc -l | tr -d ' ') files)"
fi

# 3. API keys (optional) --------------------------------------------------------
if [ -d "$TMP/keys" ]; then
  mkdir -p "$HOME/.config"; cp -R "$TMP/keys/." "$HOME/.config/"; chmod -R go-rwx "$HOME/.config/subfinder" "$HOME/.config/bbot" 2>/dev/null
  echo "restored passive-source API keys into ~/.config"
fi

# 4. toolchain ------------------------------------------------------------------
if [ "$INSTALL" = 1 ]; then
  echo; echo "== installing tools (recon/install.sh) =="
  bash "$DEST/recon/install.sh" || echo "install.sh reported problems; see above"
else
  echo "skipped tool install (--no-install)"
fi

# 5. verify ---------------------------------------------------------------------
echo; echo "== tools =="; "$DEST/recon/recon" tools || true
echo; echo "== programs =="
for p in "$DEST"/programs/*/; do
  n="$(basename "$p")"; [ -f "$p/recon.db" ] || continue
  "$DEST/recon/recon" status "$n" >/dev/null 2>&1 && echo "  $n: database opens, $("$DEST/recon/recon" query "$n" 'SELECT COUNT(*) FROM assets' 2>/dev/null | tail -1 | tr -d ' |') assets" || echo "  $n: FAILED to open"
done
echo; echo "== still to do by hand =="
python3 - "$MANIFEST" <<'PY'
import json,sys
m=json.load(open(sys.argv[1]))
for prog, roles in (m.get("sessions_to_relogin") or {}).items():
    for r in roles: print(f"  recon/recon login {prog} --role {r} --url <login page> --check-url <account page>   # browser profiles do not transfer")
if not m.get("keys_included"): print("  passive-source API keys were not bundled (recon pack --with-keys) - add them to ~/.config/subfinder/provider-config.yaml and ~/.config/bbot/secrets.yml if you use them")
if not m.get("raw_included"): print("  raw run output was left out (--no-raw): evidence paths in findings point at files that are not here")
print("  bbot --install-all-deps -y      # once, needs sudo")
print("  install Claude Code if missing: npm i -g @anthropic-ai/claude-code, then run `claude` inside the workspace")
PY
rm -rf "$TMP"
echo; echo "done. cd \"$DEST\" && recon/recon verify <program>"
