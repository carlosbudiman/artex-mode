#!/usr/bin/env bash
# init_workspace.sh - create an artex-mode engagement workspace.
#
#   ./init_workspace.sh [--source DIR] [--mode blackbox|graybox|whitebox] \
#                       TARGET N_AGENTS "scope1,scope2" [WORKSPACE]
#
# Creates the dual-graph state, per-worker directories, the blackboard, POC and
# whitebox trees, then validates. Exit 0 only when it prints ARTEX READY.
set -euo pipefail

SOURCES=()
MODE=""
POS=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --source) [ "$#" -ge 2 ] || { echo "--source needs a directory" >&2; exit 2; }
              SOURCES+=("$2"); shift 2 ;;
    --mode)   [ "$#" -ge 2 ] || { echo "--mode needs a value" >&2; exit 2; }
              MODE="$2"; shift 2 ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    --*) echo "unknown argument: $1" >&2; exit 2 ;;
    *) POS+=("$1"); shift ;;
  esac
done
set -- "${POS[@]}"
TARGET="${1:?usage: init_workspace.sh [--source DIR] TARGET N_AGENTS SCOPE [WORKSPACE]}"
AGENTS="${2:?number of agents}"
SCOPE="${3:?comma-separated in-scope assets}"
WS="${4:-./artex-workspace}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! [[ "$AGENTS" =~ ^[1-9][0-9]?$ ]] || [ "$AGENTS" -gt 12 ]; then
  echo "agents must be 1..12 (Hermes delegation.max_concurrent_children)" >&2
  exit 2
fi
if [ -e "$WS/graph/state.json" ]; then
  echo "workspace $WS already has state; refusing to overwrite" >&2
  exit 2
fi

INIT_ARGS=(--target "$TARGET" --scope "$SCOPE" --agents "$AGENTS")
for src in "${SOURCES[@]}"; do INIT_ARGS+=(--source "$src"); done
[ -n "$MODE" ] && INIT_ARGS+=(--mode "$MODE")
python3 "$HERE/artex_graph.py" --workspace "$WS" init "${INIT_ARGS[@]}"

for i in $(seq 1 "$AGENTS"); do
  mkdir -p "$WS/workers/w$i/raw" "$WS/workers/w$i/parsed" "$WS/workers/w$i/notes"
done
mkdir -p "$WS/reports" "$WS/evidence/raw" "$WS/evidence/parsed" "$WS/evidence/poc"          "$WS/pocs" "$WS/whitebox" "$WS/bb/secrets"
chmod 700 "$WS/bb/secrets"
: > "$WS/bb/secrets/.keep"

python3 "$HERE/validate_workspace.py" "$WS"