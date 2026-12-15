#!/usr/bin/env bash
# init_workspace.sh - create an artex-mode engagement workspace.
#
#   ./init_workspace.sh TARGET N_AGENTS "scope1,scope2" [WORKSPACE]
#
# Creates the dual-graph state, per-worker directories, the blackboard and the
# evidence tree, then validates. Exit 0 only when it prints ARTEX READY.
set -euo pipefail

TARGET="${1:?usage: init_workspace.sh TARGET N_AGENTS SCOPE [WORKSPACE]}"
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

python3 "$HERE/artex_graph.py" --workspace "$WS" init \
  --target "$TARGET" --scope "$SCOPE" --agents "$AGENTS"

for i in $(seq 1 "$AGENTS"); do
  mkdir -p "$WS/workers/w$i/raw" "$WS/workers/w$i/parsed" "$WS/workers/w$i/notes"
done
mkdir -p "$WS/reports" "$WS/evidence/raw" "$WS/evidence/parsed" "$WS/bb/secrets"
chmod 700 "$WS/bb/secrets"
: > "$WS/bb/secrets/.keep"

python3 "$HERE/validate_workspace.py" "$WS"