#!/usr/bin/env python3
"""validate_workspace.py - preflight for an artex-mode workspace.

Prints warnings for stale claims, intents closed without evidence, dangling
evidence paths, findings without a measurement, coverage gaps and credential
rows whose secret file is missing; fails on structural problems.
Exit 0 and the token ARTEX READY mean the coordinator may dispatch workers.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import artex_graph  # noqa: E402


class Args:
    workspace = ""


def main():
    ws = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("ARTEX_WS", "./artex-workspace")
    Args.workspace = ws
    try:
        artex_graph.cmd_validate(Args)
    except SystemExit as exc:
        sys.exit(exc.code)


if __name__ == "__main__":
    main()