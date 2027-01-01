#!/usr/bin/env bash
# Foreground launcher. Older LaunchAgents pass the interpreter as argument 1.
set -euo pipefail
directory=$(cd "$(dirname "$0")" && pwd)
python=python3
if [[ $# -gt 0 && $1 != -* ]]; then
    python=$1
    shift
fi
if [[ $(uname -s) == Linux ]]; then
    set -- --userspace "$@"
fi
exec "$python" "$directory/lwip-acm-bridge.py" "$@"
