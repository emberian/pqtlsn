#!/bin/sh
# Start the attested-seat end to end detached, with its PID file and log beside its scratch dir:
#   seat/image/e2e/launch.sh <scratch dir> [e2e.py options]   -> <dir>.out, <dir>.pid
# Stop it (and with it everything it started, each by its own PID file) by <dir>.pid only.
set -eu
dir=$1; shift
here=$(cd "$(dirname "$0")" && pwd -P)
mkdir -p "$dir"
nohup setsid python3 "$here/e2e.py" --dir "$dir" "$@" > "$dir.out" 2>&1 < /dev/null &
echo $! > "$dir.pid"
echo "started $(cat "$dir.pid"): log $dir.out, transcript $dir/transcript.log, report $dir/report.json"
