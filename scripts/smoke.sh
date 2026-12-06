#!/usr/bin/env bash
# Local mixed-version rollout smoke driver.
# Usage: smoke.sh <workdir> <daemon-bin> <worker-bin> <demo.py> [extra daemon args...]
set -u
WORKDIR="$1"; DAEMON="$2"; WORKER="$3"; DEMO="$4"; shift 4
mkdir -p "$WORKDIR"
RECEIPTS="$WORKDIR/receipts.v2"
JOURNAL="$WORKDIR/rollout.journal"
REPORT="$WORKDIR/rollout.report"
LOG="$WORKDIR/daemon.log"
rm -f "$RECEIPTS" "$JOURNAL" "$REPORT" "$LOG"

"$DAEMON" \
  --listen 0 --max-connections 4 --rollout-after 1 \
  --candidate-bin "$WORKER" --candidate-name worker-2 \
  --receipts "$RECEIPTS" \
  --rollout-journal "$JOURNAL" \
  --rollout-report "$REPORT" \
  "$@" >"$LOG" 2>&1 &
DAEMON_PID=$!

for _ in $(seq 1 40); do
  grep -q READY "$LOG" 2>/dev/null && break
  sleep 0.25
done
PORT=$(sed -n 's/^READY\t127.0.0.1:\([0-9]*\).*/\1/p' "$LOG")
if [ -z "$PORT" ]; then
  echo "NO_READY"; cat "$LOG"; kill -9 "$DAEMON_PID" 2>/dev/null; exit 1
fi
echo "daemon=$DAEMON_PID port=$PORT"

FAIL=0
for i in 1 2 3 4; do
  if python3 "$DEMO" "127.0.0.1:$PORT" --payload "rollout-smoke-$i" >"$WORKDIR/client-$i.out" 2>&1; then
    echo "client $i ok"
  else
    echo "client $i FAILED"; cat "$WORKDIR/client-$i.out"; FAIL=1
  fi
done

# Daemon exits after max-connections; reap it.
for _ in $(seq 1 40); do
  kill -0 "$DAEMON_PID" 2>/dev/null || break
  sleep 0.25
done
wait "$DAEMON_PID" 2>/dev/null
echo "=== daemon log ==="
cat "$LOG"
exit "$FAIL"
