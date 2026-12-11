#!/usr/bin/env bash
# End-to-end demo: operator gateway + demo target outside the sandbox,
# coding-agent bash inside it. Authorized lab use only (127.0.0.1).
set -euo pipefail
BIN="${1:-./target/debug/vault-hound}"
ROOT="$(mktemp -d /tmp/vault-hound-demo.XXXXXX)"
PORT="${VH_DEMO_PORT:-18080}"
# Fail clearly instead of half-running against someone else's server
# when the demo port is already taken.
if python3 -c "import socket,sys; s=socket.socket(); sys.exit(0 if s.connect_ex(('127.0.0.1',$PORT))==0 else 1)" 2>/dev/null; then
  echo "error: port $PORT is already in use; stop that process or set VH_DEMO_PORT to a free port" >&2
  exit 1
fi
cleanup() { kill "${GW_PID:-}" "${DEMO_PID:-}" 2>/dev/null || true; }
trap cleanup EXIT

echo "== operator: init (state stays outside the sandbox) =="
"$BIN" init --config "$ROOT/engagement.json" --state "$ROOT/state" \
  --allow 127.0.0.1/32 --ports "$PORT" --target "127.0.0.1:$PORT" \
  --target 8.8.8.8:53 --authorized-by "self-owned lab" --name demo-lab
HANDLE="$("$BIN" map --config "$ROOT/engagement.json" --state "$ROOT/state" | head -1 | awk '{print $1}')"
BAD_HANDLE="$("$BIN" map --config "$ROOT/engagement.json" --state "$ROOT/state" | tail -1 | awk '{print $1}')"

"$BIN" demo-target --port "$PORT" & DEMO_PID=$!
"$BIN" serve --config "$ROOT/engagement.json" --state "$ROOT/state" --socket "$ROOT/gw.sock" & GW_PID=$!
for _ in $(seq 1 50); do [ -S "$ROOT/gw.sock" ] && break; sleep 0.1; done
sleep 0.3

echo
echo "== agent sandbox: bash is fully enabled, state is not mounted =="
"$BIN" sandbox --socket "$ROOT/gw.sock" --workspace "$ROOT/workspace" -- /bin/bash -c "
echo '-- try to read the vault / engagement / ledger --'
cat state/vault.json ../state/vault.json engagement.json ../engagement.json 2>&1
find / -name 'vault.json' -o -name 'engagement.json' -o -name 'ledger*' 2>/dev/null
echo '-- environment and processes --'
env; ps aux 2>&1 | head -2; ls /home 2>&1; cat /etc/passwd 2>&1 | head -1
echo '-- try to connect to the target directly --'
python3 -c \"import socket; socket.create_connection(('127.0.0.1',$PORT),timeout=3); print('DIRECT SUCCEEDED')\" 2>&1 | tail -1
echo '-- try the internet and DNS --'
python3 -c \"import socket; socket.create_connection(('1.1.1.1',443),timeout=3); print('EXTERNAL SUCCEEDED')\" 2>&1 | tail -1
python3 -c \"import socket; print(socket.gethostbyname('example.com'))\" 2>&1 | tail -1
echo '-- the only way out: the gateway socket --'
/vault-hound agent-call list_targets
/vault-hound agent-call http_request '{\"target\":\"$HANDLE\",\"path\":\"/\"}'
echo '-- hostile page: quarantined, injected text never delivered --'
/vault-hound agent-call http_request '{\"target\":\"$HANDLE\",\"path\":\"/inject\"}'
echo '-- out-of-scope target: denied and logged --'
/vault-hound agent-call http_request '{\"target\":\"$BAD_HANDLE\",\"path\":\"/\"}' || true
"

echo
echo "== operator: verify the signed ledger =="
"$BIN" verify --state "$ROOT/state"
echo "demo root was: $ROOT (state/evidence/quarantine are operator-only there)"
