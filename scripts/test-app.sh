#!/bin/bash
# Runs the debug app on a throwaway vault and checks what agents can and can't do. Needs a network connection.
set -uo pipefail
cd "$(dirname "$0")/.."
scripts/build-app.sh debug >/dev/null || exit 1
export AKV_HOME="$(mktemp -d /tmp/akv.XXXXXX)"
mkdir "$AKV_HOME/iCloud"
app="$PWD/dist/debug/Agent Key Vault.app/Contents/MacOS"
akv="$app/akv"
secret=sk-test-1234567890
AKV_TEST_REMEMBER=1 AKV_TEST_HIDE_APPROVALS=1 AKV_TEST_PASSWORD="only for tests 123" "$app/AgentKeyVault" >"$AKV_HOME/log" 2>&1 &
pid=$!
forget() {
  local id="$(plutil -extract id raw "$AKV_HOME/vault.akv")"
  security delete-generic-password -s com.dphidalgo.AgentKeyVault -a "$id" >/dev/null 2>&1
}
trap 'kill $pid 2>/dev/null; wait $pid 2>/dev/null; forget; rm -rf "$AKV_HOME"' EXIT
restart() {
  kill $pid; wait $pid 2>/dev/null
  "$app/AgentKeyVault" >>"$AKV_HOME/log" 2>&1 &
  pid=$!
  for _ in $(seq 100); do [[ "$("$akv" list 2>&1)" == *"isn't running"* ]] || break; sleep 0.1; done
}
for _ in $(seq 100); do "$akv" list 2>/dev/null | grep -q Instagram && break; sleep 0.1; done

# Nobody answers this one. It runs alongside the other checks because it takes 50 seconds.
(
  start=$SECONDS
  "$akv" run -e Instagram -- true
  echo "took $((SECONDS - start))"
) >"$AKV_HOME/waiting" 2>&1 &
waiting=$!

failures=0
check() { # NAME EXPECTED ACTUAL
  if [[ "$3" == *"$2"* ]]; then echo "ok    $1"; else echo "FAIL  $1: expected '$2', got '$3'"; failures=$((failures + 1)); fi
}
absent() { # NAME FORBIDDEN ACTUAL
  if [[ "$3" != *"$2"* ]]; then echo "ok    $1"; else echo "FAIL  $1"; failures=$((failures + 1)); fi
}

list="$("$akv" list 2>&1)"
check "list shows entries" "Echo" "$list"
absent "list hides values" "$secret" "$list"
absent "list hides Never entries" "Bank" "$list"
check "run sets variables" "length 18" "$("$akv" run -e Echo -- sh -c 'echo length ${#API_KEY}' 2>&1)"
check "run hides printed values" "[API_KEY hidden]" "$("$akv" run -e Echo -- printenv API_KEY 2>&1)"
check "run hides values on stderr" "[API_KEY hidden]" "$("$akv" run -e Echo -- sh -c 'echo $API_KEY >&2' 2>&1)"
check "run shows plain fields" "acct_42" "$("$akv" run -e Echo -- printenv ACCOUNT_ID 2>&1)"
"$akv" run -e Echo -- sh -c 'exit 7'; check "run passes the exit code" 7 $?
check "run passes input" "hello" "$(echo hello | "$akv" run -e Echo -- cat 2>&1)"
file="$("$akv" run -e Echo --file API_KEY -- sh -c 'stat -f %Lp "$API_KEY"; wc -c <"$API_KEY"; echo "$API_KEY"' 2>&1)"
check "file is private" "600" "$file"
check "file holds the value" "18" "$file"
[ ! -e "$(tail -1 <<<"$file")" ]; check "file is deleted" 0 $?
"$akv" run -e Echo -- sleep 30 & job=$!; sleep 0.7; kill $job; wait $job 2>/dev/null; check "run stops its command" 143 $?
check "Never entries are refused" "no entry named" "$("$akv" run -e Bank -- true 2>&1)"

http="$("$akv" http Echo GET 'https://postman-echo.com/get?k={{API_KEY}}' -H 'X-Test: Bearer {{API_KEY}}' 2>&1)"
check "http sends and hides the value" 'Bearer [API_KEY hidden]' "$http"
absent "http answer has no value" "$secret" "$http"
check "http refuses other hosts" "can only be sent to" "$("$akv" http Echo GET 'https://example.com/?k={{API_KEY}}' 2>&1)"
redirect="$("$akv" http Echo GET 'https://postman-echo.com/redirect-to?url=https%3A%2F%2Fexample.com' -i 2>&1)"
check "http doesn't follow redirects" "HTTP 302" "$redirect"
check "http reports failures" "answered 404" "$("$akv" http Echo GET 'https://postman-echo.com/status/404' 2>&1)"

mcp="$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_entries","arguments":{}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"http_request","arguments":{"entry":"Echo","method":"GET","url":"https://postman-echo.com/get?k={{API_KEY}}"}}}' | "$akv" mcp)"
check "mcp lists entries" "Instagram" "$mcp"
check "mcp makes requests" "[API_KEY hidden]" "$mcp"
absent "mcp has no value" "$secret" "$mcp"

forged="$(python3 - "$AKV_HOME/agent.sock" <<'P'
import json, socket, struct, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
body = json.dumps({"operation": "run", "entries": ["Echo"], "command": ["x"]}).encode()
try: s.sendall(struct.pack(">I", len(body)) + body)
except OSError: pass
print(s.recv(4096))
P
)"
check "other programs can't connect" "Only the akv tool" "$forged"
absent "other programs get no value" "$secret" "$forged"
cp "$akv" "$AKV_HOME/akv-changed"; codesign --force --sign - --identifier com.dphidalgo.AgentKeyVault.akv "$AKV_HOME/akv-changed" 2>/dev/null
check "a re-signed akv can't connect" "Only the akv tool" "$("$AKV_HOME/akv-changed" list 2>&1)"

check "vault file is private" "600" "$(stat -f %Lp "$AKV_HOME/vault.akv")"
check "backup is the same encrypted file" "same" "$(cmp "$AKV_HOME/vault.akv" "$AKV_HOME/iCloud/Agent Key Vault/"*.akv && echo same)"
absent "nothing on disk has a value" "akv" "$(grep -rl -e "$secret" -e postman-echo "$AKV_HOME" 2>/dev/null)"

wait $waiting
check "an unanswered question is refused" "didn't approve" "$(cat "$AKV_HOME/waiting")"
check "…after about 50 seconds" "took 5" "$(cat "$AKV_HOME/waiting")"
restart
check "unlocks by itself when asked to" "Instagram" "$("$akv" list 2>&1)"
forget; restart
check "stays locked otherwise" "is locked" "$("$akv" list 2>&1)"
check "a locked vault gives nothing" "is locked" "$("$akv" run -e Echo -- printenv API_KEY 2>&1)"
[ $failures -eq 0 ] && echo "All good." || { echo "$failures failed."; exit 1; }
