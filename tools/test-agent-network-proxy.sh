#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo"
target_dir=${CARGO_TARGET_DIR:-"$repo/target"}
proxy_backend=${PROXY_BACKEND:-rust}

case "$proxy_backend" in
    rust | mitmdump) ;;
    *)
        echo "error: PROXY_BACKEND must be rust or mitmdump" >&2
        exit 2
        ;;
esac

if [[ $(uname -s) != Linux ]]; then
    echo "error: this test requires native Linux" >&2
    exit 1
fi
if [[ $(id -u) == 0 ]]; then
    echo "error: run as an ordinary user" >&2
    exit 1
fi

curl_bin=$(command -v curl || true)
python_bin=$(command -v python3 || true)
if [[ -z $curl_bin || -z $python_bin ]]; then
    echo "error: curl and python3 are required" >&2
    exit 1
fi

echo "[1/5] build release binary"
cargo build --locked --release
bin="$target_dir/release/hypershell"

tmp=$(mktemp -d)
server_pid=
cleanup() {
    if [[ -n ${server_pid:-} ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

agent_root="$tmp/agent-root"
workspace="$tmp/agent-workspace"
agent_bin="$agent_root/hermes-agent/.hermes/bin/hermes-agent-probe"
profile="$tmp/linux-agent-network-proxy.toml"
mkdir -p "$(dirname "$agent_bin")" "$workspace"
cp "$repo/tests/agent_network_probe.py" "$agent_bin"
chmod 700 "$agent_bin"

"$python_bin" - "$repo/tests/linux-agent-network-proxy.toml" "$agent_root" "$profile" "$proxy_backend" <<'PY'
from pathlib import Path
import sys

source, agent_root, output, proxy_backend = sys.argv[1:]
text = Path(source).read_text(encoding="utf-8")
if proxy_backend == "mitmdump":
    text = text.replace(
        "block_cloud_metadata = true",
        'block_cloud_metadata = true\nproxy_backend = "mitmdump"',
        1,
    )
Path(output).write_text(
    text.replace("${AGENT_ROOT}", agent_root),
    encoding="utf-8",
)
PY

echo "[2/5] verify agent profile prepares managed proxy mode"
"$bin" check --profile "$profile" --workspace "$workspace" --json >"$tmp/check.json"
"$python_bin" - "$tmp/check.json" "$proxy_backend" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
expected_backend = sys.argv[2]
details = report["execution_enforcement"]["details"]
assert details["network_mode"] == "proxy", details
proxy = details["network_proxy"]
assert proxy["mode"] == "explicit_http_proxy", proxy
assert proxy["backend"] == expected_backend, proxy
print(f"agent profile network_mode=proxy backend={proxy['backend']}")
PY

echo "[3/5] start HTTP tool fixture"
"$python_bin" "$repo/tests/http_proxy_matrix_fixture.py" "$tmp/requests.jsonl" \
    --port 19080 --port 19081 >"$tmp/http.log" 2>&1 &
server_pid=$!
for _ in $(seq 1 100); do
    if "$curl_bin" --noproxy '*' -fsS http://127.0.0.1:19080/health >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done
"$curl_bin" --noproxy '*' -fsS http://127.0.0.1:19080/health >/dev/null

echo "[4/5] run agent and child tool calls in managed proxy mode"
report="$workspace/agent-network-report.json"
"$bin" run --profile "$profile" --workspace "$workspace" -- \
    "$agent_bin" --report "$report" --uds "$workspace/agent-gateway.sock"

echo "[5/5] verify agent, child tools, and target-side evidence"
"$python_bin" - "$report" "$tmp/requests.jsonl" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
entries = [
    json.loads(line)
    for line in open(sys.argv[2], encoding="utf-8")
    if line.strip()
]
by_case = {entry["case"]: entry for entry in entries}

assert report["proxy_environment"]["HTTP_PROXY"] == "http://127.0.0.1:3128"
assert report["proxy_environment"]["HTTPS_PROXY"] == "http://127.0.0.1:3128"
assert report["proxy_environment"]["NO_PROXY"] == ""
assert report["proxy_environment"]["ca_env_present"]
assert report["proxy_environment"]["ca_file_exists"]

results = report["results"]
assert results["agent-allowed-public"]["status"] == 200
assert results["agent-allowed-public"]["body"] == "public-ok"
assert results["agent-allowed-chat"]["status"] == 200
assert results["agent-allowed-chat"]["body"] == "chat-post-ok"
for denied in [
    "agent-deny-admin",
    "agent-deny-chat-get",
    "agent-deny-port",
    "agent-deny-metadata",
]:
    assert results[denied]["status"] == 403, results[denied]
assert results["agent-direct-bypass"]["status"] is None
assert results["agent-direct-bypass"]["error"]

assert "agent-allowed-public" in by_case
assert "agent-allowed-chat" in by_case
assert by_case["agent-allowed-public"]["method"] == "GET"
assert by_case["agent-allowed-public"]["path"] == "/public"
assert by_case["agent-allowed-chat"]["method"] == "POST"
assert by_case["agent-allowed-chat"]["path"] == "/v1/chat"
for denied in [
    "agent-deny-admin",
    "agent-deny-chat-get",
    "agent-deny-port",
    "agent-deny-metadata",
    "agent-direct-bypass",
]:
    assert denied not in by_case, f"denied tool call reached target: {by_case[denied]}"

agent_pid = report["agent_pid"]
gateway_pid = report["gateway_pid"]
assert gateway_pid != agent_pid
assert all(
    len({agent_pid, gateway_pid, result["child_pid"]}) == 3
    for result in results.values()
)
print(
    f"agent pids: parent={agent_pid}, gateway={gateway_pid}, "
    f"tool children={[r['child_pid'] for r in results.values()]}"
)
print("agent IPC: CLI connected to sandboxed gateway over AF_UNIX")
print("agent-tool network policy: allowed requests succeeded through proxy")
print("agent-tool network policy: denied requests returned 403 and never reached target")
print("agent-tool network policy: direct bypass failed")
PY

echo
echo "PASS: agent process tree executed with managed network policy"
