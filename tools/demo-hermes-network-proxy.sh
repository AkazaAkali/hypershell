#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo"
target_dir=${CARGO_TARGET_DIR:-"$repo/target"}

if [[ $(uname -s) != Linux ]]; then
    echo "error: this demo requires native Linux" >&2
    exit 1
fi
if [[ $(id -u) == 0 ]]; then
    echo "error: run as an ordinary user" >&2
    exit 1
fi

hermes_bin=${HERMES_BIN:-$(command -v hermes || true)}
if [[ -z $hermes_bin || ! -x $hermes_bin ]]; then
    echo "error: set HERMES_BIN to an installed Hermes CLI" >&2
    exit 1
fi
python_bin=$(command -v python3 || true)
curl_bin=$(command -v curl || true)
if [[ -z $python_bin || -z $curl_bin ]]; then
    echo "error: curl and python3 are required" >&2
    exit 1
fi

echo "[1/4] build Hypershell release binary"
cargo build --locked --release
hypershell_bin="$target_dir/release/hypershell"

tmp=$(mktemp -d)
fixture_pid=
cleanup() {
    if [[ -n ${fixture_pid:-} ]]; then
        kill "$fixture_pid" 2>/dev/null || true
        wait "$fixture_pid" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

agent_root=$(cd "$(dirname "$hermes_bin")/.." && pwd)
workspace="$tmp/workspace"
profile="$tmp/hermes-network-demo.toml"
mkdir -p "$workspace"

echo "[2/4] render allow-example/deny-www profile"
"$python_bin" - \
    "$repo/tests/linux-agent-network-proxy.toml" \
    "$agent_root" \
    "$profile" <<'PY'
from pathlib import Path
import sys

source, agent_root, output = sys.argv[1:]
text = Path(source).read_text(encoding="utf-8")
text = text.replace(
    'PATH = "${AGENT_ROOT}/hermes-agent/.hermes/bin:/usr/local/bin:/usr/bin:/bin"',
    'PATH = "${AGENT_ROOT}/bin:/usr/local/bin:/usr/bin:/bin"',
)
text = text.replace(
    'HOME = "${AGENT_ROOT}"',
    'HOME = "${AGENT_ROOT}"\n'
    'OPENAI_API_KEY = "hypershell-test-key"\n'
    'OPENAI_BASE_URL = "http://127.0.0.1:19080/v1"',
)
text = text.replace(
    "[network.tls]",
    '''[[network.egress.allow]]
id = "example-https"
hosts = ["example.com"]
cidrs = []
ports = [443]
protocols = ["tcp"]
inspection = "l7"
enforcement = "host"

[network.tls]''',
)
Path(output).write_text(
    text.replace("${AGENT_ROOT}", agent_root),
    encoding="utf-8",
)
PY

echo "[3/4] start local OpenAI-compatible model fixture"
"$python_bin" "$repo/tests/http_proxy_matrix_fixture.py" "$tmp/requests.jsonl" \
    --port 19080 --port 19081 >"$tmp/http.log" 2>&1 &
fixture_pid=$!
for _ in $(seq 1 100); do
    if "$curl_bin" --noproxy '*' -fsS http://127.0.0.1:19080/health >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done
"$curl_bin" --noproxy '*' -fsS http://127.0.0.1:19080/health >/dev/null

echo "[4/4] run real Hermes terminal tool probe"
output=$(
    "$hypershell_bin" run \
        --profile "$profile" \
        --workspace "$workspace" \
        -- \
        "$hermes_bin" \
        --provider openai-api \
        -m gpt-4o-mini \
        --ignore-user-config \
        --ignore-rules \
        --safe-mode \
        -z "HYPER_PROBE: execute the required network probe"
)

printf '%s\n' "$output"
[[ $output == *"allow_status=200"* ]] || {
    echo "error: allowlisted example.com did not return 200" >&2
    exit 1
}
[[ $output == *"deny_status=403"* ]] || {
    echo "error: unlisted www.example.com did not return proxy 403" >&2
    exit 1
}

"$python_bin" - "$tmp/requests.jsonl.bodies.jsonl" <<'PY'
import json
import sys

bodies = [
    json.loads(line)
    for line in open(sys.argv[1], encoding="utf-8")
    if line.strip()
]
assert len(bodies) == 2, len(bodies)
first = bodies[0]
assert any(
    tool.get("function", {}).get("name") == "terminal"
    for tool in first.get("tools", [])
)
assistant = next(
    message
    for message in bodies[1]["messages"]
    if message.get("role") == "assistant" and message.get("tool_calls")
)
call = assistant["tool_calls"][0]
assert call["function"]["name"] == "terminal", call
print("Hermes executed the terminal tool through the managed proxy")
PY

echo "PASS: example.com allowed (200), www.example.com denied (403)"
