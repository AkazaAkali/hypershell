#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo"
target_dir=${CARGO_TARGET_DIR:-"$repo/target"}

if [[ $(uname -s) != Linux ]]; then
    echo "error: this test requires native Linux" >&2
    exit 1
fi
if [[ $(id -u) == 0 ]]; then
    echo "error: run as an ordinary user; the test profile uses mode=unprivileged" >&2
    exit 1
fi

case $(uname -m) in
    aarch64 | x86_64) ;;
    *)
        echo "error: supported test architectures are aarch64 and x86_64" >&2
        exit 1
        ;;
esac

curl_bin=$(command -v curl || true)
python_bin=$(command -v python3 || true)
if [[ -z $curl_bin || -z $python_bin ]]; then
    echo "error: curl and python3 are required" >&2
    exit 1
fi

echo "[1/7] build release binary"
cargo build --locked --release
bin="$target_dir/release/hypershell"

echo "[2/7] gateway tests"
cargo test -p hypershell-gateway --lib

echo "[3/7] Hypershell network adapter tests"
cargo test -p hypershell-gateway adapter

echo "[4/7] Linux backend tests"
cargo test -p hypershell-backend-linux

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

"$python_bin" "$repo/tests/http_proxy_matrix_fixture.py" "$tmp/requests.jsonl" \
    --port 19080 --port 19081 >"$tmp/http.log" 2>&1 &
server_pid=$!

for _ in $(seq 1 100); do
    if "$curl_bin" --noproxy '*' -fsS http://127.0.0.1:19080/health >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done
if ! "$curl_bin" --noproxy '*' -fsS http://127.0.0.1:19080/health >/dev/null; then
    echo "error: local HTTP fixture did not start" >&2
    ps -o pid,stat,args -p "$server_pid" >&2 || true
    cat "$tmp/http.log" >&2
    ss -ltn 2>/dev/null >&2 || true
    exit 1
fi

profile_rust="$repo/tests/linux-network-proxy-local.toml"
profile_mitmdump="$tmp/linux-network-proxy-local-mitmdump.toml"
"$python_bin" - "$profile_rust" "$profile_mitmdump" <<'PY'
from pathlib import Path
import sys

source, output = sys.argv[1:]
text = Path(source).read_text(encoding="utf-8")
needle = "block_cloud_metadata = true"
assert needle in text
Path(output).write_text(
    text.replace(
        needle,
        needle + '\nproxy_backend = "mitmdump"',
        1,
    ),
    encoding="utf-8",
)
PY

resolve_mitmdump() {
    if [[ -n ${HYPERSHELL_MITMDPUMP_BIN:-} && -x ${HYPERSHELL_MITMDPUMP_BIN:-} ]]; then
        printf '%s\n' "$HYPERSHELL_MITMDPUMP_BIN"
        return 0
    fi
    local candidate
    candidate=$(command -v mitmdump 2>/dev/null || true)
    if [[ -n $candidate && -x $candidate ]]; then
        printf '%s\n' "$candidate"
        return 0
    fi
    return 1
}

run_backend() {
    local backend=$1
    local profile=$2
    local work="$tmp/work-$backend"
    local matrix_output="$work/matrix-output"
    local check="$tmp/check-$backend.json"
    rm -rf "$work"
    mkdir -p "$work" "$matrix_output"
    : >"$tmp/requests.jsonl"

    echo "[$backend] policy compilation and proxy mode"
    "$bin" check --profile "$profile" --workspace "$work" --json >"$check"
    "$python_bin" - "$check" "$backend" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
expected_backend = sys.argv[2]
details = report["execution_enforcement"]["details"]
assert details["network_mode"] == "proxy", details
proxy = details["network_proxy"]
assert proxy["mode"] == "explicit_http_proxy", proxy
assert proxy["backend"] == expected_backend, proxy
assert proxy["policy_configured"] is True, proxy
print(f"network_mode=proxy backend={proxy['backend']}")
PY

    matrix_case() {
        local name=$1 method=$2 url=$3 expected_status=$4 expected_body=${5:-}
        local headers="$matrix_output/$name.headers"
        local body="$matrix_output/$name.body"
        local error_file="$tmp/$backend-$name.err"

        set +e
        "$bin" run --profile "$profile" --workspace "$work" -- \
            "$curl_bin" --noproxy "" --silent --show-error \
            --request "$method" \
            --header "X-Matrix-Case: $name" \
            --dump-header "$headers" \
            --output "$body" "$url" >/dev/null 2>"$error_file"
        local run_status=$?
        set -e

        local actual_status
        actual_status=$(awk '/^HTTP\// { status = $2 } END { print status }' \
            "$headers" 2>/dev/null || true)
        if [[ $run_status != 0 || $actual_status != "$expected_status" ]]; then
            echo "error: $backend/$name expected HTTP $expected_status, got status=${actual_status:-none} run_status=$run_status" >&2
            cat "$error_file" >&2
            return 1
        fi
        if [[ -n $expected_body && $(<"$body") != "$expected_body" ]]; then
            echo "error: $backend/$name returned unexpected body: $(<"$body")" >&2
            return 1
        fi
        echo "matrix[$backend]: $name -> HTTP $actual_status"
    }

    matrix_case get-public GET http://127.0.0.1:19080/public 200 public-ok
    matrix_case post-chat POST http://127.0.0.1:19080/v1/chat 200 chat-post-ok
    matrix_case get-admin GET http://127.0.0.1:19080/admin 403
    matrix_case get-chat GET http://127.0.0.1:19080/v1/chat 403
    matrix_case port-mismatch GET http://127.0.0.1:19081/public 403
    matrix_case ip-denied GET http://127.0.0.2:19080/public 403
    matrix_case metadata-denied GET http://169.254.169.254/latest/meta-data/ 403

    "$python_bin" - "$tmp/requests.jsonl" <<'PY'
import json
import sys

entries = [
    json.loads(line)
    for line in open(sys.argv[1], encoding="utf-8")
    if line.strip()
]
by_case = {entry["case"]: entry for entry in entries}
assert by_case["get-public"]["method"] == "GET", by_case
assert by_case["get-public"]["path"] == "/public", by_case
assert by_case["post-chat"]["method"] == "POST", by_case
assert by_case["post-chat"]["path"] == "/v1/chat", by_case
for denied in [
    "get-admin",
    "get-chat",
    "port-mismatch",
    "ip-denied",
    "metadata-denied",
]:
    assert denied not in by_case, f"denied request reached target: {by_case[denied]}"
print("target-log: allowed requests arrived; denied requests never reached target")
PY

    set +e
    "$bin" run --profile "$profile" --workspace "$work" -- \
        "$curl_bin" --noproxy '*' --silent --show-error --connect-timeout 3 \
        http://127.0.0.1:19080/ >"$tmp/$backend-bypass.out" 2>"$tmp/$backend-bypass.err"
    local bypass_status=$?
    set -e
    if [[ $bypass_status == 0 ]]; then
        echo "error: $backend direct network bypass reached host loopback" >&2
        exit 1
    fi
    echo "bypass[$backend]: direct connection completed with status $bypass_status"
}

echo "[5/7] Rust proxy matrix"
run_backend rust "$profile_rust"

# Force CONNECT even for the local HTTP fixture to exercise the opaque L4 relay.
passthrough="$tmp/passthrough.toml"
sed -e 's/"authorized_termination"/"passthrough"/' \
    -e 's/inspection = "l7"/inspection = "l4"/' \
    -e '/^rules = \[$/,/^\]$/c\rules = []' "$profile_rust" >"$passthrough"
"$bin" run --profile "$passthrough" --workspace "$tmp/work-rust" -- \
    "$curl_bin" --noproxy "" --proxytunnel -fsS --max-time 10 \
    http://127.0.0.1:19080/public | grep -Fx public-ok

mitmdump_bin=$(resolve_mitmdump || true)
if [[ -n $mitmdump_bin ]]; then
    export HYPERSHELL_MITMDPUMP_BIN="$mitmdump_bin"
    echo "[6/7] shared mitmdump backend tests"
    cargo test -p hypershell-gateway --test mitmdump_shared -- --ignored --nocapture
    echo "[7/7] mitmdump proxy matrix"
    run_backend mitmdump "$profile_mitmdump"
else
    echo "[6/7] SKIP shared mitmdump backend tests: set HYPERSHELL_MITMDPUMP_BIN to an absolute path"
    echo "[7/7] SKIP mitmdump proxy matrix: set HYPERSHELL_MITMDPUMP_BIN to an absolute path"
fi

echo
echo "PASS"
