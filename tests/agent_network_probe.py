#!/usr/bin/python3
"""Agent-shaped network probe with tool execution in child processes."""

import argparse
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request


def invoke(mode, method, url, case):
    headers = {"X-Matrix-Case": case}
    request = urllib.request.Request(
        url,
        headers=headers,
        method=method,
        data=b"agent-tool\n" if method == "POST" else None,
    )
    opener = urllib.request.build_opener()
    if mode == "direct":
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=3) as response:
            return {
                "status": response.status,
                "body": response.read().decode("utf-8", "replace").strip(),
                "error": None,
            }
    except urllib.error.HTTPError as error:
        return {
            "status": error.code,
            "body": error.read().decode("utf-8", "replace").strip(),
            "error": None,
        }
    except Exception as error:  # The direct bypass should fail in the private netns.
        return {
            "status": None,
            "body": "",
            "error": f"{type(error).__name__}: {error}",
        }


def tool_main(args):
    result = invoke(args.mode, args.method, args.url, args.case)
    result["pid"] = os.getpid()
    print(json.dumps(result, sort_keys=True))
    return 0


def gateway_main(args):
    if not args.socket:
        raise SystemExit("--gateway requires --socket")
    try:
        os.unlink(args.socket)
    except FileNotFoundError:
        pass

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(args.socket)
    server.listen(1)
    try:
        connection, _ = server.accept()
        with connection, connection.makefile("rwb") as stream:
            for line in stream:
                request = json.loads(line)
                result = run_tool(
                    request["case"],
                    request["mode"],
                    request["method"],
                    request["url"],
                )
                stream.write(json.dumps(result, sort_keys=True).encode() + b"\n")
                stream.flush()
    finally:
        server.close()
        try:
            os.unlink(args.socket)
        except FileNotFoundError:
            pass
    return 0


def run_tool(name, mode, method, url):
    completed = subprocess.run(
        [
            sys.executable,
            __file__,
            "--tool",
            "--mode",
            mode,
            "--method",
            method,
            "--url",
            url,
            "--case",
            name,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    result = json.loads(completed.stdout)
    result["case"] = name
    result["mode"] = mode
    result["method"] = method
    result["url"] = url
    result["child_pid"] = result.pop("pid")
    return result


def gateway_request(stream, name, mode, method, url):
    request = {
        "case": name,
        "mode": mode,
        "method": method,
        "url": url,
    }
    stream.write(json.dumps(request, sort_keys=True).encode() + b"\n")
    stream.flush()
    return json.loads(stream.readline())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", action="store_true")
    parser.add_argument("--gateway", action="store_true")
    parser.add_argument("--mode", choices=["proxy", "direct"], default="proxy")
    parser.add_argument("--method", default="GET")
    parser.add_argument("--url")
    parser.add_argument("--case")
    parser.add_argument("--socket")
    parser.add_argument("--uds")
    parser.add_argument("--report")
    args = parser.parse_args()
    if args.tool:
        return tool_main(args)
    if args.gateway:
        return gateway_main(args)
    if not args.report:
        parser.error("--report is required")
    if not args.uds:
        parser.error("--uds is required")

    gateway = subprocess.Popen(
        [sys.executable, __file__, "--gateway", "--socket", args.uds]
    )
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    deadline = time.monotonic() + 5
    while True:
        try:
            client.connect(args.uds)
            break
        except (FileNotFoundError, ConnectionRefusedError):
            if time.monotonic() >= deadline:
                gateway.kill()
                gateway.wait()
                raise
            time.sleep(0.02)

    requests = [
        ("agent-allowed-public", "proxy", "GET", "http://127.0.0.1:19080/public"),
        ("agent-allowed-chat", "proxy", "POST", "http://127.0.0.1:19080/v1/chat"),
        ("agent-deny-admin", "proxy", "GET", "http://127.0.0.1:19080/admin"),
        ("agent-deny-chat-get", "proxy", "GET", "http://127.0.0.1:19080/v1/chat"),
        ("agent-deny-port", "proxy", "GET", "http://127.0.0.1:19081/public"),
        (
            "agent-deny-metadata",
            "proxy",
            "GET",
            "http://169.254.169.254/latest/meta-data/",
        ),
        ("agent-direct-bypass", "direct", "GET", "http://127.0.0.1:19080/public"),
    ]
    with client, client.makefile("rwb") as stream:
        cases = [gateway_request(stream, *request) for request in requests]
    gateway_returncode = gateway.wait(timeout=5)
    assert gateway_returncode == 0, gateway_returncode

    by_case = {case["case"]: case for case in cases}
    ca_keys = [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "NODE_EXTRA_CA_CERTS",
    ]
    report = {
        "agent_pid": os.getpid(),
        "gateway_pid": gateway.pid,
        "proxy_environment": {
            "HTTP_PROXY": os.environ.get("HTTP_PROXY"),
            "HTTPS_PROXY": os.environ.get("HTTPS_PROXY"),
            "NO_PROXY": os.environ.get("NO_PROXY"),
            "ca_env_present": all(bool(os.environ.get(key)) for key in ca_keys),
            "ca_file_exists": os.path.isfile(os.environ.get("SSL_CERT_FILE", "")),
        },
        "results": by_case,
    }
    with open(args.report, "w", encoding="utf-8") as output:
        json.dump(report, output, indent=2, sort_keys=True)
        output.write("\n")

    assert report["proxy_environment"]["HTTP_PROXY"] == "http://127.0.0.1:3128"
    assert report["proxy_environment"]["HTTPS_PROXY"] == "http://127.0.0.1:3128"
    assert report["proxy_environment"]["NO_PROXY"] == ""
    assert report["proxy_environment"]["ca_env_present"]
    assert report["proxy_environment"]["ca_file_exists"]
    assert cases[0]["status"] == 200 and cases[0]["body"] == "public-ok"
    assert cases[1]["status"] == 200 and cases[1]["body"] == "chat-post-ok"
    assert all(case["status"] == 403 for case in cases[2:6])
    assert cases[6]["status"] is None and cases[6]["error"]
    assert all(
        len({report["agent_pid"], report["gateway_pid"], case["child_pid"]}) == 3
        for case in cases
    )
    print("agent-network-probe: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
