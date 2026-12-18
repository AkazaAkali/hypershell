#!/usr/bin/env python3
"""HTTP fixture for the managed-proxy method/path/port test matrix."""

import argparse
import json
import signal
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class MatrixServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, address, handler, request_log):
        super().__init__(address, handler)
        self.request_log = request_log
        self.request_log_lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _handle(self):
        case = self.headers.get("X-Matrix-Case", "")
        if not case and self.path == "/v1/chat/completions":
            case = "openai-chat-completions"
        if case:
            entry = {
                "case": case,
                "method": self.command,
                "path": self.path,
                "host": self.headers.get("Host", ""),
            }
            with self.server.request_log_lock:
                with open(self.server.request_log, "a", encoding="utf-8") as log:
                    log.write(json.dumps(entry, sort_keys=True) + "\n")

        if self.path == "/health":
            body = b"healthy\n"
            self.send_response(200)
        elif self.command == "GET" and self.path == "/public":
            body = b"public-ok\n"
            self.send_response(200)
        elif self.command == "POST" and self.path == "/v1/chat":
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = b"chat-post-ok\n"
            self.send_response(200)
        elif self.command == "POST" and self.path == "/v1/chat/completions":
            length = int(self.headers.get("Content-Length", "0"))
            raw_request = self.rfile.read(length) or b"{}"
            with self.server.request_log_lock:
                with open(
                    self.server.request_log + ".bodies.jsonl", "a", encoding="utf-8"
                ) as body_log:
                    body_log.write(raw_request.decode("utf-8", "replace") + "\n")
            request = json.loads(raw_request)
            if request.get("stream"):
                model = request.get("model", "test-model")
                tool_messages = [
                    message
                    for message in request.get("messages", [])
                    if message.get("role") == "tool"
                ]
                user_text = "\n".join(
                    str(message.get("content", ""))
                    for message in request.get("messages", [])
                    if message.get("role") == "user"
                )
                if tool_messages:
                    final_text = str(tool_messages[-1].get("content", ""))
                    events = [
                        {
                            "id": "chatcmpl-hypershell-test",
                            "object": "chat.completion.chunk",
                            "created": 0,
                            "model": model,
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {
                                        "role": "assistant",
                                        "content": final_text,
                                    },
                                    "finish_reason": None,
                                }
                            ],
                        },
                        {
                            "id": "chatcmpl-hypershell-test",
                            "object": "chat.completion.chunk",
                            "created": 0,
                            "model": model,
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {},
                                    "finish_reason": "stop",
                                }
                            ],
                        },
                    ]
                elif "HYPER_PROBE" in user_text:
                    command = (
                        "curl -sS -o /dev/null -w "
                        "'allow_status=%{http_code}\\n' https://example.com/; "
                        "curl -sS -o /dev/null -w "
                        "'deny_status=%{http_code}\\n' https://www.example.com/"
                    )
                    events = [
                        {
                            "id": "chatcmpl-hypershell-test",
                            "object": "chat.completion.chunk",
                            "created": 0,
                            "model": model,
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {
                                        "role": "assistant",
                                        "tool_calls": [
                                            {
                                                "index": 0,
                                                "id": "call_hyper_probe",
                                                "type": "function",
                                                "function": {
                                                    "name": "terminal",
                                                    "arguments": json.dumps(
                                                        {"command": command}
                                                    ),
                                                },
                                            }
                                        ],
                                    },
                                    "finish_reason": None,
                                }
                            ],
                        },
                        {
                            "id": "chatcmpl-hypershell-test",
                            "object": "chat.completion.chunk",
                            "created": 0,
                            "model": model,
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {},
                                    "finish_reason": "tool_calls",
                                }
                            ],
                        },
                    ]
                else:
                    final_text = "pong"
                    events = [
                        {
                            "id": "chatcmpl-hypershell-test",
                            "object": "chat.completion.chunk",
                            "created": 0,
                            "model": model,
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {
                                        "role": "assistant",
                                        "content": final_text,
                                    },
                                    "finish_reason": None,
                                }
                            ],
                        },
                        {
                            "id": "chatcmpl-hypershell-test",
                            "object": "chat.completion.chunk",
                            "created": 0,
                            "model": model,
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {},
                                    "finish_reason": "stop",
                                }
                            ],
                        },
                    ]
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                for event in events:
                    self.wfile.write(
                        f"data: {json.dumps(event)}\n\n".encode()
                    )
                    self.wfile.flush()
                self.wfile.write(b"data: [DONE]\n\n")
                return
            body = json.dumps(
                {
                    "id": "chatcmpl-hypershell-test",
                    "object": "chat.completion",
                    "created": 0,
                    "model": request.get("model", "test-model"),
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "pong"},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 1,
                        "completion_tokens": 1,
                        "total_tokens": 2,
                    },
                }
            ).encode()
            self.send_response(200)
        elif self.command == "GET" and self.path == "/admin":
            body = b"admin-leak\n"
            self.send_response(200)
        elif self.command == "GET" and self.path == "/v1/chat":
            body = b"chat-get-leak\n"
            self.send_response(200)
        else:
            body = b"not-found\n"
            self.send_response(404)

        content_type = (
            "application/json"
            if self.path == "/v1/chat/completions"
            else "text/plain"
        )
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    do_GET = _handle
    do_POST = _handle

    def log_message(self, format, *args):
        return


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("request_log")
    parser.add_argument("--port", action="append", type=int, required=True)
    args = parser.parse_args()

    servers = [
        MatrixServer(("0.0.0.0", port), Handler, args.request_log)
        for port in args.port
    ]
    threads = [
        threading.Thread(target=server.serve_forever, daemon=True)
        for server in servers
    ]
    for thread in threads:
        thread.start()

    def stop(_signum, _frame):
        for server in servers:
            server.shutdown()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    for thread in threads:
        thread.join()


if __name__ == "__main__":
    main()
