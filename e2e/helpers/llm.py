"""Controllable local OpenAI-compatible mock HTTP server for AI Investigator tests."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Literal

LLMMode = Literal["ok", "error_503", "timeout", "malformed"]


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class LocalOpenAIMockServer:
    """Thread-safe stdlib HTTP server serving `POST /v1/chat/completions`."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        default_response_text: str = (
            "Policy block/hold explanation: action violates configured agent least-privilege "
            "or contains external sensitive communication risk. Policy decision preserved."
        ),
        timeout_delay_seconds: float = 6.0,
    ) -> None:
        self.host = host
        self._requested_port = port
        self._bound_port: int | None = port if port > 0 else None
        self._lock = threading.Lock()
        self._mode: LLMMode = "ok"
        self._response_text = default_response_text
        self._timeout_delay = timeout_delay_seconds
        self.requests: list[dict[str, Any]] = []
        self._server: _ReusableThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._bound_port is None:
            raise RuntimeError("LocalOpenAIMockServer has not been started yet")
        return self._bound_port

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}/v1"

    @property
    def completions_url(self) -> str:
        return f"http://{self.host}:{self.port}/v1/chat/completions"

    @property
    def mode(self) -> LLMMode:
        with self._lock:
            return self._mode

    def set_mode(
        self,
        mode: LLMMode,
        *,
        response_text: str | None = None,
        timeout_delay_seconds: float | None = None,
    ) -> None:
        if mode not in {"ok", "error_503", "timeout", "malformed"}:
            raise ValueError(f"Unsupported mock LLM mode: {mode!r}")
        with self._lock:
            self._mode = mode
            if response_text is not None:
                self._response_text = response_text
            if timeout_delay_seconds is not None:
                self._timeout_delay = timeout_delay_seconds

    def clear_requests(self) -> None:
        with self._lock:
            self.requests.clear()

    def _snapshot_state(self) -> tuple[LLMMode, str, float]:
        with self._lock:
            return self._mode, self._response_text, self._timeout_delay

    def _record_request(self, path: str, headers: dict[str, str], body: Any, mode: LLMMode) -> None:
        with self._lock:
            self.requests.append(
                {
                    "path": path,
                    "headers": headers,
                    "body": body,
                    "mode": mode,
                    "timestamp": time.time(),
                }
            )

    def start(self) -> LocalOpenAIMockServer:
        if self._server is not None:
            return self
        parent = self
        listen_port = self._bound_port if self._bound_port is not None else self._requested_port

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _read_json(self) -> Any:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                if not raw:
                    return {}
                try:
                    return json.loads(raw.decode("utf-8"))
                except Exception:
                    return {"_raw": raw.decode("utf-8", errors="replace")}

            def do_GET(self) -> None:  # noqa: N802
                if self.path in {"/health", "/v1/models"}:
                    payload = (
                        {"status": "ok"}
                        if self.path == "/health"
                        else {"object": "list", "data": [{"id": "mock-investigator", "object": "model"}]}
                    )
                    encoded = json.dumps(payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(encoded)))
                    self.end_headers()
                    self.wfile.write(encoded)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                if self.path.rstrip("/") != "/v1/chat/completions":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                body = self._read_json()
                mode, response_text, timeout_delay = parent._snapshot_state()
                parent._record_request(
                    self.path,
                    {k.lower(): v for k, v in self.headers.items()},
                    body,
                    mode,
                )

                if mode == "error_503":
                    err = json.dumps({"error": {"message": "Mock LLM service unavailable"}}).encode("utf-8")
                    self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    return

                if mode == "malformed":
                    garbage = b"<html><body>502 Bad Gateway (malformed mock)</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(garbage)))
                    self.end_headers()
                    self.wfile.write(garbage)
                    return

                if mode == "timeout":
                    time.sleep(timeout_delay)
                    # If the client is still waiting after delay, return 504.
                    err = json.dumps({"error": {"message": "Mock LLM timed out"}}).encode("utf-8")
                    try:
                        self.send_response(504)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(err)))
                        self.end_headers()
                        self.wfile.write(err)
                    except OSError:
                        pass
                    return

                payload = {
                    "id": f"chatcmpl-mock-{len(parent.requests)}",
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": body.get("model", "mock-investigator") if isinstance(body, dict) else "mock-investigator",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": response_text},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 32, "completion_tokens": 24, "total_tokens": 56},
                }
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

        self._server = _ReusableThreadingHTTPServer((self.host, listen_port), _Handler)
        self._bound_port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name=f"LocalOpenAIMockServer-{self._bound_port}",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> LocalOpenAIMockServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()
