"""A small threaded HTTP server + router used by the landing page and C2."""
from __future__ import annotations

import json
import re
import socketserver
import ssl
import threading
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable


@dataclass
class Request:
    method: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    body: bytes
    remote_ip: str
    scheme: str = "http"

    @property
    def ua(self) -> str:
        return self.headers.get("user-agent", "")

    @property
    def cookies(self) -> dict[str, str]:
        out: dict[str, str] = {}
        raw = self.headers.get("cookie", "")
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    @property
    def form(self) -> dict[str, str]:
        ctype = self.headers.get("content-type", "")
        if "application/x-www-form-urlencoded" in ctype:
            parsed = urllib.parse.parse_qs(self.body.decode("utf-8", errors="replace"), keep_blank_values=True)
            return {k: v[0] for k, v in parsed.items()}
        if "application/json" in ctype:
            try:
                data = json.loads(self.body or b"{}")
                return {k: str(v) for k, v in data.items()} if isinstance(data, dict) else {}
            except Exception:
                return {}
        return {}

    @property
    def json(self) -> dict[str, Any]:
        try:
            data = json.loads(self.body or b"{}")
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}


@dataclass
class Response:
    status: int = 200
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)

    @classmethod
    def html(cls, text: str, status: int = 200, headers: dict | None = None) -> "Response":
        return cls(status, text.encode("utf-8"), {"Content-Type": "text/html; charset=utf-8", **(headers or {})})

    @classmethod
    def text(cls, text: str, status: int = 200) -> "Response":
        return cls(status, text.encode("utf-8"), {"Content-Type": "text/plain; charset=utf-8"})

    @classmethod
    def json(cls, obj: Any, status: int = 200) -> "Response":
        return cls(status, json.dumps(obj).encode(), {"Content-Type": "application/json"})

    @classmethod
    def redirect(cls, location: str, status: int = 302) -> "Response":
        return cls(status, b"", {"Location": location})


Handler = Callable[[Request, dict[str, str]], Response]


class Router:
    def __init__(self) -> None:
        self.routes: list[tuple[str, re.Pattern[str], Handler]] = []

    def add(self, method: str, pattern: str, fn: Handler) -> None:
        self.routes.append((method.upper(), re.compile(f"^{pattern}$"), fn))

    def route(self, method: str, pattern: str):
        def deco(fn: Handler) -> Handler:
            self.add(method, pattern, fn)
            return fn
        return deco

    def dispatch(self, req: Request) -> Response:
        path_matched_methods: list[str] = []
        for method, rx, fn in self.routes:
            m = rx.match(req.path)
            if not m:
                continue
            path_matched_methods.append(method)
            # HEAD is dispatched as GET; the handler suppresses the body.
            if method == req.method or (req.method == "HEAD" and method == "GET"):
                return fn(req, m.groupdict())
        if path_matched_methods:
            resp = Response.text("method not allowed", 405)
            resp.headers["Allow"] = ", ".join(sorted(set(path_matched_methods)))
            return resp
        return Response.text("not found", 404)


MAX_BODY = 8 * 1024 * 1024


def _read_exact(rfile, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = rfile.read(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _read_chunked(rfile) -> bytes:
    body = b""
    while True:
        size_line = rfile.readline(65537)
        if not size_line:
            break
        try:
            size = int(size_line.split(b";", 1)[0].strip(), 16)
        except ValueError:
            break
        if size == 0:
            # consume trailers up to the blank line
            while True:
                line = rfile.readline(65537)
                if line in (b"\r\n", b"\n", b""):
                    break
            break
        if len(body) + size > MAX_BODY:
            break
        body += _read_exact(rfile, size)
        _read_exact(rfile, 2)  # trailing CRLF
    return body


def client_ip_from(headers: dict[str, str], remote_ip: str, *, trust_proxy: bool) -> str:
    """Real client IP: honour X-Forwarded-For only behind a trusted proxy.

    Working deployments put Caddy/nginx in front (LE TLS termination), which
    makes every capture look like 127.0.0.1 without this. With trust_proxy off
    (direct exposure) forwarded headers are ignored — they are spoofable.
    """
    if not trust_proxy:
        return remote_ip
    xff = headers.get("x-forwarded-for", "")
    if xff:
        first = xff.split(",", 1)[0].strip()
        if first:
            return first
    xri = headers.get("x-real-ip", "").strip()
    return xri or remote_ip


def make_handler(router: Router):
    class _H(BaseHTTPRequestHandler):
        server_version = "nginx"
        sys_version = ""
        protocol_version = "HTTP/1.1"
        timeout = 30  # slow-loris bound on header/body reads

        def _send(self, resp: Response) -> None:
            payload = resp.body if isinstance(resp.body, (bytes, bytearray)) else bytes(resp.body or b"")
            self.send_response(resp.status)
            skip = {"content-length", "connection", "server", "date"}
            for k, v in resp.headers.items():
                if k.lower() in skip:
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        def _handle(self) -> None:
            # ---- body framing: validate before allocating/reading anything
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            if "chunked" in te:
                body = _read_chunked(self.rfile)
            else:
                raw_len = self.headers.get("Content-Length")
                try:
                    length = int(raw_len) if raw_len is not None else 0
                except ValueError:
                    self.close_connection = True
                    self._send(Response.text("bad content-length", 400))
                    return
                if length < 0:
                    self.close_connection = True
                    self._send(Response.text("bad content-length", 400))
                    return
                if length > MAX_BODY:
                    self.close_connection = True
                    self._send(Response.text("body too large", 413))
                    return
                body = _read_exact(self.rfile, length) if length else b""
                if len(body) < length:
                    self.close_connection = True
                    self._send(Response.text("truncated body", 400))
                    return
            split = urllib.parse.urlsplit(self.path)
            headers: dict[str, str] = {}
            for k, v in self.headers.items():
                lk = k.lower()
                headers[lk] = f"{headers[lk]}, {v}" if lk in headers else v
            req = Request(
                method=self.command,
                path=urllib.parse.unquote(split.path),
                query=urllib.parse.parse_qs(split.query, keep_blank_values=True),
                headers=headers,
                body=body,
                remote_ip=client_ip_from(
                    headers, self.client_address[0],
                    trust_proxy=bool(getattr(self.server, "trust_proxy", False))),
                scheme="https" if isinstance(self.connection, ssl.SSLSocket) else "http",
            )
            try:
                resp = router.dispatch(req)
                if not isinstance(resp, Response):
                    raise TypeError(f"handler returned {type(resp).__name__}, expected Response")
            except Exception as exc:  # never leak a traceback to a target
                resp = Response.text("internal error", 500)
                try:
                    self.server.log_error(f"{type(exc).__name__}: {exc}")  # type: ignore[attr-defined]
                except Exception:
                    pass
            try:
                self._send(resp)
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True
                return
            sink = getattr(self.server, "audit", None)
            if sink:
                try:
                    sink(req, resp)
                except Exception:
                    pass

        do_GET = _handle
        do_POST = _handle
        do_HEAD = _handle
        do_PUT = _handle
        do_DELETE = _handle
        do_PATCH = _handle
        do_OPTIONS = _handle

        def log_message(self, fmt: str, *args: Any) -> None:
            sink = getattr(self.server, "audit_log", None)
            if sink:
                try:
                    sink(fmt % args)
                except Exception:
                    pass

    return _H


class HttpServer:
    def __init__(self, router: Router, host: str = "0.0.0.0", port: int = 8080,
                 certfile: str | None = None, keyfile: str | None = None,
                 audit: Callable[[Request, Response], None] | None = None,
                 audit_log: Callable[[str], None] | None = None,
                 trust_proxy: bool = False) -> None:
        if bool(certfile) != bool(keyfile):
            raise ValueError("certfile and keyfile must be supplied together (TLS fails closed)")
        ctx = None
        if certfile and keyfile:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            # We speak HTTP/1.1 only; never let ALPN negotiate h2 we can't serve.
            with __import__("contextlib").suppress(Exception):
                ctx.set_alpn_protocols(["http/1.1"])
            ctx.load_cert_chain(certfile, keyfile)  # fail before binding anything
        self.httpd = ThreadingHTTPServer((host, port), make_handler(router))
        self.httpd.daemon_threads = True
        # Keep-alive clients (WebClient, browsers) reset connections routinely;
        # don't dump a traceback per beacon round into the operator log.
        self.httpd.handle_error = lambda _req, _addr: None  # type: ignore[method-assign]
        self.httpd.trust_proxy = trust_proxy  # type: ignore[attr-defined]
        self.httpd.audit = audit            # type: ignore[attr-defined]
        self.httpd.audit_log = audit_log    # type: ignore[attr-defined]
        self._started = False
        if ctx is not None:
            try:
                self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
            except Exception:
                self.httpd.server_close()
                raise
            self.scheme = "https"
        else:
            self.scheme = "http"
        self.port = self.httpd.server_address[1]

    @property
    def base_url(self) -> str:
        import ipaddress

        host = str(self.httpd.server_address[0])
        if host in ("0.0.0.0", "::", ""):
            host = "127.0.0.1"
        try:
            if ipaddress.ip_address(host).version == 6:
                host = f"[{host}]"
        except ValueError:
            pass
        return f"{self.scheme}://{host}:{self.port}"

    def serve_forever(self) -> None:
        self._started = True
        self.httpd.serve_forever()

    def start(self) -> threading.Thread:
        t = threading.Thread(target=self.serve_forever, daemon=True)
        t.start()
        return t

    def stop(self) -> None:
        if self._started:
            self.httpd.shutdown()
        self.httpd.server_close()
        self._started = False
