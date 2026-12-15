"""Legacy HTTP+SSE transport (MCP spec 2024-11-05).

A client GETs the SSE URL and reads an ``endpoint`` event. JSON-RPC is then
POSTed to that message URL, and the response arrives as a ``message`` event on
the still-open stream (the POST itself is often ``202`` with an empty body).

Every wait is bounded by ``timeout``. A server that accepts the GET and then
says nothing cannot pin a scan: the reader thread is closed when the deadline
passes, which unblocks ``readline``.
"""
from __future__ import annotations

import queue
import socket
import threading
import time
import urllib.parse
import urllib.request

from .scanner import (
    DEFAULT_MAX_BODY, _Resp, _build_opener, _merge_headers, _parse_body, _rpc,
)


def _session_from_url(url):
    query = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    for key in ("session_id", "sessionId"):
        vals = query.get(key)
        if vals and isinstance(vals[0], str) and vals[0]:
            return vals[0]
    return None


def _origin(url):
    u = urllib.parse.urlparse(url)
    scheme = u.scheme.lower()
    try:
        port = u.port
    except ValueError:
        return None
    return scheme, (u.hostname or "").lower(), port or (443 if scheme == "https" else 80)


def _resp_matches(resp, rid):
    body = getattr(resp, "body", None)
    if not isinstance(body, dict):
        return False
    if body.get("__httperror__") in (401, 403):
        return True
    return body.get("id") == rid and ("result" in body or "error" in body)


class LegacySSESession:
    """One GET stream plus POSTs to the endpoint it advertises."""

    def __init__(self, url, proxy=None, timeout=8.0, insecure=False, headers=None):
        self.url = url
        self.proxy = proxy
        self.timeout = timeout if timeout and timeout > 0 else 8.0
        self.insecure = insecure
        self.headers = headers
        self.message_url = None
        self.session_id = None
        self._resp = None
        self._q = queue.Queue()
        self._closed = False
        self._dead = False
        self._thread = None
        self._event_name = "message"
        self._data = []
        self._bytes = 0

    def open(self):
        """Read until the ``endpoint`` event. False on timeout or a non-SSE reply."""
        req = urllib.request.Request(self.url, method="GET")
        req.add_header("Accept", "text/event-stream")
        req.add_header("Cache-Control", "no-cache")
        for k, v in (self.headers or {}).items():
            req.add_header(k, v)
        opener = _build_opener(self.proxy, self.insecure)
        try:
            self._resp = opener.open(req, timeout=self.timeout)
        except Exception:
            return False
        self._thread = threading.Thread(target=self._pump, name="mcpsweep-sse", daemon=True)
        self._thread.start()
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            ev = self._next_event(deadline)
            if ev is None:
                break
            data = (ev.get("data") or "").strip()
            if ev.get("event") == "endpoint" and data:
                target = urllib.parse.urljoin(self.url, data)
                # The server picks this URL. Off-origin would let it aim our
                # POSTs, and any credential headers, at a third party.
                if _origin(target) != _origin(self.url):
                    break
                self.message_url = target
                self.session_id = _session_from_url(self.message_url)
                return True
        self.close()
        return False

    def request(self, payload, max_bytes=None, extra_headers=None):
        """POST ``payload`` and return the matching JSON-RPC response.

        A notification (no ``id``) does not wait for a stream event. A request
        returns as soon as the stream delivers that id, or when ``timeout``
        elapses — whichever comes first.
        """
        if not self.message_url or self._closed:
            return _Resp(None, None, 0, {})
        rid = payload.get("id") if isinstance(payload, dict) else None
        hdrs = _merge_headers(self.headers, extra_headers)
        box = {}

        def do_post():
            try:
                box["resp"] = _rpc(
                    self.message_url, payload, self.proxy, self.timeout,
                    None, self.insecure, hdrs, max_bytes=max_bytes,
                )
            except Exception as ex:
                box["err"] = ex
            box["done"] = True

        threading.Thread(target=do_post, name="mcpsweep-sse-post", daemon=True).start()
        if rid is None:
            deadline = time.monotonic() + min(self.timeout, 2.0)
            while time.monotonic() < deadline and not box.get("done"):
                time.sleep(0.02)
            return box.get("resp") or _Resp(None, None, 202, {})

        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            ev = self._next_event(min(deadline, time.monotonic() + 0.25))
            if ev and ev.get("event") in ("message", ""):
                body = _parse_body(ev.get("data") or "", "application/json")
                if isinstance(body, dict) and body.get("id") == rid:
                    return _Resp(body, self.session_id, 200,
                                 {"content-type": "application/json"})
            resp = box.get("resp")
            if resp is not None and _resp_matches(resp, rid):
                return resp
            if self._dead and box.get("done"):
                break
        resp = box.get("resp")
        if resp is not None and _resp_matches(resp, rid):
            return resp
        return _Resp(None, None, 0, {})

    def close(self):
        self._closed = True
        resp = self._resp
        self._resp = None
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None

    def _pump(self):
        resp = self._resp
        try:
            while not self._closed and resp is not None:
                try:
                    line = resp.readline()
                except (socket.timeout, TimeoutError, BlockingIOError, InterruptedError):
                    # A timed-out or would-block read is not EOF. Windows raises
                    # these while a chunked or just-opened stream is still live.
                    continue
                except OSError as ex:
                    # WSAEWOULDBLOCK / WSAETIMEDOUT, and the POSIX equivalents.
                    if getattr(ex, "winerror", None) in (10035, 10060) or ex.errno in (
                            11, 35, 60, 10035, 10060):
                        continue
                    break
                except Exception:
                    break
                if not line:
                    break
                self._bytes += len(line)
                if self._bytes > DEFAULT_MAX_BODY:
                    break
                self._q.put(line)
        finally:
            self._q.put(None)

    def _next_event(self, deadline):
        """Return the next complete SSE event, or None when ``deadline`` passes.

        A partial event stays buffered for the next call. ``None`` from the
        reader (EOF) is remembered so the caller can stop waiting.
        """
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            try:
                line = self._q.get(timeout=max(0.01, remaining))
            except queue.Empty:
                return None
            if line is None:
                self._dead = True
                return None
            if isinstance(line, bytes):
                line = line.decode("utf-8", "replace")
            line = line.rstrip("\r\n")
            if line == "":
                if self._data or self._event_name != "message":
                    ev = {"event": self._event_name or "message",
                          "data": "\n".join(self._data)}
                    self._event_name = "message"
                    self._data = []
                    return ev
                continue
            if line.startswith(":"):
                continue
            field, _, value = line.partition(":")
            if value.startswith(" "):
                value = value[1:]
            if field == "event":
                self._event_name = value
            elif field == "data":
                self._data.append(value)
        return None


def post_via_sse(url, payload, proxy=None, timeout=8.0, insecure=False,
                 get_headers=None, post_headers=None):
    """Open a legacy SSE stream, POST one payload, return the ``_Resp`` (or None)."""
    sess = LegacySSESession(url, proxy, timeout, insecure, get_headers)
    try:
        if not sess.open():
            return None
        return sess.request(payload, extra_headers=post_headers)
    finally:
        sess.close()
