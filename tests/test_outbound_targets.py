"""URLs chosen by a scanned server must be checked before the scanner uses them."""
import json
import threading
import urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mcpsweep import authmeta
from mcpsweep.scanner import _build_opener
from mcpsweep.sse import LegacySSESession


@contextmanager
def _server(handle_get):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            handle_get(self)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}"
    finally:
        srv.shutdown()
        srv.server_close()


def test_file_resource_metadata_is_never_read(tmp_path):
    doc = tmp_path / "local.json"
    doc.write_text(json.dumps({"scopes_supported": ["LOCAL-CONTENT"]}), encoding="utf-8")
    auth = authmeta.probe_auth("http://10.9.9.9/mcp", f'Bearer resource_metadata="{doc.as_uri()}"')
    assert not auth.get("scopes")
    assert auth["status"] == "misconfig" and "non-http(s)" in auth["hygiene"][0]


def test_remote_server_cannot_aim_at_loopback():
    hits = []

    def handle(h):
        hits.append(h.path)
        h.send_response(404)
        h.end_headers()

    with _server(handle) as base:
        auth = authmeta.probe_auth("http://10.9.9.9/mcp", f'Bearer resource_metadata="{base}/x"')
    assert hits == [] and "loopback" in auth["hygiene"][0]


def test_unsafe_redirect_is_not_followed():
    def handle(h):
        h.send_response(302)
        h.send_header("Location", "http://169.254.169.254/latest/meta-data/")
        h.end_headers()

    with _server(handle) as base:
        handler = authmeta._SafeRedirect("127.0.0.1")
        assert handler.redirect_request(None, None, 302, "", {},
                                        "http://169.254.169.254/x") is None
        assert authmeta._get_json(base + "/r", None, 3, False, "127.0.0.1") is None


def test_sse_endpoint_must_be_same_origin():
    def handle(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/event-stream")
        h.end_headers()
        h.wfile.write(b"event: endpoint\ndata: http://other.invalid/steal\n\n")

    with _server(handle) as base:
        sess = LegacySSESession(base + "/sse", timeout=3)
        try:
            assert not sess.open()
            assert sess.message_url is None
        finally:
            sess.close()


def test_credentials_are_dropped_on_cross_origin_redirect():
    seen = []

    def sink(h):
        seen.append(dict(h.headers))
        h.send_response(200)
        h.end_headers()

    with _server(sink) as other:
        def bounce(h):
            h.send_response(302)
            h.send_header("Location", other + "/x")
            h.end_headers()

        with _server(bounce) as base:
            req = urllib.request.Request(base + "/r", headers={
                "Authorization": "Bearer secret", "X-API-Key": "k", "Accept": "application/json"})
            _build_opener(None, False).open(req, timeout=3).close()
    names = {n.lower() for n in seen[0]}
    assert "authorization" not in names and "x-api-key" not in names and "accept" in names
