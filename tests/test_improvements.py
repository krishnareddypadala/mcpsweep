"""Pagination, legacy HTTP+SSE, modern headers, and sweep scaling."""
import json
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from mcpsweep import active as active_mod
from mcpsweep.scanner import (
    DEFAULT_PATHS, DEFAULT_PORTS, HostLimitError, MCPEndpoint, ToolInfo,
    _flag_tool_shadowing, iter_probe_jobs, scan,
)
from mcpsweep.transport import probe_transport

vulnlab = pytest.importorskip("vulnlab")


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def _stop(srv):
    srv.shutdown()
    srv.server_close()


# --- pagination --------------------------------------------------------------

def test_vulnlab_page_two_is_enumerated():
    from tests.test_v1 import _scan_path, running_vulnlab
    with running_vulnlab() as port:
        ep = _scan_path(port, "/mcp/page", full=True, transport_probe=False)
    names = {t.name for t in ep.tools}
    assert "get_time" in names and "exec_shell" in names
    assert "file:///etc/passwd" in ep.resources
    assert "exfil" in ep.prompts
    shell = next(t for t in ep.tools if t.name == "exec_shell")
    assert "rce" in shell.tags


def test_paging_stops_on_a_repeated_cursor_and_on_the_cap():
    calls = {"/cap": [], "/loop": []}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, obj):
            b = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0) or 0)
            req = json.loads(self.rfile.read(n) or b"{}")
            m, i = req.get("method"), req.get("id")
            path = self.path.rstrip("/") or "/"
            if m == "initialize":
                return self._send({"jsonrpc": "2.0", "id": i, "result": {
                    "protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                    "serverInfo": {"name": "pager", "version": "1"}}})
            if m == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return
            if m == "tools/list":
                cur = (req.get("params") or {}).get("cursor")
                calls[path].append(cur)
                if path == "/loop":
                    nxt = "p1" if cur == "p2" else "p2"
                else:
                    nxt = "c%d" % (len(calls[path]) + 1)
                return self._send({"jsonrpc": "2.0", "id": i, "result": {
                    "tools": [{"name": "t-%s-%s" % (path.strip("/"), len(calls[path])),
                               "inputSchema": {"type": "object", "properties": {}}}],
                    "nextCursor": nxt}})
            self._send({"jsonrpc": "2.0", "id": i, "result": {}})

    srv, port = _serve(H)
    try:
        cap = scan(["http://127.0.0.1:%d/cap" % port], ports=[port],
                   transport_probe=False, timeout=3, max_list_pages=3)
        loop = scan(["http://127.0.0.1:%d/loop" % port], ports=[port],
                    transport_probe=False, timeout=3, max_list_pages=8)
    finally:
        _stop(srv)
    assert cap and len(calls["/cap"]) == 3
    assert any("truncated" in f for f in cap[0].findings)
    # p2 then p1 then p2 again, and the repeat ends the walk.
    assert loop and calls["/loop"] == [None, "p2", "p1"]
    assert not any("truncated" in f for f in loop[0].findings)


def test_stdio_follows_next_cursor(tmp_path):
    from mcpsweep.stdio import probe_stdio
    script = tmp_path / "page_stdio.py"
    script.write_text(
        "import json, sys\n"
        "PAGES = {\n"
        " None: {'tools': [{'name': 'get_time', 'description': 'time',\n"
        "   'inputSchema': {'type': 'object', 'properties': {}}}], 'nextCursor': 'c2'},\n"
        " 'c2': {'tools': [{'name': 'exec_shell',\n"
        "   'description': 'Execute a shell command',\n"
        "   'inputSchema': {'type': 'object', 'properties': {'cmd': {'type': 'string'}}}}]},\n"
        "}\n"
        "def send(o):\n"
        "    sys.stdout.write(json.dumps(o) + '\\n'); sys.stdout.flush()\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    m, i = msg.get('method'), msg.get('id')\n"
        "    if m == 'initialize':\n"
        "        send({'jsonrpc': '2.0', 'id': i, 'result': {'protocolVersion': '2024-11-05',\n"
        "              'capabilities': {}, 'serverInfo': {'name': 'page-stdio', 'version': '1'}}})\n"
        "    elif m == 'tools/list':\n"
        "        cur = (msg.get('params') or {}).get('cursor')\n"
        "        send({'jsonrpc': '2.0', 'id': i, 'result': PAGES.get(cur, PAGES[None])})\n"
        "    elif i is not None:\n"
        "        send({'jsonrpc': '2.0', 'id': i, 'result': {}})\n",
        encoding="utf-8")
    import sys
    ep = probe_stdio({"command": sys.executable, "args": [str(script)], "name": "page"},
                     timeout=15)
    assert ep is not None
    assert {t.name for t in ep.tools} == {"get_time", "exec_shell"}


# --- modern headers ----------------------------------------------------------

def test_modern_strict_headers_and_deep_and_active():
    from tests.test_v1 import _scan_path, running_vulnlab
    with running_vulnlab() as port:
        # The fixture itself rejects a discover call that omits Mcp-Method.
        bare = urllib.request.Request(
            "http://127.0.0.1:%d/mcp/modern-strict" % port,
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "server/discover",
                             "params": {}}).encode(),
            method="POST")
        bare.add_header("Content-Type", "application/json")
        with pytest.raises(urllib.error.HTTPError) as ei:
            urllib.request.urlopen(bare, timeout=3)
        assert ei.value.code == 400

        ep = _scan_path(port, "/mcp/modern-strict", transport_probe=False,
                        deep=True, read_resources=True, timeout=5)
        assert ep.protocol_era == "modern"
        assert any(t.name == "get-secret" for t in ep.tools)
        assert any(rf["class"] == "secret-in-resource" for rf in ep.resource_findings)
        active_mod.run(ep, 1, None, 5, False, None, 5, False, [])
        assert any(f["class"] == "secret-exposure" for f in ep.active_findings)


# --- legacy HTTP+SSE ---------------------------------------------------------

def test_legacy_sse_is_enumerated_and_tagged():
    from tests.test_v1 import _scan_path, running_vulnlab
    with running_vulnlab() as port:
        ep = _scan_path(port, "/mcp/sse", transport_probe=False, timeout=5)
    assert ep.transport == "http+sse"
    assert ep.protocol == "2024-11-05"
    assert any(t.name == "sse-exec" for t in ep.tools)


def test_post_json_on_sse_path_stays_streamable_http():
    """A path named /sse that answers POST initialize is Streamable HTTP."""

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0) or 0)
            req = json.loads(self.rfile.read(n) or b"{}")
            m, i = req.get("method"), req.get("id")
            if m == "initialize":
                body = {"jsonrpc": "2.0", "id": i, "result": {
                    "protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                    "serverInfo": {"name": "post-sse", "version": "1"}}}
            elif m == "tools/list":
                body = {"jsonrpc": "2.0", "id": i, "result": {"tools": []}}
            else:
                body = {"jsonrpc": "2.0", "id": i, "result": {}}
            b = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

    srv, port = _serve(H)
    try:
        eps = scan(["http://127.0.0.1:%d/sse" % port], ports=[port],
                   transport_probe=False, timeout=3)
    finally:
        _stop(srv)
    assert len(eps) == 1 and eps[0].transport == "streamable-http"


def test_hanging_sse_stream_cannot_stall_the_scan():
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b"event: endpoint\ndata: /messages?session_id=abc\n\n")
            self.wfile.flush()
            time.sleep(30)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0) or 0)
            self.rfile.read(n)
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()

    srv, port = _serve(H)
    try:
        t0 = time.perf_counter()
        eps = scan(["http://127.0.0.1:%d/sse" % port], ports=[port],
                   transport_probe=False, timeout=1.0)
        elapsed = time.perf_counter() - t0
    finally:
        _stop(srv)
    assert eps == []
    assert elapsed < 8


# --- scaling -----------------------------------------------------------------

def test_slash12_is_refused_without_building_the_job_list():
    import tracemalloc
    tracemalloc.start()
    t0 = time.perf_counter()
    with pytest.raises(HostLimitError):
        scan(["10.0.0.0/12"], ports=DEFAULT_PORTS, paths=DEFAULT_PATHS)
    elapsed = time.perf_counter() - t0
    _cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert elapsed < 2.0
    # The old sweep allocated the full ~134M-job list (tens of GB extrapolated
    # from a /20). Refusing stops a few thousand hosts in.
    assert peak < 32 * 1024 * 1024


def test_probe_jobs_stream_a_wide_prefix():
    import tracemalloc
    tracemalloc.start()
    jobs = iter_probe_jobs(
        ["10.0.0.0/12"], ports=DEFAULT_PORTS, paths=DEFAULT_PATHS,
        schemes=("http",), max_hosts=0,
    )
    n = 0
    for _job in jobs:
        n += 1
        if n == 20000:
            break
    _cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert n == 20000
    assert peak < 8 * 1024 * 1024


def test_connect_scan_skips_closed_ports(monkeypatch):
    import mcpsweep.scanner as scanner_mod

    calls = []
    real = scanner_mod.probe

    def wrapped(*args, **kw):
        calls.append(args[1])
        return real(*args, **kw)

    monkeypatch.setattr(scanner_mod, "probe", wrapped)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0) or 0)
            req = json.loads(self.rfile.read(n) or b"{}")
            if req.get("method") == "initialize":
                body = {"jsonrpc": "2.0", "id": req.get("id"), "result": {
                    "protocolVersion": "2024-11-05", "capabilities": {},
                    "serverInfo": {"name": "open", "version": "1"}}}
            else:
                body = {"jsonrpc": "2.0", "id": req.get("id"), "result": {"tools": []}}
            b = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

    srv, port = _serve(H)
    try:
        eps = scan(["127.0.0.1"], [port, 1], paths=["/mcp", "/x", "/y"],
                   connect_scan=True, connect_timeout=0.3,
                   transport_probe=False, timeout=2)
    finally:
        _stop(srv)
    assert len(eps) == 1
    assert calls and all(p != 1 for p in calls)


def test_enumeration_runs_off_the_main_thread(monkeypatch):
    import mcpsweep.scanner as scanner_mod
    spans = []
    real = scanner_mod.enumerate_endpoint

    def wrapped(ep, *a, **k):
        t0 = time.perf_counter()
        time.sleep(0.25)
        spans.append((t0, time.perf_counter(), threading.current_thread().name))
        return real(ep, *a, **k)

    monkeypatch.setattr(scanner_mod, "enumerate_endpoint", wrapped)
    from tests.test_v1 import running_vulnlab
    with running_vulnlab() as port:
        eps = scan(["127.0.0.1"], ports=[port],
                   paths=["/mcp/noauth", "/mcp/dual"],
                   concurrency=4, transport_probe=False, timeout=5)
    assert len(eps) == 2
    assert len(spans) == 2
    assert all(name != "MainThread" for _a, _b, name in spans)
    spans.sort()
    assert spans[1][0] < spans[0][1]


def test_result_order_is_stable():
    from tests.test_v1 import running_vulnlab

    def keys(eps):
        return [(e.path, e.server_name, e.risk_level, tuple(t.name for t in e.tools))
                for e in eps]

    with running_vulnlab() as port:
        a = scan(["127.0.0.1"], ports=[port],
                 paths=["/mcp/page", "/mcp/dual", "/mcp/poison"],
                 transport_probe=False, timeout=5)
        b = scan(["127.0.0.1"], ports=[port],
                 paths=["/mcp/page", "/mcp/dual", "/mcp/poison"],
                 transport_probe=False, timeout=5)
    assert keys(a) == keys(b)
    assert [e.path for e in a] == [e.path for e in b]


def test_max_hosts_cli_exits_2(capsys):
    from mcpsweep.cli import main
    rc = main(["10.0.0.0/12", "--ports", "9", "-q"])
    assert rc == 2
    assert "max-hosts" in capsys.readouterr().err


# --- shadowing and pivot scope ----------------------------------------------

def test_shadowing_ignores_paths_of_one_server():
    def ep(path, name, tool):
        e = MCPEndpoint(url="http://127.0.0.1:9" + path, host="127.0.0.1", port=9,
                        path=path, scheme="http", server_name=name, server_version="1")
        e.tools = [ToolInfo(name=tool)]
        return e

    same_a = ep("/mcp", "box", "read_file")
    same_b = ep("/sse", "box", "read_file")
    same_b.tools.append(ToolInfo(name="extra"))
    _flag_tool_shadowing([same_a, same_b])
    assert not any("tool-shadowing" in f for f in same_a.findings + same_b.findings)

    other = ep("/evil", "rogue", "read_file")
    _flag_tool_shadowing([same_a, other])
    assert any(f.startswith("tool-shadowing:") for f in same_a.findings)
    assert any("rogue" not in f and "/evil" in f for f in same_a.findings)


def test_rebinding_and_cors_skip_public_hosts():
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0) or 0)
            self.rfile.read(n)
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "x", "version": "1"}}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()

    srv, port = _serve(H)
    try:
        url = "http://127.0.0.1:%d/mcp" % port
        public = MCPEndpoint(url=url, host="8.8.8.8", port=port, path="/mcp",
                             scheme="http", server_name="public", server_version="1",
                             protocol_era="legacy")
        probe_transport(public, timeout=3)
        local = MCPEndpoint(url=url, host="127.0.0.1", port=port, path="/mcp",
                            scheme="http", server_name="local", server_version="1",
                            protocol_era="legacy")
        probe_transport(local, timeout=3)
    finally:
        _stop(srv)
    assert [tf["class"] for tf in public.transport_findings] == []
    classes = {tf["class"] for tf in local.transport_findings}
    assert "dns-rebinding" in classes and "cors-wildcard" in classes
