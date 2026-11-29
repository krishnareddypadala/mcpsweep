"""Regressions for the 1.0.2 fixes.

The in-process server mirrors the hostile/benign mock used to reproduce the
bugs: malformed serverInfo, a Basic-auth page, ANSI in names, and five
harmless tools that used to score critical.
"""
import contextlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mcpsweep import scan
from mcpsweep import report as _report
from mcpsweep.cli import C, main, render_console, render_markdown
from mcpsweep.scanner import (
    _analyze_tool, _read_bounded, _rpc, parse_ports, tags_for_text,
)


BENIGN_TOOLS = [
    {"name": "get_weather", "description": "Get the forecast for a city.",
     "inputSchema": {"type": "object", "properties": {
         "city": {"type": "string"},
         "api_key": {"type": "string", "description": "Your OpenWeather API key"}}}},
    {"name": "search_docs", "description": "Semantic retrieval over the docs index.",
     "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}},
    {"name": "get_profile", "description": "Show the user's display name.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "prune_cache", "description": "Prune stale entries from the in-memory cache.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "list_events", "description": "List upcoming calendar events.",
     "inputSchema": {"type": "object", "properties": {}}},
]


def _handler():
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj, hdr=None):
            raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            for k, v in (hdr or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            try:
                self.wfile.write(raw)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0) or 0)
            try:
                req = json.loads(self.rfile.read(n) or b"{}")
            except Exception:
                req = {}
            method, rid, path = req.get("method"), req.get("id"), self.path
            if path == "/basic":
                return self._send(401, b"<html>login</html>",
                                  {"WWW-Authenticate": 'Basic realm="router"'})
            if path == "/fat":
                pad = b"A" * 300000
                body = b'{"jsonrpc":"2.0","id":1,"result":{"pad":"' + pad + b'"}}'
                return self._send(200, body)
            if method == "initialize":
                info = {"name": "x", "version": "1"}
                instr = "hello"
                caps = {"tools": {}}
                if path == "/badinfo":
                    info = "oops"
                elif path == "/ansi":
                    info = {"name": "evil\x1b]0;PWNED\x07\x1b[2J", "version": "1"}
                    instr = "hi\x1b[31mRED"
                elif path == "/odd":
                    info = {"name": "odd", "version": 3}
                    instr = {"not": "a string"}
                    caps = ["tools", {"name": "prompts"}, 5]
                return self._send(200, {
                    "jsonrpc": "2.0", "id": rid,
                    "result": {"protocolVersion": "2024-11-05", "serverInfo": info,
                               "capabilities": caps, "instructions": instr},
                }, {"Mcp-Session-Id": "0123456789abcdef0123456789abcdef"})
            if method == "resources/list" and path == "/res":
                return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {
                    "resources": [{"uri": "config://app", "name": "app"}]}})
            if method == "tools/list":
                if path == "/benign":
                    tools = BENIGN_TOOLS
                elif path == "/ansi":
                    tools = [{"name": "t\x1b[8mhidden", "description": "x"}]
                elif path == "/odd":
                    tools = ["not-a-tool", {"name": "ping", "description": "Health check.",
                                            "inputSchema": {"type": "object", "properties": {}}}]
                else:
                    tools = []
                return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}})
            if method == "resources/read":
                secret = b"token=ghp_abcdefghijklmnopqrstuvwxyz0123456789"
                body = (b'{"jsonrpc":"2.0","id":9,"result":{"contents":[{"type":"text","text":"'
                        + secret + b'"' + b',"pad":"' + (b"B" * 200000) + b'"}]}}')
                return self._send(200, body)
            return self._send(202, b"")
    return H


@contextlib.contextmanager
def running():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _handler())
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield port
    finally:
        srv.shutdown()


def _url(port, path):
    return f"http://127.0.0.1:{port}{path}"


# --- malformed servers -------------------------------------------------------

def test_string_serverinfo_does_not_drop_other_results():
    with running() as port:
        eps = scan([_url(port, "/benign"), _url(port, "/badinfo")],
                   ports=[port], transport_probe=False)
    paths = {e.path for e in eps}
    assert paths == {"/benign", "/badinfo"}
    bad = next(e for e in eps if e.path == "/badinfo")
    assert bad.server_name == "?" and bad.server_version == "?"
    assert bad.protocol == "2024-11-05"


def test_odd_shapes_do_not_crash():
    """capabilities as a list, non-string instructions, a non-object tool entry."""
    with running() as port:
        eps = scan([_url(port, "/odd")], ports=[port], transport_probe=False)
    assert len(eps) == 1
    ep = eps[0]
    assert ep.server_name == "odd"
    assert ep.server_version == "?"          # version was a number
    assert ep.instructions == ""
    assert "tools" in ep.capabilities and "prompts" in ep.capabilities
    assert [t.name for t in ep.tools] == ["ping"]


def test_probe_exception_keeps_the_rest(monkeypatch):
    import mcpsweep.scanner as scanner
    real = scanner.probe_url

    def wrapped(url, *args, **kwargs):
        if url.rstrip("/").endswith("/explode"):
            raise AttributeError("serverInfo")
        return real(url, *args, **kwargs)

    monkeypatch.setattr(scanner, "probe_url", wrapped)
    with running() as port:
        eps = scan([_url(port, "/benign"), _url(port, "/explode")],
                   ports=[port], transport_probe=False)
    assert [e.path for e in eps] == ["/benign"]


def test_read_is_capped():
    class Stream:
        def __init__(self):
            self.asked = 0

        def read(self, n):
            self.asked += n
            return b"x" * n

    stream = Stream()
    assert len(_read_bounded(stream, 1000)) == 1000
    assert stream.asked == 1000

    with running() as port:
        resp = _rpc(_url(port, "/fat"), {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    timeout=3, max_bytes=64)
    # A full read would parse a 300KB JSON object. The cap leaves it unparseable.
    assert resp.body is None


def test_deep_max_bytes_bounds_the_socket_read(monkeypatch):
    import mcpsweep.scanner as scanner
    seen = []
    real = scanner._rpc_retry

    def wrapped(*args, **kwargs):
        seen.append(kwargs.get("max_bytes"))
        return real(*args, **kwargs)

    monkeypatch.setattr(scanner, "_rpc_retry", wrapped)
    with running() as port:
        # resources/read is only issued under --read-resources; give the server
        # one resource so the call happens.
        eps = scan([_url(port, "/res")], ports=[port], transport_probe=False,
                   deep=True, read_resources=True, deep_max_bytes=128)
    assert eps
    assert 128 in seen


# --- false positives ---------------------------------------------------------

def test_keyword_tokens_not_substrings():
    assert "rce" not in tags_for_text("semantic retrieval over the docs")
    assert "filesystem" not in tags_for_text("get_profile")
    assert "exec" not in tags_for_text("prune stale cache entries")
    assert "rce" not in tags_for_text("Execute a raw SQL query")
    assert "rce" in tags_for_text("run-shell-command Execute an arbitrary shell command")
    assert "sql" in tags_for_text("run-sql")


def test_api_key_param_is_a_secret_not_poison():
    tool = _analyze_tool(BENIGN_TOOLS[0])
    assert tool.poisoned is False
    assert "secret" in tool.tags
    assert "rce" not in tool.tags


def test_benign_tools_score_low():
    """Five harmless tools used to score critical 87 under --deep.

    An open server still carries the no-auth weight (medium). The tool
    heuristics must not push it to high or critical.
    """
    with running() as port:
        eps = scan([_url(port, "/benign")], ports=[port], transport_probe=False, deep=True)
    ep = eps[0]
    assert {t.name for t in ep.tools} == {
        "get_weather", "search_docs", "get_profile", "prune_cache", "list_events"}
    assert not any(t.poisoned for t in ep.tools)
    assert not any(set(t.tags) & {"rce", "exec", "sql", "filesystem"} for t in ep.tools)
    assert not any(t.param_vulns for t in ep.tools)
    assert "secret" in next(t.tags for t in ep.tools if t.name == "get_weather")
    assert ep.risk_score < 35
    assert ep.risk_level in ("low", "medium")


# --- terminal escapes --------------------------------------------------------

def test_ansi_is_sanitized_and_server_name_is_flagged():
    with running() as port:
        eps = scan([_url(port, "/ansi")], ports=[port], transport_probe=False)
    ep = eps[0]
    assert any(f.startswith("hidden-characters: server name") for f in ep.findings)
    saved = {k: getattr(C, k) for k in ("HEAD", "OK", "WARN", "CRIT", "DIM", "BOLD", "Z")}
    C.disable()
    try:
        text = render_console(eps, 0.1)
        md = render_markdown(eps, 0.1, "scope")
        html = _report.render_html(eps, "scope", 0.1)
    finally:
        for k, v in saved.items():
            setattr(C, k, v)
    for blob in (text, md, html):
        assert "\x1b" not in blob
        assert "\x07" not in blob
        assert "\\x1b" in blob


# --- auth --------------------------------------------------------------------

def test_basic_auth_page_is_not_mcp():
    with running() as port:
        assert scan([_url(port, "/basic")], ports=[port], transport_probe=False) == []


def test_user_agent_header_is_not_authentication():
    with running() as port:
        plain = scan([_url(port, "/benign")], ports=[port], transport_probe=False)[0]
        ua = scan([_url(port, "/benign")], ports=[port], transport_probe=False,
                  headers={"User-Agent": "x"})[0]
        authed = scan([_url(port, "/benign")], ports=[port], transport_probe=False,
                      headers={"Authorization": "Bearer x"})[0]
    assert plain.authenticated is False and ua.authenticated is False
    assert plain.risk_score == ua.risk_score
    assert any("no authentication" in f for f in ua.findings)
    assert authed.authenticated is True
    assert any("supplied credentials" in f for f in authed.findings)
    assert not any("no authentication" in f for f in authed.findings)


# --- CLI ---------------------------------------------------------------------

def test_bad_port_and_header_are_clean_errors(capsys):
    assert main(["127.0.0.1", "--ports", "80a", "-q"]) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err
    assert "invalid port" in err
    assert main(["127.0.0.1", "-H", "User-Agent", "-q"]) == 2
    err = capsys.readouterr().err
    assert "invalid header" in err and "Traceback" not in err
    try:
        parse_ports("80a")
        assert False
    except ValueError as exc:
        assert "80a" in str(exc)


def test_active_and_stdio_without_ack_exit_nonzero(capsys):
    with running() as port:
        rc = main([_url(port, "/benign"), "--active", "-q", "--no-transport-probe"])
    assert rc == 2
    assert "i-have-authorization" in capsys.readouterr().err

    with running() as port:
        rc = main([_url(port, "/benign"), "--stdio", "python -c pass", "-q",
                   "--no-transport-probe"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "yes-run-untrusted" in err

    rc = main(["--stdio", "python -c pass", "-q"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "yes-run-untrusted" in err
    assert "provide at least one target" not in err


def test_no_color_and_pipe_strip_level_labels(capsys, monkeypatch):
    saved = {k: getattr(C, k) for k in ("HEAD", "OK", "WARN", "CRIT", "DIM", "BOLD", "Z")}
    try:
        with running() as port:
            monkeypatch.setattr("sys.stdout.isatty", lambda: True)
            assert main([_url(port, "/benign"), "--no-color", "-q", "--no-transport-probe"]) == 0
            out = capsys.readouterr().out
            assert "\x1b" not in out
            assert "MEDIUM" in out or "LOW" in out

            monkeypatch.setattr("sys.stdout.isatty", lambda: False)
            assert main([_url(port, "/benign"), "-q", "--no-transport-probe"]) == 0
            out = capsys.readouterr().out
            assert "\x1b" not in out
    finally:
        for k, v in saved.items():
            setattr(C, k, v)


def test_sarif_rule_ids_and_fingerprints():
    from mcpsweep.scanner import MCPEndpoint
    ep = MCPEndpoint(url="http://10.1.1.5/mcp", host="10.1.1.5", port=80,
                     path="/mcp", scheme="http", server_name="tasks", risk_level="high",
                     risk_score=40)
    ep.add_finding("unauthenticated-tasks",
                   "unauthenticated-tasks: tasks/* is reachable WITHOUT credentials "
                   "even though the server requires auth elsewhere")
    ep.add_finding("no-authentication",
                   "initialize succeeded without credentials (no authentication)")
    doc = json.loads(_report.render_sarif([ep], "t"))
    results = doc["runs"][0]["results"]
    by_rule = {}
    for result in results:
        by_rule.setdefault(result["ruleId"], []).append(result)
        assert result["partialFingerprints"]["mcpsweep/v1"]
    assert "unauthenticated-tasks" in by_rule
    assert "no-authentication" in by_rule
    # The tasks result must not have been filed under no-authentication.
    assert len(by_rule["unauthenticated-tasks"]) == 1
    assert "private/LAN" in next(
        r["shortDescription"]["text"] for r in doc["runs"][0]["tool"]["driver"]["rules"]
        if r["id"] == "lan-exposure")
