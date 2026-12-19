"""Interoperability and identification checks that the bundled vulnlab cannot show."""
from mcpsweep import scanner as sc


def test_modern_requests_carry_version_header_and_envelope():
    headers = sc._modern_headers("tools/list")
    assert headers["MCP-Protocol-Version"] == sc.MODERN_PROTOCOL
    body = sc._with_modern_meta({"method": "tools/list", "params": {"cursor": "p2"}}, headers)
    meta = body["params"]["_meta"]
    assert body["params"]["cursor"] == "p2"
    assert "io.modelcontextprotocol/clientCapabilities" in meta
    assert "io.modelcontextprotocol/protocolVersion" in meta
    assert "_meta" in sc._discover_payload()["params"]


def test_legacy_requests_are_unchanged():
    payload = {"method": "tools/list", "params": {}}
    assert sc._with_modern_meta(payload, {"X-Api-Key": "k"}) is payload


def test_bare_bearer_challenge_is_not_mcp():
    assert not sc._mcp_auth_signal('Bearer realm="api"', {"message": "unauthorized"})
    assert sc._mcp_auth_signal('Bearer resource_metadata="http://h/prm"', None)
    assert sc._mcp_auth_signal("Bearer", {"jsonrpc": "2.0", "error": {"code": -32001}})


def test_capabilities_alone_is_not_a_modern_server():
    reply = sc._Resp({"jsonrpc": "2.0", "id": 1, "result": {"capabilities": {"hoverProvider": True}}}, None, 200)
    assert sc._endpoint_from_discover("http://h:1/mcp", "h", 1, "/mcp", "http", reply, False) is None


def test_reset_post_on_sse_path_still_tries_legacy_sse(monkeypatch):
    def reset(*a, **k):
        raise ConnectionAbortedError(10053, "aborted")
    tried = []
    monkeypatch.setattr(sc, "_rpc_retry", reset)
    monkeypatch.setattr(sc, "_probe_legacy_sse", lambda url, *a: tried.append(url))
    sc.probe("127.0.0.1", 1, "/sse")
    sc.probe("127.0.0.1", 1, "/mcp")
    assert len(tried) == 1 and tried[0].endswith("/sse")


def test_reset_on_discover_post_still_tries_legacy_sse(monkeypatch):
    calls, tried = [], []
    def flaky(url, payload, *a, **k):
        calls.append(payload["method"])
        if payload["method"] == "server/discover":
            raise ConnectionAbortedError(10053, "aborted")
        return sc._Resp(None, None, 405)
    monkeypatch.setattr(sc, "_rpc_retry", flaky)
    monkeypatch.setattr(sc, "_probe_legacy_sse", lambda url, *a: tried.append(url))
    sc.probe("127.0.0.1", 1, "/sse")
    assert calls == ["initialize", "server/discover"] and len(tried) == 1
