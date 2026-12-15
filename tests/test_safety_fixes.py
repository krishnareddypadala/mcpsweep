"""Regressions for active-mode gating, false positives and output sanitising."""
import json

import pytest

from mcpsweep import active, cli, configlint, diff, scanner, vulndb


@pytest.mark.parametrize("name", [
    "forget_user", "reset_account", "close_account", "deactivate_customer",
    "purge_account_list", "review_and_approve", "forgetUser", "closeAccount",
])
def test_tier1_does_not_call_mutating_tools(name):
    assert not active.is_safe_read(name, scanner._analyze_tool({"name": name}).tags)


@pytest.mark.parametrize("name", ["get_user", "getUserByID", "list-files", "search_docs", "balance"])
def test_tier1_still_calls_read_tools(name):
    assert active.is_safe_read(name, [])


@pytest.mark.parametrize("annotations", [{"destructiveHint": True}, {"readOnlyHint": False}])
def test_tier1_believes_server_annotations(annotations):
    assert not active.is_safe_read("get_user", [], annotations)


class _Resp:
    def __init__(self, body):
        self.body = body


def _probe(reply, authenticated=False):
    ep = scanner.MCPEndpoint(url="http://h/mcp", host="h", port=80, path="/mcp", scheme="http",
                             authenticated=authenticated, tools=[scanner.ToolInfo("get_user")])
    tool = {"name": "get_user",
            "inputSchema": {"required": ["id"], "properties": {"id": {"type": "integer"}}}}

    def rpc(payload, extra_headers=None):
        return _Resp(reply(payload["params"]["arguments"]["id"]))

    active._run_calls(ep, rpc, [tool], 1, 20, False, None, False)
    return {f["class"] for f in ep.active_findings}


def _text(value, **extra):
    return {"result": {"content": [{"type": "text", "text": value}], **extra}}


def test_tool_errors_are_not_bola():
    assert "bola" not in _probe(lambda i: _text(f"user {i} not found", isError=True))


def test_secret_in_tool_error_is_still_reported():
    assert "secret-exposure" in _probe(lambda i: _text("password=hunter2", isError=True))


def test_bola_is_only_claimed_without_credentials():
    assert "bola" in _probe(lambda i: _text(f"record {i}"))
    assert "bola" not in _probe(lambda i: _text(f"record {i}"), authenticated=True)


def test_ipv6_host_is_bracketed(monkeypatch):
    seen = []
    monkeypatch.setattr(scanner, "_fingerprint", lambda url, *a: seen.append(url))
    scanner.probe("::1", 8090, "/mcp")
    assert seen == ["http://[::1]:8090/mcp"]


@pytest.mark.parametrize("name", ["home-inspector", "code-inspector", "acme-virtual-filesystem"])
def test_advisories_need_a_whole_name_match(name):
    assert vulndb.match(name, "0.1.0") == []


@pytest.mark.parametrize("name", ["mcp-inspector", "MCP Inspector", "@modelcontextprotocol/inspector"])
def test_advisories_still_match_real_names(name):
    assert vulndb.match(name, "0.1.0")


def _lint(tmp_path, entry):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"mcpServers": {"s": entry}}), encoding="utf-8")
    return configlint.lint_config(str(path))


@pytest.mark.parametrize("entry", [
    {"command": "npx", "args": ["-y", "@scope/server-filesystem@2025.1.0", "/home/me"]},
    {"command": "uv", "args": ["--directory", "/srv/app", "run", "server.py"]},
    {"command": "uvx", "args": ["--python", "3.12", "some-mcp==1.0"]},
    {"url": "http://[::1]:8000/mcp"},
])
def test_lint_accepts_safe_entries(tmp_path, entry):
    assert _lint(tmp_path, entry) == []


@pytest.mark.parametrize("entry", [
    {"command": "npx", "args": ["-y", "some-mcp@latest"]},
    {"command": "npx", "args": ["-y", "--package=some-mcp", "run-it"]},
    {"command": "uvx", "args": ["some-mcp"]},
    {"command": "uv", "args": ["tool", "run", "some-mcp"]},
    {"command": "uv", "args": ["run", "--with", "some-mcp", "server.py"]},
    {"url": "http://localhost.evil.example/mcp"},
])
def test_lint_flags_risky_entries(tmp_path, entry):
    assert _lint(tmp_path, entry)


def test_lint_config_fails_closed_on_unparseable_file(tmp_path, capsys):
    path = tmp_path / "mcp.json"
    path.write_text("{ // comment\n}", encoding="utf-8")
    assert cli.lint_config_main([str(path), "--fail-on-findings"]) == 2


def test_server_text_cannot_inject_terminal_escapes():
    evil = "a\x1b]0;pwn\x07"
    violation = {"rule": "unexpected-tool", "detail": evil, "endpoint": evil}
    assert "\x1b]0" not in cli.render_console([], 0, [violation])
    drift = {"old": "o", "new": "n", "added": [evil], "removed": [],
             "changed": [{"url": evil, "tools_added": [evil], "tools_removed": [],
                          "newly_poisoned": [], "rug_pulled": [], "risk_changed": False}]}
    assert "\x1b" not in diff.render_diff_text(drift, color=False)
