"""Scan stdio-transport MCP servers by spawning them and speaking JSON-RPC
over their stdin/stdout pipes.

Spawning a server runs third-party code, so callers must opt in explicitly; the
CLI gates this behind ``--yes-run-untrusted``. Reads happen on a background
thread with a deadline (Windows has no ``select`` on pipes). MCP's stdio framing
is newline-delimited JSON-RPC; the server's own logs go to stderr, which we drain
separately so they can't corrupt parsing.
"""
from __future__ import annotations

import json
import os
import queue
import shutil
import subprocess
import threading
import time

from .scanner import (MCPEndpoint, POISON_RE, PROTOCOL_VERSION, _analyze_tool, _consume_pages,
                      _score, _server_identity, _capability_names, _instructions_text,
                      DEFAULT_MAX_LIST_PAGES)


def _resolve_argv(spec):
    cmd = spec.get("command")
    if not cmd:
        return None
    args = list(spec.get("args") or [])
    exe = shutil.which(cmd)
    if exe is None and os.name == "nt":              # npx -> npx.cmd, etc.
        exe = shutil.which(cmd + ".cmd") or shutil.which(cmd + ".exe")
    return [exe or cmd] + args


class _StdioClient:
    def __init__(self, argv, env, cwd, timeout):
        self.timeout = timeout
        self.p = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1, env=env, cwd=cwd,
        )
        self.q = queue.Queue()
        threading.Thread(target=self._pump, args=(self.p.stdout,), daemon=True).start()
        threading.Thread(target=self._drain, args=(self.p.stderr,), daemon=True).start()

    def _pump(self, stream):
        try:
            for line in stream:
                self.q.put(line)
        except Exception:
            pass
        self.q.put(None)

    def _drain(self, stream):                         # discard server logs
        try:
            for _ in stream:
                pass
        except Exception:
            pass

    def request(self, method, params, rid):
        self._write({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            try:
                line = self.q.get(timeout=0.5)
            except queue.Empty:
                continue
            if line is None:
                return None
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue                              # non-JSON noise on stdout
            if isinstance(msg, dict) and msg.get("id") == rid:
                return msg
        return None

    def notify(self, method, params=None):
        self._write({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def _write(self, obj):
        try:
            self.p.stdin.write(json.dumps(obj) + "\n")
            self.p.stdin.flush()
        except (BrokenPipeError, ValueError, OSError):
            pass

    def close(self):
        for fn in (lambda: self.p.stdin.close(), self.p.terminate):
            try:
                fn()
            except Exception:
                pass
        try:
            self.p.wait(timeout=3)
        except Exception:
            try:
                self.p.kill()
            except Exception:
                pass


def probe_stdio(spec, timeout=20.0, full=False, deep=False, max_pages=DEFAULT_MAX_LIST_PAGES):
    """Spawn one stdio MCP server and return an enumerated MCPEndpoint (or None).

    ``spec`` = {"command": str, "args": [str], "env": {..}, "cwd": str, "name": str}.
    """
    from . import __version__
    argv = _resolve_argv(spec)
    if not argv:
        return None
    env = {**os.environ, **{k: str(v) for k, v in (spec.get("env") or {}).items()}}
    display = spec.get("name") or " ".join([str(spec.get("command", ""))] + list(spec.get("args") or []))

    try:
        cli = _StdioClient(argv, env, spec.get("cwd"), timeout)
    except (FileNotFoundError, OSError):
        return None
    try:
        init = cli.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION, "capabilities": {},
            "clientInfo": {"name": "mcpsweep", "version": __version__},
        }, 1)
        if not isinstance(init, dict) or not isinstance(init.get("result"), dict):
            return None
        res = init["result"]
        name, ver = _server_identity(res.get("serverInfo"))
        instr = _instructions_text(res.get("instructions"))
        proto = res.get("protocolVersion", "?")
        ep = MCPEndpoint(
            url=f"stdio://{display}", host="(local)", port=0, path="", scheme="stdio",
            transport="stdio", server_name=name, server_version=ver,
            protocol=proto if isinstance(proto, str) else "?",
            capabilities=_capability_names(res.get("capabilities")),
            instructions=instr, instructions_poisoned=bool(instr and POISON_RE.search(instr)),
        )
        ep.command = argv
        ep.add_finding("discovery", "stdio server executes local code - supply-chain risk (MCP04)")

        cli.notify("notifications/initialized")
        rid = [2]

        def _fetch(method, key, cursor):
            msg = cli.request(method, {"cursor": cursor} if cursor else {}, rid[0])
            rid[0] += 1
            result = msg.get("result") if isinstance(msg, dict) else None
            if not isinstance(result, dict):
                return [], None
            items = result.get(key)
            nxt = result.get("nextCursor")
            return (items if isinstance(items, list) else []), (nxt if isinstance(nxt, str) else None)

        raw_tools, trunc = _consume_pages(lambda cursor: _fetch("tools/list", "tools", cursor), max_pages)
        if trunc:
            ep.add_finding("discovery", "tools/list truncated at the page cap (nextCursor still set)")
        raw_tools = [t for t in raw_tools if isinstance(t, dict)]
        for t in raw_tools:
            info = _analyze_tool(t)
            if info is not None:
                ep.tools.append(info)
        if deep:
            from . import deep as _deep
            names = {t.get("name", "") for t in raw_tools}
            for ti, raw in zip(ep.tools, raw_tools):
                ti.param_vulns = _deep.analyze_params(raw, ti.tags)
                for pv in ti.param_vulns:
                    ep.add_finding(pv["class"],
                                   f"{pv['class']}: {ti.name}({pv['param']}) - {pv['why']}")
                am = _deep.analyze_annotations(raw, ti.name, ti.tags)
                if am:
                    ep.add_finding("annotation-mismatch", "annotation-mismatch: " + am)
                cd = _deep.confused_deputy(ti.name, ti.description, names)
                if cd:
                    ep.add_finding("confused-deputy", "confused-deputy: " + cd)
        if full:
            resources, rtrunc = _consume_pages(
                lambda cursor: _fetch("resources/list", "resources", cursor), max_pages)
            prompts, ptrunc = _consume_pages(
                lambda cursor: _fetch("prompts/list", "prompts", cursor), max_pages)
            if rtrunc:
                ep.add_finding("discovery",
                               "resources/list truncated at the page cap (nextCursor still set)")
            if ptrunc:
                ep.add_finding("discovery",
                               "prompts/list truncated at the page cap (nextCursor still set)")
            ep.resources = [r.get("uri", r.get("name", "?"))
                            for r in resources if isinstance(r, dict)]
            ep.prompts = [p.get("name", "?") for p in prompts if isinstance(p, dict)]
        _score(ep)
        return ep
    finally:
        cli.close()
