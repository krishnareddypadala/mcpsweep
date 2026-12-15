"""Active authorization probing (0.8.0) - opt-in, heavily gated.

Unlike the rest of mcpsweep, this module CALLS tools (``tools/call``) to *verify*
findings rather than infer them: unauthenticated BOLA/IDOR (an id-taking read
tool returning different records for different ids) and real secret/PII exposure
in tool output. It breaks the default read-only guarantee, so the CLI requires
``--i-have-authorization`` and offers ``--active-dry-run``, a call cap, and a
full audit log. Tier 1 probes only safe-read tools; ``--active-all`` (Tier 2)
probes every tool and can therefore trigger writes.
"""
from __future__ import annotations

import json
import re

from .scanner import (
    DEFAULT_MAX_LIST_PAGES, _init_payload, _list_pages, _modern_headers, make_post_rpc,
)
from .deep import SECRET_RE, PII_RE

READ_HINTS = ("get", "list", "read", "lookup", "fetch", "show", "find", "search",
              "describe", "summary", "balance", "customer", "account", "view")
UNSAFE_TAGS = {"write", "rce", "exec", "money", "destructive", "state-change"}
# Verbs that change state. One of these anywhere in a tool name keeps it out of
# the safe-read tier, even next to a read word (``close_account``).
MUTATING_WORDS = frozenset((
    "activate", "add", "approve", "archive", "assign", "ban", "cancel", "charge", "clear",
    "close", "copy", "create", "deactivate", "delete", "deploy", "destroy", "disable", "drop",
    "edit", "enable", "erase", "exec", "execute", "flush", "forget", "grant", "insert", "invite",
    "kill", "lock", "mark", "merge", "modify", "move", "patch", "pay", "post", "publish", "purge",
    "put", "refund", "register", "reject", "remove", "rename", "reset", "restart", "revoke",
    "run", "send", "set", "start", "stop", "submit", "suspend", "terminate", "transfer",
    "truncate", "unlock", "update", "upload", "wipe", "withdraw", "write",
))
ID_HINTS = ("id", "acno", "account", "user", "uid", "customer", "index",
            "num", "number", "key")


def _name_tokens(name):
    """``getUserByID`` / ``get_user-by.id`` -> ``["get", "user", "by", "id"]``."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name or "")
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    return [t for t in re.split(r"[^a-z0-9]+", spaced.lower()) if t]


def is_safe_read(name, tags, annotations=None):
    """True when Tier 1 may call the tool.

    Read and mutating words are matched as whole name tokens. A substring test
    called ``forget_user`` (contains "get") and ``reset_account``. A server that
    itself declares the tool destructive or not read-only is believed.
    """
    if set(tags) & UNSAFE_TAGS:
        return False
    if isinstance(annotations, dict) and (
            annotations.get("destructiveHint") is True or annotations.get("readOnlyHint") is False):
        return False
    tokens = _name_tokens(name)
    if MUTATING_WORDS.intersection(tokens):
        return False
    return any(t == h or t == h + "s" for t in tokens for h in READ_HINTS)


def _benign(spec):
    t = (spec or {}).get("type")
    if t in ("integer", "number"):
        return 1
    if t == "boolean":
        return False
    if t == "array":
        return []
    if t == "object":
        return {}
    return "1"


def _id_param(props, required):
    for p in required:
        low = p.lower()
        spec = props.get(p, {})
        if any(h in low for h in ID_HINTS) or spec.get("type") in ("integer", "number"):
            return p, spec
    return None, None


def _call(rpc, tool, args, extra_headers, audit, url):
    payload = {"jsonrpc": "2.0", "id": 77, "method": "tools/call",
               "params": {"name": tool, "arguments": args}}
    text = ""
    is_error = False
    try:
        resp = rpc(payload, extra_headers=extra_headers)
    except Exception:
        resp = None
    body = resp.body if resp else None
    if isinstance(body, dict):
        result = body.get("result", {}) or {}
        # A tool-level failure arrives as a normal result with isError=true.
        is_error = bool(result.get("isError")) or bool(body.get("error"))
        for c in result.get("content", []) or []:
            if isinstance(c, dict) and c.get("type") == "text":
                text += c.get("text", "")
        if body.get("error"):
            text = json.dumps(body["error"])[:200]
    if audit is not None:
        audit.append({"endpoint": url, "tool": tool, "arguments": args, "response": text[:2000]})
    return text, is_error


def _run_calls(ep, rpc, tools, tier, max_calls, dry_run, audit, modern):
    budget = [max_calls]
    confirmed = 0

    for t in tools:
        if not isinstance(t, dict):
            continue
        name = t.get("name", "")
        tags = next((ti.tags for ti in ep.tools if ti.name == name), [])
        if tier < 2 and not is_safe_read(name, tags, t.get("annotations")):
            continue
        schema = t.get("inputSchema") or {}
        props = schema.get("properties") or {}
        required = schema.get("required") or []

        idp, idspec = _id_param(props, required)
        if dry_run:
            plan = {p: _benign(props.get(p)) for p in required}
            ep.add_finding("discovery", f"ACTIVE(dry-run): would call {name}({json.dumps(plan)})")
            continue
        if budget[0] <= 0:
            break

        responses = []
        if idp:
            vals = [1, 2, 3] if idspec.get("type") in ("integer", "number") else ["1", "2", "3"]
            for v in vals:
                if budget[0] <= 0:
                    break
                budget[0] -= 1
                args = {p: (_benign(props.get(p)) if p != idp else v) for p in required}
                extra = _modern_headers("tools/call", name) if modern else None
                responses.append(_call(rpc, name, args, extra, audit, ep.url))
        else:
            budget[0] -= 1
            args = {p: _benign(props.get(p)) for p in required}
            extra = _modern_headers("tools/call", name) if modern else None
            responses.append(_call(rpc, name, args, extra, audit, ep.url))

        ok = [r for r, is_error in responses if r and not is_error]
        # BOLA: distinct non-error records across ids, no auth. With accepted
        # credentials, reading several records may be entirely authorized.
        if idp and not ep.authenticated and len(set(ok)) >= 2:
            confirmed += 1
            ev = " | ".join(r[:80] for r in ok[:2])
            ep.active_findings.append({"tool": name, "class": "bola",
                                       "detail": f"unauthenticated BOLA via {name}({idp}): distinct records",
                                       "evidence": ev})
            ep.add_finding("active-bola",
                           f"ACTIVE: confirmed BOLA/IDOR via {name}({idp}) - returns different records unauthenticated")
        # secret/PII exposure in real output (error text can leak too)
        for r, _is_error in responses:
            if SECRET_RE.search(r) or PII_RE.search(r):
                confirmed += 1
                ep.active_findings.append({"tool": name, "class": "secret-exposure",
                                           "detail": f"{name} output contains a secret/PII",
                                           "evidence": r[:120]})
                ep.add_finding("active-secret-exposure",
                               f"ACTIVE: confirmed secret/PII exposure in {name} output")
                break

    if confirmed:
        ep.risk_score += 25 * confirmed
        if ep.risk_score >= 60:
            ep.risk_level = "critical"
        elif ep.risk_score >= 35:
            ep.risk_level = "high"
    return ep


def run(ep, tier, proxy, timeout, insecure, headers, max_calls, dry_run, audit):
    """Call safe-read tools. Modern servers get ``Mcp-Method`` and ``Mcp-Name``.

    Legacy HTTP+SSE endpoints are re-opened for the calls; the probe session
    is already closed by the time active mode runs.
    """
    modern = ep.protocol_era == "modern"
    if ep.transport == "http+sse":
        from .sse import LegacySSESession
        sess = LegacySSESession(ep.url, proxy, timeout, insecure, headers)
        try:
            if not sess.open():
                return ep
            try:
                sess.request(_init_payload())
                sess.request({"jsonrpc": "2.0", "method": "notifications/initialized"})
            except Exception:
                pass
            tools, _trunc = _list_pages(sess.request, "tools/list", "tools",
                                        DEFAULT_MAX_LIST_PAGES, modern)
            return _run_calls(ep, sess.request, tools, tier, max_calls, dry_run, audit, modern)
        finally:
            sess.close()
    rpc = make_post_rpc(ep.url, ep.session_id, proxy, timeout, insecure, headers, modern=modern)
    tools, _trunc = _list_pages(rpc, "tools/list", "tools", DEFAULT_MAX_LIST_PAGES, modern)
    return _run_calls(ep, rpc, tools, tier, max_calls, dry_run, audit, modern)
