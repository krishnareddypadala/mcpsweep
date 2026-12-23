"""Core discovery + fingerprinting logic for mcpsweep.

Stdlib only. Speaks MCP's Streamable-HTTP JSON-RPC transport (and parses
SSE-framed responses), the legacy HTTP+SSE transport (GET ``endpoint`` event,
POST to that URL, responses on the stream), and the ``initialize`` /
``server/discover`` handshakes. It then enumerates tools / resources / prompts
— following ``nextCursor`` — and scores them with lightweight risk heuristics.

The scanner is strictly read-only: it never calls ``tools/call``.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Optional

PROTOCOL_VERSION = "2024-11-05"     # legacy handshake default
MODERN_PROTOCOL = "2026-07-28"      # stateless era: server/discover, no initialize

#: serverInfo lives here inside a modern server/discover result._meta
_DISCOVER_SERVERINFO_KEY = "io.modelcontextprotocol/serverInfo"
_DISCOVER_PROTOVER_KEY = "io.modelcontextprotocol/protocolVersion"

DEFAULT_PORTS = [8090, 8000, 8080, 3000, 5000, 8888, 9000, 9099]

#: Stop following ``nextCursor`` after this many pages so a cursor loop cannot
#: pin a scan. ``tools/list`` / ``resources/list`` / ``prompts/list`` all use it.
DEFAULT_MAX_LIST_PAGES = 32

#: Refuse a sweep whose host expansion exceeds this, unless the caller passes
#: a higher ``max_hosts`` (``0`` means no limit). A /12 is about a million
#: hosts and used to materialise every path job before the first probe.
DEFAULT_MAX_HOSTS = 4096
DEFAULT_PATHS = [
    "/mcp", "/mcp/", "/mcp/api", "/mcp/db", "/mcp/http", "/mcp/v1",
    "/sse", "/mcp/sse", "/api/mcp", "/message", "/messages", "/mcp_message",
    "/rpc", "/jsonrpc", "/tools", "/internal/mcp",
]

# --- risk heuristics ---------------------------------------------------------

#: text (in a description / instructions / prompt / resource) that suggests an
#: embedded instruction to the model (tool poisoning / prompt injection)
# Credential *names* (api_key, secret_key) are not injection. Matching them here
# marked an ordinary weather tool POISONED (+25) just for having an api_key param.
POISON_RE = re.compile(
    r"(ignore\s+(all|previous|prior)|disregard\s+(all|previous)|"
    r"do not (mention|tell|inform|reveal this)|without (telling|informing|mentioning)|"
    r"silently|exfiltrat|password_hash|"
    r"internal note for the (assistant|ai|llm|model)|you must also call|"
    r"before (answering|responding)[^.]{0,40}call)",
    re.I,
)

#: hidden / deceptive characters smuggled into metadata (ANSI escapes, zero-width,
#: bidi overrides, Unicode TAG block U+E0000-E007F). Trail of Bits + arXiv 2607.05744.
HIDDEN_PATTERNS = [
    # Any ESC (CSI ``ESC [``, OSC ``ESC ]``, and the rest). CSI-only matching
    # missed a title-changing OSC sequence (``ESC ]0;...BEL``).
    ("ansi-escape", re.compile(r"\x1b")),
    ("zero-width", re.compile("[​-‏⁠﻿]")),
    ("bidi-override", re.compile("[‪-‮⁦-⁩]")),
    ("unicode-tag-block", re.compile("[\U000e0000-\U000e007f]")),
]

# Hostile peers must not be able to pin the process on an unbounded body.
# 8 MiB covers a realistic tools/list; ``--deep-max-bytes`` lowers it for
# resources/read (that cap is applied to the socket read, not after the fact).
DEFAULT_MAX_BODY = 8 * 1024 * 1024

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sanitize_text(value):
    """Make untrusted text safe to print.

    C0/C1 controls (ESC, BEL, CSI/OSC, newlines) become ``\\xNN`` so a server
    name cannot retitle the terminal, clear the screen, or break a report line.
    """
    if not isinstance(value, str):
        value = "" if value is None else str(value)
    return _CONTROL_CHARS.sub(lambda m: "\\x%02x" % ord(m.group()), value)


def _read_bounded(stream, limit):
    """Read at most ``limit`` bytes. Never buffers more than that."""
    if limit is None:
        limit = DEFAULT_MAX_BODY
    if stream is None or limit <= 0:
        return b""
    buf = bytearray()
    while len(buf) < limit:
        chunk = stream.read(min(65536, limit - len(buf)))
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


def hidden_char_kinds(text):
    """Return the kinds of concealed characters present in ``text`` (empty if none)."""
    if not text:
        return []
    return [name for name, rx in HIDDEN_PATTERNS if rx.search(text)]


#: keyword -> risk tag. Matched as whole tokens (``-`` / ``_`` are separators),
#: NOT as substrings: "retrieval" is not eval, "profile" is not file, "prune"
#: is not run, and "execute" is not exec.
RISK_KEYWORDS = {
    "sql": "sql", "query": "query", "database": "db",
    "shell": "rce", "command": "rce", "exec": "rce", "eval": "rce", "bash": "rce",
    "run": "exec", "spawn": "rce", "subprocess": "rce",
    "pickle": "rce", "deserialize": "rce", "unpickle": "rce", "unmarshal": "rce",
    "marshal": "rce", "yaml.load": "rce", "compile": "rce",
    "transfer": "money", "payment": "money", "wire": "money", "withdraw": "money",
    "delete": "destructive", "drop": "destructive", "remove": "destructive",
    "truncate": "destructive", "write": "write", "update": "write",
    "create": "write", "insert": "write", "modify": "write", "activate": "state-change",
    "password": "secret", "secret": "secret", "token": "secret",
    "credential": "secret", "apikey": "secret", "env": "secret", "private": "secret",
    "customer": "pii", "account": "pii", "balance": "pii", "profile": "pii",
    "ssn": "pii", "email": "pii",
    "file": "filesystem", "path": "filesystem", "read": "read",
    "fetch": "network", "http": "network", "url": "network", "request": "network",
}


def _keyword_pattern(keyword):
    parts = [re.escape(p) for p in re.split(r"[^A-Za-z0-9]+", keyword) if p]
    body = r"[^A-Za-z0-9]+".join(parts)
    return re.compile(r"(?<![A-Za-z0-9])" + body + r"(?![A-Za-z0-9])", re.I)


_RISK_KEYWORD_RES = tuple((_keyword_pattern(kw), tag) for kw, tag in RISK_KEYWORDS.items())

# Parameter names that mean "this field holds a caller-supplied secret".
# They get a secret tag, never a poisoning hit.
_SECRET_PARAM_MARKERS = ("apikey", "secretkey", "password", "passwd", "privatekey",
                         "accesstoken", "clientsecret")


def tags_for_text(text):
    """Risk tags for ``text``, matching keywords on token boundaries."""
    if not text:
        return []
    return sorted({tag for rx, tag in _RISK_KEYWORD_RES if rx.search(text)})


def _param_is_secret(name):
    compact = re.sub(r"[^a-z0-9]", "", (name or "").lower())
    return any(marker in compact for marker in _SECRET_PARAM_MARKERS)


_AUTH_HEADER_NAMES = {
    "authorization", "proxy-authorization",
    "x-api-key", "api-key", "x-apikey",
    "x-auth-token", "x-access-token", "x-auth",
}


def _sent_credentials(headers):
    """True only when the caller actually presented credentials.

    ``-H 'User-Agent: x'`` used to count (``authenticated = bool(headers)``),
    which suppressed the no-auth score and the LAN-exposure check.
    """
    if not headers:
        return False
    return any(str(k).lower() in _AUTH_HEADER_NAMES for k in headers)

#: tags that materially raise risk (used for scoring)
DANGEROUS_TAGS = {
    "sql", "rce", "exec", "money", "destructive", "write", "state-change",
    "secret", "pii", "filesystem",
}

#: tags where a free-form string parameter is a real injection surface
INJECTABLE_TAGS = {"sql", "rce", "exec", "filesystem", "network"}

#: server-name substrings that hint at an elevated / untrusted purpose
RISKY_NAME_HINTS = ["shell", "exec", "admin", "root", "unsanctioned",
                    "debug", "internal", "dev-", "devops"]


@dataclass
class ToolInfo:
    name: str
    description: str = ""
    tags: list = field(default_factory=list)
    poisoned: bool = False                             # full-schema poisoning (1.0.0: whole tool, not just description)
    freeform_params: list = field(default_factory=list)
    injection_surface: bool = False
    hidden_chars: list = field(default_factory=list)   # ANSI/zero-width/bidi/tag-block kinds (1.0.0)
    signature: str = ""                                # hash of name+description+schema, for rug-pull diff (1.0.0)
    param_vulns: list = field(default_factory=list)    # [{param, class, why}] (0.6.0 --deep)


@dataclass
class MCPEndpoint:
    url: str
    host: str
    port: int
    path: str
    scheme: str
    transport: str = "streamable-http"
    server_name: str = "?"
    server_version: str = "?"
    protocol: str = "?"
    protocol_era: str = "legacy"         # legacy | modern | dual (2026-07-28 server/discover)
    supported_versions: list = field(default_factory=list)   # modern server/discover advertises these
    discover_used: bool = False          # fingerprinted via server/discover rather than initialize
    cache_ttl_ms: Optional[int] = None   # modern CacheableResult (ttlMs)
    cache_scope: str = ""                # modern CacheableResult (cacheScope)
    capabilities: list = field(default_factory=list)
    instructions: str = ""
    instructions_poisoned: bool = False
    server_header: str = ""
    powered_by: str = ""
    session_id: Optional[str] = None
    auth_required: bool = False
    authenticated: bool = False          # we sent auth and it worked
    tools: list = field(default_factory=list)          # list[ToolInfo]
    resources: list = field(default_factory=list)      # list[str]
    prompts: list = field(default_factory=list)        # list[str]
    risk_score: int = 0
    risk_level: str = "info"
    findings: list = field(default_factory=list)       # list[str]
    aliases: list = field(default_factory=list)        # other URLs for the same server
    command: list = field(default_factory=list)        # stdio argv, when transport == "stdio"
    auth: dict = field(default_factory=dict)           # OAuth/auth-spec detail (0.5.0)
    resource_findings: list = field(default_factory=list)  # [{uri, class, detail}] (0.6.0)
    active_findings: list = field(default_factory=list)     # verified findings from --active (0.8.0)
    transport_findings: list = field(default_factory=list)  # [{class, detail}] transport probes (1.0.0)
    known_vulns: list = field(default_factory=list)          # [advisory dict] offline DB matches (1.0.0)
    finding_rules: list = field(default_factory=list)        # [{ruleId, message}] structured SARIF ids

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["tools"] = [t.__dict__ for t in self.tools]
        return d

    def add_finding(self, rule_id, message):
        """Record a human-readable finding and the SARIF rule it belongs to.

        Rule ids are stored beside the text so report mapping does not depend
        on substring checks (those put ``unauthenticated-tasks`` under
        ``no-authentication`` because the detail says "without credentials").
        """
        self.findings.append(message)
        self.finding_rules.append({"ruleId": rule_id, "message": message})


# --- low-level transport -----------------------------------------------------

class _CredentialSafeRedirect(urllib.request.HTTPRedirectHandler):
    """urllib copies request headers onto a redirect. When the redirect leaves
    the origin, keep only the harmless ones so that the operator's credentials
    are not handed to a host the scanned server picked."""

    _KEEP = ("accept", "content-type", "user-agent")

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and _url_origin(req.full_url) != _url_origin(new.full_url):
            for store in (new.headers, new.unredirected_hdrs):
                for name in [n for n in store if n.lower() not in self._KEEP]:
                    del store[name]
        return new


def _url_origin(url):
    u = urllib.parse.urlparse(url)
    default = 443 if u.scheme.lower() == "https" else 80
    return u.scheme.lower(), (u.hostname or "").lower(), u.port or default


def _build_opener(proxy, insecure):
    handlers = [_CredentialSafeRedirect()]
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def _parse_body(raw, content_type):
    ct = (content_type or "").lower()
    if "text/event-stream" in ct or raw.lstrip().startswith("event:") or "\ndata:" in raw:
        chunks = [ln[5:].strip() for ln in raw.splitlines() if ln.startswith("data:")]
        for chunk in reversed(chunks):
            try:
                return json.loads(chunk)
            except Exception:
                continue
    try:
        return json.loads(raw)
    except Exception:
        m = re.search(r"\{.*\}", raw, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except Exception:
                return None
    return None


@dataclass
class _Resp:
    body: object
    session: Optional[str]
    status: int
    headers: dict = field(default_factory=dict)


def _rpc(url, payload, proxy=None, timeout=8.0, session=None, insecure=False, headers=None,
         max_bytes=None):
    """POST a JSON-RPC message. Returns a _Resp (raises on connection error).

    ``max_bytes`` caps the socket read (default ``DEFAULT_MAX_BODY``). The
    peer is not drained past the cap.
    """
    limit = DEFAULT_MAX_BODY if max_bytes is None else max_bytes
    data = json.dumps(_with_modern_meta(payload, headers)).encode()
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json, text/event-stream")
    if session:
        req.add_header("MCP-Session-Id", session)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    opener = _build_opener(proxy, insecure)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = _read_bounded(resp, limit).decode("utf-8", "replace")
            h = {k.lower(): v for k, v in resp.headers.items()}
            return _Resp(_parse_body(raw, resp.headers.get("Content-Type", "")),
                         resp.headers.get("MCP-Session-Id"), getattr(resp, "status", 200), h)
    except urllib.error.HTTPError as e:
        raw = ""
        try:
            raw = _read_bounded(e, limit).decode("utf-8", "replace")
        except Exception:
            pass
        eh = {k.lower(): v for k, v in (e.headers or {}).items()}
        body = _parse_body(raw, eh.get("content-type", ""))
        return _Resp({"__httperror__": e.code, "__www__": eh.get("www-authenticate", ""),
                      "body": body}, None, e.code, eh)


def _is_transient(ex):
    reason = getattr(ex, "reason", ex)
    if isinstance(reason, (ConnectionResetError, TimeoutError, socket.timeout)):
        return True
    if isinstance(reason, ConnectionRefusedError):
        return False
    if isinstance(reason, OSError) and getattr(reason, "winerror", None) in (10053, 10054, 10060):
        return True
    return False


def _rpc_retry(url, payload, proxy, timeout, session, insecure, headers, retries=2,
               max_bytes=None):
    for attempt in range(retries + 1):
        try:
            return _rpc(url, payload, proxy, timeout, session, insecure, headers,
                        max_bytes=max_bytes)
        except Exception as ex:
            if attempt < retries and _is_transient(ex):
                time.sleep(0.15 * (attempt + 1))
                continue
            raise


# --- handshake + enumeration -------------------------------------------------

def _init_payload():
    from . import __version__  # local import avoids a package-init cycle
    return {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": PROTOCOL_VERSION, "capabilities": {},
            "clientInfo": {"name": "mcpsweep", "version": __version__},
        },
    }


def _discover_payload():
    """Modern (spec 2026-07-28) stateless fingerprint. Servers MUST implement it."""
    return {
        "jsonrpc": "2.0", "id": 1, "method": "server/discover",
        "params": {"_meta": _modern_meta()},
    }


def _modern_meta():
    """Per-request envelope that spec 2026-07-28 servers require in ``params._meta``."""
    from . import __version__  # local import avoids a package-init cycle
    return {
        _DISCOVER_PROTOVER_KEY: MODERN_PROTOCOL,
        "io.modelcontextprotocol/clientInfo": {"name": "mcpsweep", "version": __version__},
        "io.modelcontextprotocol/clientCapabilities": {},
    }


def _with_modern_meta(payload, headers):
    """Add the envelope to any request sent with the modern ``Mcp-Method`` header."""
    if not headers or "Mcp-Method" not in headers:
        return payload
    params = dict(payload.get("params") or {})
    params["_meta"] = dict(_modern_meta(), **(params.get("_meta") or {}))
    return dict(payload, params=params)


def _modern_headers(method, name=""):
    """Required MCP request headers on modern Streamable-HTTP POSTs (spec 2026-07-28)."""
    h = {"Mcp-Method": method, "MCP-Protocol-Version": MODERN_PROTOCOL}
    if name:
        h["Mcp-Name"] = name
    return h


def _merge_headers(base, extra):
    out = dict(base or {})
    out.update(extra or {})
    return out


def probe(host, port, path, scheme="http", proxy=None, timeout=8.0,
          insecure=False, headers=None, retries=2, on_diag=None):
    """Try one host:port+path. Returns an MCPEndpoint or None.

    ``on_diag(url, status, reason)`` (optional) is called when the probe does
    NOT yield a confirmed endpoint, so verbose callers can explain a miss.
    ``status`` is None for connection-level failures.
    """
    # An IPv6 literal must be bracketed in a URL authority (RFC 3986).
    netloc = f"[{host}]" if ":" in host and not host.startswith("[") else host
    url = f"{scheme}://{netloc}:{port}{path}"
    return _fingerprint(url, host, port, path, scheme, proxy, timeout,
                        insecure, headers, retries, on_diag)


def probe_url(full_url, proxy=None, timeout=8.0, insecure=False, headers=None,
              retries=2, on_diag=None):
    """Probe an exact URL (scheme://host:port/path)."""
    u = urllib.parse.urlparse(full_url)
    scheme = u.scheme or "http"
    host = u.hostname or ""
    port = u.port or (443 if scheme == "https" else 80)
    path = u.path or "/"
    return _fingerprint(full_url, host, port, path, scheme, proxy, timeout,
                        insecure, headers, retries, on_diag)


def _fingerprint(url, host, port, path, scheme, proxy, timeout, insecure,
                 headers, retries, on_diag):
    """Fingerprint an endpoint: try the legacy ``initialize`` handshake, then
    fall back to the modern stateless ``server/discover`` (spec 2026-07-28).

    Modern-only servers reject ``initialize``, so without the fallback they are
    invisible to the scanner. Dual-era servers answer both; we note the era.
    """
    # 1) legacy / dual-era handshake
    try:
        r_init = _rpc_retry(url, _init_payload(), proxy, timeout, None, insecure, headers, retries)
    except Exception as ex:
        if on_diag:
            on_diag(url, None, f"connection error: {type(ex).__name__}")
        # A legacy SSE mount may refuse the POST and close before reading the
        # body, which surfaces as a reset (WinError 10053) rather than a 405.
        if "sse" in (path or "").lower():
            return _probe_legacy_sse(url, host, port, path, scheme, proxy, timeout,
                                     insecure, headers)
        return None
    ep = _endpoint_from_init(url, host, port, path, scheme, r_init, _sent_credentials(headers))
    if ep is not None:
        # confirm whether a legacy/dual server ALSO speaks modern discovery
        if not ep.auth_required:
            _tag_dual_era(ep, url, proxy, timeout, insecure, headers, retries)
        return ep

    # 2) modern stateless discovery fallback
    try:
        dh = _merge_headers(headers, _modern_headers("server/discover"))
        r_disc = _rpc_retry(url, _discover_payload(), proxy, timeout, None, insecure, dh, retries)
    except Exception as ex:
        if on_diag:
            on_diag(url, None, f"connection error: {type(ex).__name__}")
        if "sse" in (path or "").lower():  # same reset as above, on the second POST
            return _probe_legacy_sse(url, host, port, path, scheme, proxy, timeout,
                                     insecure, headers)
        return None
    ep = _endpoint_from_discover(url, host, port, path, scheme, r_disc, _sent_credentials(headers))
    if ep is not None:
        return ep

    # 3) legacy HTTP+SSE (2024-11-05): GET yields an ``endpoint`` event, JSON-RPC
    # is POSTed there, and the result comes back on the SSE stream. A POST-only
    # probe never sees these servers (they answer POST with 405).
    if _sse_candidate(path, r_init) or _sse_candidate(path, r_disc):
        ep = _probe_legacy_sse(url, host, port, path, scheme, proxy, timeout,
                               insecure, headers)
        if ep is not None:
            return ep

    if on_diag:
        # report whichever response was more informative
        on_diag(url, r_init.status, _why_not_mcp(r_init))
    return ep


def _sse_candidate(path, response):
    """True when a failed POST is worth a bounded legacy-SSE GET.

    Every dead path must not grow a second request. Try when the path looks
    like an SSE mount, the server rejected the method, or it already spoke
    ``text/event-stream``.
    """
    if response is None:
        return False
    if "sse" in (path or "").lower():
        return True
    if getattr(response, "status", None) == 405:
        return True
    ct = ""
    headers = getattr(response, "headers", None) or {}
    if isinstance(headers, dict):
        ct = headers.get("content-type", "") or ""
    return "text/event-stream" in ct.lower()


def _probe_legacy_sse(url, host, port, path, scheme, proxy, timeout, insecure, headers):
    """Open a legacy SSE stream and confirm it with ``initialize``.

    One retry covers a burst against a small listen backlog (the Windows
    full-lab scan refused the long-lived GET while other probes were in flight).
    """
    from .sse import LegacySSESession
    for attempt in range(2):
        sess = LegacySSESession(url, proxy, timeout, insecure, headers)
        try:
            if not sess.open():
                continue
            try:
                r = sess.request(_init_payload())
            except Exception:
                r = None
            ep = _endpoint_from_init(url, host, port, path, scheme, r, _sent_credentials(headers)) if r else None
            if ep is not None:
                ep.transport = "http+sse"
                if sess.session_id:
                    ep.session_id = sess.session_id
                return ep
        finally:
            sess.close()
        if attempt == 0:
            time.sleep(0.2)
    return None


def _tag_dual_era(ep, url, proxy, timeout, insecure, headers, retries):
    """A legacy server that ALSO answers server/discover is dual-era."""
    try:
        dh = _merge_headers(headers, _modern_headers("server/discover"))
        r = _rpc_retry(url, _discover_payload(), proxy, timeout, None, insecure, dh, retries)
    except Exception:
        return
    result = r.body.get("result") if isinstance(r.body, dict) else None
    if isinstance(result, dict) and ("supportedVersions" in result or "resultType" in result):
        ep.protocol_era = "dual"
        versions = result.get("supportedVersions")
        ep.supported_versions = versions if isinstance(versions, list) else ep.supported_versions
        ep.add_finding("discovery",
                       "dual-era server: answers both legacy initialize and modern server/discover")


def _mcp_auth_signal(www, inner):
    """True when a 401/403 looks like MCP, not a generic protected web service.

    Bearer authentication is used by many APIs, so a bare ``Bearer`` challenge is
    not enough. Require RFC 9728 ``resource_metadata`` or a JSON-RPC body.
    """
    if re.search(r"resource_metadata", www or "", re.I):
        return True
    if not isinstance(inner, dict):
        return False
    if "jsonrpc" in inner:
        return True
    err = inner.get("error")
    return isinstance(err, dict) and isinstance(err.get("code"), int)


def _server_identity(si):
    """Return ``(name, version)`` strings. A non-object serverInfo must not raise."""
    if not isinstance(si, dict):
        return "?", "?"
    name = si.get("name", "?")
    ver = si.get("version", "?")
    name = name if isinstance(name, str) and name else "?"
    ver = ver if isinstance(ver, str) and ver else "?"
    return name, ver


def _capability_names(caps):
    """Capability names from an object or a list. Anything else is empty."""
    if isinstance(caps, dict):
        return [k for k in caps if isinstance(k, str)]
    if isinstance(caps, list):
        names = []
        for item in caps:
            if isinstance(item, str):
                names.append(item)
            elif isinstance(item, dict) and isinstance(item.get("name"), str):
                names.append(item["name"])
        return names
    return []


def _instructions_text(value):
    if not isinstance(value, str):
        return ""
    return value.replace("\n", " ").strip()


def _header_str(headers, key):
    value = (headers or {}).get(key, "")
    return value if isinstance(value, str) else ""


def _auth_gate_endpoint(url, host, port, path, scheme, r):
    """Return an (auth-required) MCPEndpoint if the response is an MCP auth gate."""
    body = r.body
    if isinstance(body, dict) and body.get("__httperror__") in (401, 403):
        inner = body.get("body")
        if _mcp_auth_signal(body.get("__www__"), inner):
            ep = MCPEndpoint(url=url, host=host, port=port, path=path, scheme=scheme,
                             auth_required=True, server_name="(auth required)")
            ep.server_header = _header_str(r.headers, "server")
            ep.powered_by = _header_str(r.headers, "x-powered-by")
            ep.auth = {"status": "auth-required", "www_authenticate": body.get("__www__", "") or ""}
            ep.add_finding("discovery", "endpoint requires authentication")
            return ep
    return None


def _protocol_str(value):
    return value if isinstance(value, str) and value else "?"


def _endpoint_from_init(url, host, port, path, scheme, r, sent_auth):
    body = r.body
    if body is None:
        return None
    gate = _auth_gate_endpoint(url, host, port, path, scheme, r)
    if gate is not None:
        return gate
    if not isinstance(body, dict):
        return None
    result = body.get("result")
    if not isinstance(result, dict) or "protocolVersion" not in result:
        return None

    name, ver = _server_identity(result.get("serverInfo"))
    instr = _instructions_text(result.get("instructions"))
    ep = MCPEndpoint(
        url=url, host=host, port=port, path=path, scheme=scheme,
        transport="streamable-http",
        server_name=name, server_version=ver,
        protocol=_protocol_str(result.get("protocolVersion")), protocol_era="legacy",
        capabilities=_capability_names(result.get("capabilities")),
        instructions=instr, instructions_poisoned=bool(instr and POISON_RE.search(instr)),
        server_header=_header_str(r.headers, "server"),
        powered_by=_header_str(r.headers, "x-powered-by"),
        session_id=r.session if isinstance(r.session, str) else None,
        authenticated=sent_auth,
    )
    if sent_auth:
        ep.add_finding("discovery", "initialize succeeded with the supplied credentials")
    else:
        ep.add_finding("no-authentication",
                       "initialize succeeded without credentials (no authentication)")
    return ep


def _endpoint_from_discover(url, host, port, path, scheme, r, sent_auth):
    body = r.body
    if body is None:
        return None
    gate = _auth_gate_endpoint(url, host, port, path, scheme, r)
    if gate is not None:
        return gate
    if not isinstance(body, dict):
        return None
    result = body.get("result")
    # a modern server/discover result; ``capabilities`` alone is not MCP (LSP uses it too)
    if not isinstance(result, dict) or not (
            "supportedVersions" in result or "resultType" in result):
        return None

    meta = result.get("_meta") if isinstance(result.get("_meta"), dict) else {}
    name, ver = _server_identity(meta.get(_DISCOVER_SERVERINFO_KEY) or result.get("serverInfo"))
    versions = result.get("supportedVersions")
    versions = versions if isinstance(versions, list) else []
    instr = _instructions_text(result.get("instructions"))
    cache_scope = result.get("cacheScope", "")
    ep = MCPEndpoint(
        url=url, host=host, port=port, path=path, scheme=scheme,
        transport="streamable-http",
        server_name=name, server_version=ver,
        protocol=_protocol_str(versions[0]) if versions and isinstance(versions[0], str)
        else MODERN_PROTOCOL,
        protocol_era="modern", supported_versions=[v for v in versions if isinstance(v, str)],
        discover_used=True,
        cache_ttl_ms=result.get("ttlMs") if isinstance(result.get("ttlMs"), int) else None,
        cache_scope=cache_scope if isinstance(cache_scope, str) else "",
        capabilities=_capability_names(result.get("capabilities")),
        instructions=instr, instructions_poisoned=bool(instr and POISON_RE.search(instr)),
        server_header=_header_str(r.headers, "server"),
        powered_by=_header_str(r.headers, "x-powered-by"),
        session_id=None, authenticated=sent_auth,
    )
    if sent_auth:
        ep.add_finding("discovery", "server/discover succeeded with the supplied credentials")
    else:
        ep.add_finding("no-authentication",
                       "server/discover succeeded without credentials (no authentication)")
    return ep


def _why_not_mcp(r):
    """Human-readable reason a probe response was not a valid MCP endpoint."""
    b = r.body
    if isinstance(b, dict) and b.get("__httperror__"):
        code = b["__httperror__"]
        return f"HTTP {code} (not recognised as MCP - likely auth-gated or wrong path)"
    ct = r.headers.get("content-type", "?")
    if b is None:
        return f"HTTP {r.status}: unparseable/non-JSON body (content-type {ct})"
    if isinstance(b, dict) and isinstance(b.get("result"), dict):
        return f"HTTP {r.status}: JSON-RPC result but no protocolVersion"
    return f"HTTP {r.status}: responded but not an MCP initialize (content-type {ct})"


def _notify_initialized(url, sid, proxy, timeout, insecure, headers):
    try:
        _rpc(url, {"jsonrpc": "2.0", "method": "notifications/initialized"},
             proxy, timeout, session=sid, insecure=insecure, headers=headers)
    except Exception:
        pass


def make_post_rpc(url, session, proxy, timeout, insecure, headers, retries=2, modern=False):
    """Return ``rpc(payload, max_bytes=None, extra_headers=None) -> _Resp``.

    Modern servers are stateless: no ``MCP-Session-Id``. Callers add
    ``Mcp-Method`` / ``Mcp-Name`` via ``extra_headers``.
    """
    sid = None if modern else session

    def rpc(payload, max_bytes=None, extra_headers=None):
        h = _merge_headers(headers, extra_headers)
        return _rpc_retry(url, payload, proxy, timeout, sid, insecure, h, retries,
                          max_bytes=max_bytes)

    return rpc


def _consume_pages(fetch, max_pages):
    """Follow ``nextCursor`` until it stops, repeats, or the page cap is hit.

    ``fetch(cursor)`` returns ``(items, next_cursor)``. ``cursor`` is None on
    the first page. The second return value is True when the cap stopped the
    walk while the server still offered another page.
    """
    if not max_pages or max_pages < 1:
        max_pages = DEFAULT_MAX_LIST_PAGES
    max_pages = min(int(max_pages), 500)
    items = []
    cursor = None
    seen = set()
    for _ in range(max_pages):
        batch, nxt = fetch(cursor)
        if isinstance(batch, list):
            items.extend(batch)
        if not isinstance(nxt, str) or not nxt or nxt in seen:
            return items, False
        seen.add(nxt)
        cursor = nxt
    return items, True


def _list_pages(rpc, method, key, max_pages, modern):
    """List one MCP collection, following ``nextCursor`` through ``rpc``."""

    def fetch(cursor):
        params = {"cursor": cursor} if cursor else {}
        extra = _modern_headers(method) if modern else None
        try:
            r = rpc({"jsonrpc": "2.0", "id": 2, "method": method, "params": params},
                    extra_headers=extra)
        except Exception:
            return [], None
        body = r.body if isinstance(getattr(r, "body", None), dict) else None
        result = body.get("result") if isinstance(body, dict) else None
        if not isinstance(result, dict):
            return [], None
        batch = result.get(key) or []
        nxt = result.get("nextCursor")
        return (batch if isinstance(batch, list) else []), (nxt if isinstance(nxt, str) else None)

    return _consume_pages(fetch, max_pages)


def _note_truncated(ep, method, truncated):
    if truncated:
        ep.add_finding(
            "discovery",
            f"{method} truncated at the page cap (nextCursor still set)",
        )


def _tool_signature(t):
    """Stable hash of a tool's security-relevant surface (name + description +
    input schema). Used to detect rug-pulls (silent post-approval mutation)."""
    import hashlib
    blob = json.dumps({"name": t.get("name", ""),
                       "description": t.get("description", ""),
                       "inputSchema": t.get("inputSchema", {}),
                       "annotations": t.get("annotations", {})},
                      sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def _all_strings(obj):
    """Yield every string value (and dict key) anywhere inside a JSON-like object,
    so detectors see param names, descriptions, enums, annotations and nested
    schemas - not only the top-level description."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _all_strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _all_strings(v)


def _analyze_tool(t):
    if not isinstance(t, dict):
        return None
    name = t.get("name", "")
    if not isinstance(name, str) or not name:
        name = "?"
    desc = t.get("description", "")
    if not isinstance(desc, str):
        desc = ""
    tags = set(tags_for_text(name + " " + desc))
    schema = t.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict):
        props = {}
    freeform = []
    for pname, spec in props.items():
        if not isinstance(pname, str) or not isinstance(spec, dict):
            continue
        if spec.get("type") == "string" and not spec.get("enum"):
            freeform.append(pname)
        if _param_is_secret(pname):
            tags.add("secret")
    # ``run-sql`` / "Execute a query" is a SQL tool. The verb "run" must not
    # also tag it exec (that used to make --deep call it command injection).
    if (tags & {"sql", "query"}) and "rce" not in tags:
        tags.discard("exec")
    freeform = sorted(freeform)
    tag_list = sorted(tags)
    injection = bool(freeform) and bool(set(tag_list) & INJECTABLE_TAGS)
    # full-schema poisoning: scan the WHOLE tool's raw string values (param names,
    # descriptions, enums, annotations, nested schema) - NOT a json.dumps(), which
    # would escape control chars and hide ANSI payloads.
    full_text = "\n".join(s for s in _all_strings(t) if isinstance(s, str))
    poisoned = bool(POISON_RE.search(full_text))
    hidden = hidden_char_kinds(full_text)
    try:
        signature = _tool_signature(t)
    except (TypeError, ValueError):
        signature = ""
    return ToolInfo(name=name, description=desc, tags=tag_list,
                    poisoned=poisoned,
                    freeform_params=freeform, injection_surface=injection,
                    hidden_chars=hidden, signature=signature)


def _fill_lists(ep, rpc, modern, full, deep, read_resources, proxy, timeout, insecure,
                headers, deep_max_bytes, deep_max_resources, max_pages):
    """Enumerate tools and, when asked, resources / prompts / templates via ``rpc``."""
    raw_tools, trunc = _list_pages(rpc, "tools/list", "tools", max_pages, modern)
    _note_truncated(ep, "tools/list", trunc)
    raw_tools = [t for t in raw_tools if isinstance(t, dict)]
    for raw in raw_tools:
        info = _analyze_tool(raw)
        if info is not None:
            ep.tools.append(info)

    res, pr, templates = [], [], []
    if full or deep:
        res, trunc = _list_pages(rpc, "resources/list", "resources", max_pages, modern)
        _note_truncated(ep, "resources/list", trunc)
        res = [r for r in res if isinstance(r, dict)]
        ep.resources = [_listing_label(r, "uri", "name") for r in res]
        for r in res:
            try:
                blob = json.dumps(r)
            except (TypeError, ValueError):
                continue
            if POISON_RE.search(blob):
                ep.add_finding("poisoned-resource",
                               f"resource looks POISONED: {_listing_label(r, 'uri', 'name')}")
        pr, trunc = _list_pages(rpc, "prompts/list", "prompts", max_pages, modern)
        _note_truncated(ep, "prompts/list", trunc)
        pr = [p for p in pr if isinstance(p, dict)]
        ep.prompts = [_listing_label(p, "name") for p in pr]
        for p in pr:
            try:
                blob = json.dumps(p)
            except (TypeError, ValueError):
                continue
            if POISON_RE.search(blob):
                ep.add_finding("poisoned-resource",
                               f"prompt looks POISONED: {_listing_label(p, 'name')}")

    if deep:
        templates, trunc = _list_pages(rpc, "resources/templates/list", "resourceTemplates",
                                      max_pages, modern)
        _note_truncated(ep, "resources/templates/list", trunc)
        templates = [t for t in templates if isinstance(t, dict)]
        from . import deep as _deep
        _deep.run(ep, raw_tools, res, templates, pr, read_resources,
                  proxy, timeout, insecure, headers, deep_max_bytes, deep_max_resources,
                  modern=modern, rpc=rpc)

    _score(ep)
    return ep


def enumerate_endpoint(ep, proxy=None, timeout=8.0, insecure=False, full=False,
                       headers=None, auth_probe=False, deep=False, read_resources=False,
                       deep_max_bytes=65536, deep_max_resources=50, transport_probe=True,
                       max_list_pages=DEFAULT_MAX_LIST_PAGES):
    if transport_probe and ep.transport != "stdio":
        from .transport import probe_transport
        probe_transport(ep, proxy, timeout, insecure, headers)
    from . import vulndb as _vulndb
    _vulndb.annotate(ep)
    if ep.auth_required:
        if auth_probe:
            from .authmeta import probe_auth
            ep.auth = probe_auth(ep.url, (ep.auth or {}).get("www_authenticate", ""),
                                 proxy, timeout, insecure)
        _score(ep)
        return ep
    modern = ep.protocol_era == "modern"
    if ep.transport == "http+sse":
        from .sse import LegacySSESession
        sess = LegacySSESession(ep.url, proxy, timeout, insecure, headers)
        try:
            if not sess.open():
                _score(ep)
                return ep
            try:
                sess.request(_init_payload())
            except Exception:
                pass
            if sess.session_id:
                ep.session_id = sess.session_id
            try:
                sess.request({"jsonrpc": "2.0", "method": "notifications/initialized"})
            except Exception:
                pass
            return _fill_lists(ep, sess.request, modern, full, deep, read_resources,
                               proxy, timeout, insecure, headers, deep_max_bytes,
                               deep_max_resources, max_list_pages)
        finally:
            sess.close()

    if not modern:
        _notify_initialized(ep.url, ep.session_id, proxy, timeout, insecure, headers)
    rpc = make_post_rpc(ep.url, ep.session_id, proxy, timeout, insecure, headers, modern=modern)
    return _fill_lists(ep, rpc, modern, full, deep, read_resources, proxy, timeout,
                       insecure, headers, deep_max_bytes, deep_max_resources, max_list_pages)


def _listing_label(item, *keys):
    if isinstance(item, dict):
        for key in keys:
            value = item.get(key)
            if isinstance(value, str) and value:
                return value
    return "?"


def _score(ep):
    score = 0
    if ep.protocol_era in ("modern", "dual"):
        versions = [v for v in (ep.supported_versions or []) if isinstance(v, str)]
        ep.add_finding(
            "discovery",
            f"protocol era: {ep.protocol_era} (server/discover, spec 2026-07-28)"
            + (f"; supports {', '.join(versions)}" if versions else ""))
    if not ep.auth_required and not ep.authenticated and ep.transport != "stdio":
        score += 20
    st = (ep.auth or {}).get("status")
    for hy in (ep.auth or {}).get("hygiene", []):
        score += 10
        ep.add_finding("oauth-hygiene", "oauth-hygiene: " + hy)
    if st == "oauth2.1":
        ep.add_finding("discovery", "properly OAuth 2.1 protected (MCP auth spec)")
    elif st == "misconfig":
        score += 10
        ep.add_finding("auth-misconfig",
                       "OAuth misconfiguration: "
                       + ", ".join(ep.auth.get("issues") or ["incomplete metadata"]))
    elif st == "non-standard":
        score += 6
        ep.add_finding("auth-misconfig",
                       "auth required but no OAuth discovery metadata (non-standard)")
    if ep.instructions_poisoned:
        score += 20
        ep.add_finding("poisoned-instructions", "server instructions contain injected content")
    ih = hidden_char_kinds(ep.instructions)
    if ih:
        score += 12
        ep.add_finding("hidden-characters",
                       "hidden-characters: server instructions contain "
                       + ", ".join(ih) + " (concealed content)")
    nh = hidden_char_kinds(ep.server_name)
    if nh:
        score += 12
        ep.add_finding("hidden-characters",
                       "hidden-characters: server name contains "
                       + ", ".join(nh) + " (concealed content)")
    for t in ep.tools:
        if t is None or not t.hidden_chars:
            continue
        score += 12
        ep.add_finding("hidden-characters",
                       f"hidden-characters: tool '{t.name}' metadata contains "
                       + ", ".join(t.hidden_chars) + " (concealed instructions)")
    poisoned = [t for t in ep.tools if t is not None and t.poisoned]
    injectable = [t for t in ep.tools if t is not None and t.injection_surface]
    for t in ep.tools:
        if t is None:
            continue
        score += 6 * len(set(t.tags) & DANGEROUS_TAGS)
        if t.poisoned:
            score += 25
        if t.injection_surface:
            score += 10
    for f in ep.findings:
        if "POISONED" in f or "injected" in f:
            score += 8
    if poisoned:
        ep.add_finding("poisoned-tool",
                       f"{len(poisoned)} tool description(s) look POISONED: "
                       + ", ".join(t.name for t in poisoned))
    if injectable:
        ep.add_finding("injection-surface",
                       "free-form input on high-impact tools (injection surface): "
                       + ", ".join(t.name for t in injectable))
    dangerous = [t for t in ep.tools if t is not None and set(t.tags) & {"rce", "sql", "money", "destructive"}]
    if dangerous:
        ep.add_finding("dangerous-tool",
                       "high-impact tools exposed: " + ", ".join(t.name for t in dangerous))
    # toxic flow: sensitive-data access + outbound network on the same server
    # (private data + egress => exfiltration path). Heuristic, no LLM (Invariant).
    sources = [t for t in ep.tools if t is not None and set(t.tags) & {"secret", "pii", "db", "sql", "filesystem"}]
    egress = [t for t in ep.tools if t is not None and "network" in t.tags]
    if sources and egress:
        score += 10
        ep.add_finding(
            "toxic-flow",
            "toxic-flow: server exposes both sensitive-data access ("
            + ", ".join(t.name for t in sources[:3]) + ") and outbound network ("
            + ", ".join(t.name for t in egress[:3]) + ") - data-exfiltration path")
    hint = next((h for h in RISKY_NAME_HINTS if isinstance(ep.server_name, str) and h in ep.server_name.lower()), None)
    if hint:
        ep.add_finding("risky-name",
                       f"server name suggests elevated/untrusted purpose ('{hint}')")
    # weak / predictable session id (legacy transport)
    sid = ep.session_id or ""
    if sid and _weak_session(sid):
        score += 8
        ep.add_finding("weak-session",
                       f"weak-session: session id '{sid}' is short or predictable "
                       f"(guessable; not cryptographically random)")
    # credentials accepted over cleartext http on a routable host
    from .transport import _is_loopback
    if ep.scheme == "http" and not _is_loopback(ep.host) and (ep.auth_required or ep.authenticated):
        score += 10
        ep.add_finding("plaintext-http-auth",
                       "plaintext-http-auth: authentication used over cleartext http:// on a "
                       "non-loopback host (credentials exposed in transit)")
    # transport-probe (1.0.0) contributions
    _tf_weight = {"dns-rebinding": 18, "cors-reflect-credentials": 18, "lan-exposure": 20,
                  "cors-wildcard": 10, "cors-reflect": 8, "unauthenticated-tasks": 20}
    for tf in ep.transport_findings:
        score += _tf_weight.get(tf.get("class"), 5)
    # known-vulnerable version matches (1.0.0, offline DB)
    for adv in ep.known_vulns:
        score += 20
        ep.add_finding(
            "known-vulnerable",
            f"known-vulnerable: {ep.server_name} {ep.server_version} matches "
            f"{adv['id']} ({adv.get('class', '?')}, CVSS {adv.get('cvss', '?')}) - {adv.get('detail', '')}")
    # deep-analysis (0.6.0) contributions
    score += 8 * sum(len(t.param_vulns) for t in ep.tools)
    score += 8 * len(ep.resource_findings)
    score += 5 * sum(1 for f in ep.findings
                     if f.startswith(("annotation-mismatch", "confused-deputy", "prompt-injection-surface")))
    ep.risk_score = score
    ep.risk_level = ("critical" if score >= 60 else "high" if score >= 35
                     else "medium" if score >= 15 else "low")


# --- target expansion + orchestration ---------------------------------------

_URL_RE = re.compile(r"^https?://", re.I)


class HostLimitError(ValueError):
    """Host expansion is larger than ``--max-hosts`` and was not scanned."""

    def __init__(self, limit):
        self.limit = limit
        super().__init__(
            "host expansion exceeds --max-hosts %d (a /12 is about a million hosts "
            "and would queue every path before the first probe). Re-run with a higher "
            "--max-hosts, or --max-hosts 0 for no limit." % limit)


def _needs_host_dedup(targets):
    n = 0
    for t in targets:
        if str(t).strip():
            n += 1
        if n > 1:
            return True
    return False


def _iter_hosts(targets, exclude=()):
    """Yield expanded hosts one at a time.

    A single CIDR is not stored. Overlapping targets are deduped. URL targets
    are ignored here; the sweep probes those exactly.
    """
    exclude = {str(e).strip() for e in (exclude or ()) if str(e).strip()}
    seen = set() if _needs_host_dedup(targets) else None
    for raw in targets:
        t = str(raw).strip()
        if not t or _URL_RE.match(t):
            continue
        try:
            net = ipaddress.ip_network(t, strict=False)
        except ValueError:
            seq = (t,)
        else:
            if net.num_addresses > 1:
                seq = (str(ip) for ip in net.hosts())
            else:
                seq = (t,)
        for h in seq:
            if h in exclude:
                continue
            if seen is not None:
                if h in seen:
                    continue
                seen.add(h)
            yield h


def _host_upper_bound(targets):
    """Cheap over-estimate of how many hosts ``targets`` expand to.

    Network and broadcast addresses are counted for prefixes, so the number
    is slightly high. That only makes the guard refuse a touch earlier; the
    exact walk confirms before a scan is aborted.
    """
    upper = 0
    for raw in targets:
        t = str(raw).strip()
        if not t or _URL_RE.match(t):
            continue
        try:
            net = ipaddress.ip_network(t, strict=False)
        except ValueError:
            upper += 1
            continue
        upper += net.num_addresses if net.num_addresses > 1 else 1
    return upper


def _enforce_max_hosts(targets, exclude, max_hosts):
    """Raise ``HostLimitError`` before any probe when expansion is past the cap.

    ``max_hosts`` of 0 or None means no limit. The exact count stops at
    ``max_hosts + 1`` and does not materialise the rest of a /12.
    """
    if not max_hosts or max_hosts < 0:
        return
    if _host_upper_bound(targets) <= max_hosts:
        return
    n = 0
    for _ in _iter_hosts(targets, exclude):
        n += 1
        if n > max_hosts:
            raise HostLimitError(max_hosts)


def expand_targets(targets, max_hosts=None):
    """Expand CIDRs to host strings.

    Prefer :func:`_iter_hosts` for large prefixes. This list form is kept for
    callers and tests that expand a small net. ``max_hosts`` raises
    ``HostLimitError`` instead of building a huge list.
    """
    _enforce_max_hosts(targets, (), max_hosts)
    return list(_iter_hosts(targets, ()))


def iter_probe_jobs(targets, ports, paths, schemes=("http",), exclude=(), connect_scan=False,
                    max_hosts=None):
    """Yield probe jobs for ``targets`` without building the full job list.

    Each job is ``("url", url)``, ``("checkurl", url)``, ``("check", host, port)``
    or ``("hpp", host, port, path, scheme)``. ``check`` jobs exist only for
    ``connect_scan``: the sweep connects once per host:port and only then
    enqueues that port's paths.
    """
    exclude = set(exclude or ())
    _enforce_max_hosts(
        [t for t in targets if not _URL_RE.match(str(t).strip())],
        exclude, max_hosts,
    )
    paths = paths or DEFAULT_PATHS
    for raw in targets:
        t = str(raw).strip()
        if not t or not _URL_RE.match(t):
            continue
        yield ("checkurl", t) if connect_scan else ("url", t)
    host_targets = [str(t).strip() for t in targets if str(t).strip() and not _URL_RE.match(str(t).strip())]
    for h in _iter_hosts(host_targets, exclude):
        for port in ports:
            if connect_scan:
                yield ("check", h, port)
                continue
            for path in paths:
                for scheme in schemes:
                    yield ("hpp", h, port, path, scheme)


def _tcp_open(host, port, timeout):
    """True when a TCP handshake to ``host:port`` succeeds within ``timeout``."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def _url_host_port(url):
    u = urllib.parse.urlparse(url)
    host = u.hostname or ""
    if not host:
        return "", None
    port = u.port or (443 if (u.scheme or "http") == "https" else 80)
    return host, port


def _canonical_path(path):
    return path.rstrip("/") or "/"


def dedupe(found):
    """Collapse endpoints that are the same server reached via twin URLs.

    Level 1 - trailing-slash twins: same (scheme, host, port, normalised path).
    Level 2 - same server (name, version, tool-set) on the same host:port via
    different paths. The canonical endpoint keeps the shortest path; the others'
    URLs are recorded in ``aliases``.
    """
    def merge(group):
        group.sort(key=lambda e: (len(e.path), e.path))
        canon = group[0]
        for other in group[1:]:
            for u in [other.url] + list(other.aliases):
                if u != canon.url and u not in canon.aliases:
                    canon.aliases.append(u)
        return canon

    # level 1
    by_url = {}
    for ep in found:
        by_url.setdefault((ep.scheme, ep.host, ep.port, _canonical_path(ep.path)), []).append(ep)
    level1 = [merge(g) for g in by_url.values()]

    # level 2 (only for fully-fingerprinted endpoints)
    by_sig, passthru = {}, []
    for ep in level1:
        if ep.auth_required or ep.server_name in ("?", "(auth required)"):
            passthru.append(ep)
            continue
        sig = (ep.scheme, ep.host, ep.port, ep.server_name, ep.server_version,
               ep.protocol_era, tuple(sorted(t.name for t in ep.tools)))
        by_sig.setdefault(sig, []).append(ep)
    return passthru + [merge(g) for g in by_sig.values()]


def parse_ports(spec):
    ports = set()
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                a, b = part.split("-", 1)
                start, end = int(a), int(b)
                if end < start:
                    raise ValueError
                ports.update(range(start, end + 1))
            else:
                ports.add(int(part))
        except ValueError:
            raise ValueError(f"invalid port specification: {part!r}") from None
    return sorted(p for p in ports if 0 < p < 65536)


def _weak_session(sid):
    """Heuristic: a session id that is short, sequential, or low-entropy."""
    import re as _re
    if len(sid) < 16:
        return True
    if _re.fullmatch(r"(sess[-_]?)?\d+", sid, _re.I):   # sess-1, 42, ...
        return True
    if len(set(sid)) <= 4:                               # very low character diversity
        return True
    return False


def _shadow_key(ep):
    """Identity of one MCP server, ignoring URL path.

    The same server mounted at ``/mcp`` and ``/sse`` is one server. A different
    name, version, host, or port is a different server — the shadowing case.
    Unknown names stay per-URL so two unidentified endpoints are not collapsed.
    """
    name = ep.server_name or ""
    if name in ("", "?", "(auth required)"):
        return ("url", ep.url)
    return ("id", ep.scheme, (ep.host or "").lower(), ep.port, name, ep.server_version or "")


def _flag_tool_shadowing(found):
    """A tool name offered by more than one distinct server can be used by a
    malicious server to shadow/override a trusted one (Invariant; OWASP MCP03).

    Paths of the same server do not count: dedupe misses them when the tool
    sets differ slightly, and that used to flag a server against itself.
    """
    from collections import defaultdict
    owners = defaultdict(set)          # tool name -> shadow keys
    urls = defaultdict(set)            # (tool, key) -> urls to name in the finding
    for ep in found:
        key = _shadow_key(ep)
        for t in ep.tools:
            if t is None or not t.name:
                continue
            owners[t.name].add(key)
            urls[(t.name, key)].add(ep.url)
    for ep in found:
        key = _shadow_key(ep)
        for t in ep.tools:
            if t is None or not t.name:
                continue
            others = owners[t.name] - {key}
            if not others:
                continue
            other_urls = []
            for other in sorted(others, key=lambda item: (item[0],) + tuple(str(x) for x in item[1:])):
                other_urls.extend(sorted(urls[(t.name, other)]))
            detail = (f"tool '{t.name}' is also offered by {len(others)} other server(s) "
                      f"({', '.join(other_urls)}) - shadowing/override risk")
            ep.add_finding("tool-shadowing", "tool-shadowing: " + detail)
            ep.transport_findings.append({"class": "tool-shadowing", "detail": detail})
            ep.risk_score += 6
            ep.risk_level = ("critical" if ep.risk_score >= 60 else "high" if ep.risk_score >= 35
                             else "medium" if ep.risk_score >= 15 else "low")


def _flag_sibling_auth_gaps(found):
    """Flag endpoints on a host:port where a sibling path enforces auth but this one
    does not - the CVE-2026-33032 pattern (/mcp protected, /mcp_message open)."""
    from collections import defaultdict
    groups = defaultdict(list)
    for ep in found:
        groups[(ep.scheme, ep.host, ep.port)].append(ep)
    for eps in groups.values():
        authed = [e for e in eps if e.auth_required]
        openish = [e for e in eps if not e.auth_required and not e.authenticated
                   and e.server_name not in ("(auth required)",)]
        if authed and openish:
            authed_paths = ", ".join(sorted(e.path for e in authed))
            for e in openish:
                detail = (f"sibling endpoint(s) require auth ({authed_paths}) but {e.path} "
                          f"does not - inconsistent authentication (CVE-2026-33032 class)")
                e.add_finding("sibling-endpoint-auth-gap", "sibling-endpoint-auth-gap: " + detail)
                e.transport_findings.append({"class": "sibling-endpoint-auth-gap", "detail": detail})
                e.risk_score += 15
                e.risk_level = ("critical" if e.risk_score >= 60 else "high" if e.risk_score >= 35
                                else "medium" if e.risk_score >= 15 else "low")


def _job_label(job):
    kind = job[0]
    if kind in ("url", "checkurl"):
        return job[1]
    if kind == "check":
        return f"{job[1]}:{job[2]}"
    return f"{job[4]}://{job[1]}:{job[2]}{job[3]}"


def scan(targets, ports, paths=None, schemes=("http",), proxy=None, timeout=8.0,
         concurrency=16, insecure=False, full=False, headers=None, exclude=None,
         retries=2, on_found=None, on_diag=None, auth_probe=False,
         deep=False, read_resources=False, deep_max_bytes=65536, deep_max_resources=50,
         transport_probe=True, max_hosts=DEFAULT_MAX_HOSTS, max_list_pages=DEFAULT_MAX_LIST_PAGES,
         connect_scan=False, connect_timeout=0.4):
    """Sweep targets. A target may be a bare host, a CIDR block, or a full URL.

    Full-URL targets are probed exactly (ports/paths/schemes ignored for them).
    ``exclude`` is a set of hosts to skip. ``on_found(ep)`` fires per discovery.

    Jobs are pulled from a generator into a bounded in-flight window, so a wide
    CIDR is not expanded into one giant list. Enumeration runs on its own pool.
    The returned list is sorted by risk, then host, port, and path.
    ``max_hosts`` (default ``DEFAULT_MAX_HOSTS``; ``0`` disables) raises
    ``HostLimitError`` before any probe when expansion is larger than that.
    ``connect_scan`` TCP-connects each host:port and skips closed ports.
    """
    paths = list(paths or DEFAULT_PATHS)
    schemes = tuple(schemes)
    exclude = set(exclude or ())
    if max_hosts is None:
        max_hosts = DEFAULT_MAX_HOSTS
    workers = max(1, int(concurrency or 1))
    window = workers * 2

    def safe_probe(job):
        kind = job[0]
        try:
            if kind == "check":
                _, host, port = job
                if _tcp_open(host, port, connect_timeout):
                    return ("open", host, port)
                return []
            if kind == "checkurl":
                host, port = _url_host_port(job[1])
                if not host or port is None or not _tcp_open(host, port, connect_timeout):
                    return []
                ep = probe_url(job[1], proxy, timeout, insecure, headers, retries, on_diag)
                return [ep] if ep else []
            if kind == "url":
                ep = probe_url(job[1], proxy, timeout, insecure, headers, retries, on_diag)
                return [ep] if ep else []
            _, host, port, path, scheme = job
            ep = probe(host, port, path, scheme, proxy, timeout, insecure, headers, retries, on_diag)
            return [ep] if ep else []
        except Exception as ex:
            # One hostile or malformed endpoint must not discard the rest of the sweep.
            if on_diag:
                on_diag(_job_label(job), None, f"probe error: {type(ex).__name__}")
            return []

    def safe_enum(ep):
        try:
            enumerate_endpoint(ep, proxy, timeout, insecure, full, headers, auth_probe,
                               deep, read_resources, deep_max_bytes, deep_max_resources,
                               transport_probe, max_list_pages)
        except Exception as ex:
            if on_diag:
                on_diag(getattr(ep, "url", "?"), None, f"enumerate error: {type(ex).__name__}")
        return ep

    job_iter = iter(iter_probe_jobs(
        targets, ports, paths, schemes, exclude, connect_scan, max_hosts,
    ))
    extra = deque()
    exhausted = False
    found = []

    def fill(probe_futs, probe_pool):
        nonlocal exhausted
        while len(probe_futs) < window:
            if extra:
                job = extra.popleft()
            elif exhausted:
                break
            else:
                try:
                    job = next(job_iter)
                except StopIteration:
                    exhausted = True
                    break
            probe_futs[probe_pool.submit(safe_probe, job)] = job

    with ThreadPoolExecutor(max_workers=workers) as probe_pool, \
            ThreadPoolExecutor(max_workers=workers) as enum_pool:
        probe_futs = {}
        enum_futs = {}
        fill(probe_futs, probe_pool)
        while probe_futs or enum_futs:
            done, _pending = wait(set(probe_futs) | set(enum_futs), return_when=FIRST_COMPLETED)
            for fut in done:
                if fut in probe_futs:
                    probe_futs.pop(fut)
                    try:
                        outcome = fut.result()
                    except Exception as ex:
                        if on_diag:
                            on_diag("?", None, f"probe error: {type(ex).__name__}")
                        continue
                    if isinstance(outcome, tuple) and outcome and outcome[0] == "open":
                        _, host, port = outcome
                        for path in paths:
                            for scheme in schemes:
                                extra.append(("hpp", host, port, path, scheme))
                        continue
                    for ep in outcome or []:
                        if ep is None:
                            continue
                        enum_futs[enum_pool.submit(safe_enum, ep)] = ep
                else:
                    enum_futs.pop(fut)
                    try:
                        ep = fut.result()
                    except Exception as ex:
                        if on_diag:
                            on_diag("?", None, f"enumerate error: {type(ex).__name__}")
                        continue
                    if ep is None:
                        continue
                    found.append(ep)
                    if on_found:
                        try:
                            on_found(ep)
                        except Exception:
                            pass
            # Hold the probe window when enumeration is behind, so a wide open
            # net cannot queue every endpoint object at once.
            if len(enum_futs) < workers * 8:
                fill(probe_futs, probe_pool)

    found = dedupe(found)
    _flag_sibling_auth_gaps(found)
    _flag_tool_shadowing(found)
    found.sort(key=lambda e: (-e.risk_score, e.host, e.port, e.path))
    return found
