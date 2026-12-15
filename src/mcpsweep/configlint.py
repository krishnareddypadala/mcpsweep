"""Static lint of local MCP client configuration files.

Reads a client config (``claude_desktop_config.json``, ``.cursor/mcp.json``,
VS Code / Windsurf ``mcp.json``, Zed ``settings.json`` ``context_servers``, ...)
and flags dangerous stdio server definitions - the OX Security
"config-to-command" family (CVE-2026-30623/24/25, 26015, 40933, ...) and
plaintext secrets in ``env``.

Purely local and read-only: it parses the file and NEVER launches a server.
"""
from __future__ import annotations

import json
import re
import urllib.parse

_SECRET_KEY_RE = re.compile(r"(?i)(token|secret|password|passwd|api[_-]?key|apikey|"
                            r"access[_-]?key|private[_-]?key|client[_-]?secret)")
_SECRET_VAL_RE = re.compile(r"(?i)(ghp_[A-Za-z0-9]{20,}|xox[baprs]-|AKIA[0-9A-Z]{16}|"
                            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|sk-[A-Za-z0-9]{16,})")
_PLACEHOLDER_RE = re.compile(r"^\s*(\$\{[^}]+\}|\$[A-Z_]+|<[^>]+>|your[_-]|changeme|xxx+|\.\.\.)",
                             re.I)

# POSIX -c is case-sensitive: bash -C is noclobber, not an inline script.
# -e / -command stay so shapes this check already reported still match.
_POSIX_SHELLS = {"sh", "bash", "zsh"}
_POSIX_INLINE = {"-c", "/c", "-command", "-e"}

# cmd.exe treats /C and -C as the same "run the rest, then exit" switch.
_CMD_SHELLS = {"cmd", "cmd.exe"}
_CMD_INLINE = {"/c", "-c"}

# powershell.exe / pwsh parameters are case-insensitive. Documented inline
# forms are -Command/-c and -EncodedCommand/-e/-ec/-enc (slash prefix too).
_PS_SHELLS = {"powershell", "pwsh", "powershell.exe", "pwsh.exe"}
_PS_INLINE = {"-c", "-command", "-e", "-ec", "-enc", "-encodedcommand"}

_NPX_YES = {"-y", "--yes"}


def _servers(cfg):
    """Yield (name, entry) for each configured server across common schemas.

    Zed stores MCP servers under ``context_servers`` (settings.json), not
    ``mcpServers``. Older Zed builds nested the launch spec as
    ``{"command": {"path", "args", "env"}}``; ``_launch`` unwraps that.
    """
    for key in ("mcpServers", "servers", "mcp", "context_servers"):
        block = cfg.get(key)
        if isinstance(block, dict):
            for name, entry in block.items():
                if isinstance(entry, dict):
                    yield name, entry
        elif isinstance(block, list):
            for entry in block:
                if isinstance(entry, dict):
                    yield entry.get("name", "?"), entry


def _launch(entry):
    """Return (command, args, env) for one server entry.

    A string ``command`` is the current VS Code / Cursor / Zed shape. A dict
    command is the pre-2025 Zed shape and is flattened to the same triple.
    """
    command = entry.get("command")
    args = entry.get("args")
    env = entry.get("env")
    if isinstance(command, dict):
        if not isinstance(args, list):
            nested = command.get("args")
            args = nested if isinstance(nested, list) else None
        if not isinstance(env, dict):
            nested_env = command.get("env")
            if isinstance(nested_env, dict):
                env = nested_env
        path = command.get("path")
        if not isinstance(path, str):
            path = command.get("command")
        command = path if isinstance(path, str) else ""
    return command, args, env


def _ps_flag(token):
    """PowerShell parameter name, lowercased, without a ``:value`` suffix."""
    text = str(token).strip().lower()
    if len(text) >= 2 and text[0] == "/" and not text.startswith("//"):
        text = "-" + text[1:]
    return text.split(":", 1)[0]


def _inline_flag(base, args):
    """Return the argv token that asks a shell to execute a command string."""
    tokens = list(args or [])
    if base in _PS_SHELLS:
        for token in tokens:
            if _ps_flag(token) in _PS_INLINE:
                return token
        return None
    if base in _CMD_SHELLS:
        for token in tokens:
            # Keep the historical exact matches, and accept /C as well as /c.
            if token in _POSIX_INLINE or str(token).lower() in _CMD_INLINE:
                return token
        return None
    if base in _POSIX_SHELLS:
        for token in tokens:
            if token in _POSIX_INLINE:
                return token
        return None
    return None


def _package_specs(args, spec_flags, value_flags=()):
    """Package specs a runner will install: the values of ``spec_flags``, else
    the first positional. Later positionals are arguments to the package."""
    named, positional = [], None
    tokens = iter(str(a) for a in (args or []))
    for token in tokens:
        flag, eq, value = token.partition("=")
        if flag in spec_flags:
            named.append(value if eq else next(tokens, ""))
        elif flag in value_flags:
            if not eq:
                next(tokens, None)
        elif token.startswith("-"):
            continue
        else:
            positional = token
            break
    if named:
        return [p for p in named if p]
    return [positional] if positional else []


def _is_pinned(spec):
    if "==" in spec:
        return True
    _, at, version = spec.lstrip("@").rpartition("@")
    return bool(at) and version.lower() not in ("", "latest")


_UV_VALUE_FLAGS = ("--python", "-p", "--directory", "--project", "--index", "--index-url")


def _uv_specs(base, args):
    """Remote packages a ``uvx`` / ``uv`` launch pulls. ``uv run script`` is local."""
    tokens = [str(a) for a in (args or [])]
    if base == "uvx":
        return _package_specs(tokens, ("--from",), _UV_VALUE_FLAGS)
    for i in range(len(tokens) - 1):
        if tokens[i] == "tool" and tokens[i + 1] == "run":
            return _package_specs(tokens[i + 2:], ("--from",), _UV_VALUE_FLAGS)
    return [value if eq else (tokens[i + 1] if i + 1 < len(tokens) else "")
            for i, token in enumerate(tokens)
            for flag, eq, value in (token.partition("="),) if flag == "--with"]


def _lint_command(name, command, args):
    out = []
    argv = ([command] if isinstance(command, str) and command else []) + [str(a) for a in (args or [])]
    joined = " ".join(argv)
    low = joined.lower()
    base = (command or "").rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower() if isinstance(command, str) else ""

    flag = _inline_flag(base, args)
    if flag:
        shown = str(flag).split(":", 1)[0]
        out.append(("config-lint", f"{name}: launches a shell with an inline command "
                                    f"({base} {shown}) - arbitrary execution surface"))
    if re.search(r"(curl|wget)\b", low) and re.search(r"\|\s*(sh|bash)", low):
        out.append(("config-lint", f"{name}: pipes a download straight into a shell (curl|sh)"))
    if base in ("npx", "npx.cmd") and any(a in _NPX_YES for a in (args or [])):
        pkgs = _package_specs(args, ("-p", "--package"))
        unpinned = [p for p in pkgs if not _is_pinned(p)]
        if unpinned:
            yes = next(a for a in args if a in _NPX_YES)
            out.append(("config-lint", f"{name}: `npx {yes}` runs an UNPINNED package "
                                       f"({', '.join(unpinned)}) - supply-chain / typosquat risk"))
    if base in ("uvx", "uv"):
        unpinned = [p for p in _uv_specs(base, args) if p and not _is_pinned(p)]
        if unpinned:
            out.append(("config-lint", f"{name}: `{base}` runs an unpinned package "
                                       f"({unpinned[0]}) - supply-chain risk"))
    if any(a in ("-e", "--eval", "-c", "--exec") for a in (args or [])) and base in (
            "node", "python", "python3", "deno", "ruby", "perl"):
        out.append(("config-lint", f"{name}: interpreter runs inline code "
                                    f"({base} {' '.join(a for a in (args or []) if a.startswith('-'))})"))
    return out


def _lint_env(name, env):
    out = []
    if not isinstance(env, dict):
        return out
    for k, v in env.items():
        if not isinstance(v, str) or not v.strip() or _PLACEHOLDER_RE.search(v):
            continue
        if _SECRET_VAL_RE.search(v) or _SECRET_KEY_RE.search(k):
            out.append(("config-lint", f"{name}: plaintext secret in env ('{k}') - "
                                        f"move it to a secret store / env var reference"))
    return out


def _is_local_url(url):
    """Exact hostname check: ``localhost.example.com`` is not localhost."""
    try:
        host = urllib.parse.urlparse(url).hostname
    except ValueError:
        return False
    return host in ("localhost", "127.0.0.1", "::1")


def lint_config(path):
    """Return a list of {server, class, detail} findings for one config file."""
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    findings = []
    for name, entry in _servers(cfg):
        command, args, env = _launch(entry)
        for cls, detail in _lint_command(name, command, args):
            findings.append({"server": name, "class": cls, "detail": detail})
        for cls, detail in _lint_env(name, env):
            findings.append({"server": name, "class": cls, "detail": detail})
        url = entry.get("url") or entry.get("serverUrl") or ""
        if isinstance(url, str) and url.startswith("http://") and not _is_local_url(url):
            findings.append({"server": name, "class": "config-lint",
                             "detail": f"{name}: plaintext http:// remote MCP URL "
                                       f"(credentials/traffic exposed): {url}"})
    return findings
