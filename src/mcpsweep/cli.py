"""Command-line interface for mcpsweep."""
from __future__ import annotations

import argparse
import json
import sys
import time

from . import __version__
from .scanner import (DEFAULT_PATHS, DEFAULT_PORTS, HostLimitError, MCPEndpoint,
                      parse_ports, scan, sanitize_text, _sent_credentials)
from . import report as _report
from . import diff as _diff

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class C:
    HEAD = "\033[1;36m"; OK = "\033[1;32m"; WARN = "\033[1;33m"
    CRIT = "\033[1;31m"; DIM = "\033[0;90m"; BOLD = "\033[1m"; Z = "\033[0m"

    @classmethod
    def disable(cls):
        for k in ("HEAD", "OK", "WARN", "CRIT", "DIM", "BOLD", "Z"):
            setattr(cls, k, "")


def _level_color(level):
    """Read colors at call time.

    A module-level dict captured ``C.CRIT`` at import, before ``--no-color``
    or a pipe called ``C.disable()``, so level labels stayed tinted.
    """
    return {
        "critical": C.CRIT, "high": C.WARN, "medium": C.WARN,
        "low": C.DIM, "info": C.DIM,
    }.get(level, "")


def render_console(endpoints, elapsed, violations=None):
    out = []
    for ep in endpoints:
        col = _level_color(ep.risk_level)
        out.append(f"\n{C.OK}[MCP]{C.Z} {C.BOLD}{sanitize_text(ep.url)}{C.Z}  "
                   f"{col}{ep.risk_level.upper()}{C.Z} (score {ep.risk_score})")
        if ep.aliases:
            out.append(f"    {C.DIM}aliases :{C.Z} {', '.join(sanitize_text(a) for a in ep.aliases)}")
        if ep.auth_required:
            out.append(f"    {C.DIM}server  :{C.Z} (authentication required - not enumerated)")
            a = ep.auth or {}
            if a.get("status") and a["status"] != "auth-required":
                line = f"    {C.DIM}auth    :{C.Z} {sanitize_text(a['status'])}"
                if a.get("scopes"):
                    line += f"  scopes={','.join(sanitize_text(s) for s in a['scopes'][:6])}"
                if "pkce" in a:
                    line += f"  pkce={'yes' if a.get('pkce') else 'no'}"
                out.append(line)
        else:
            out.append(f"    {C.DIM}server  :{C.Z} {sanitize_text(ep.server_name)}  "
                       f"v{sanitize_text(ep.server_version)}  "
                       f"proto={sanitize_text(ep.protocol)}  transport={sanitize_text(ep.transport)}")
            if ep.server_header or ep.powered_by:
                out.append(f"    {C.DIM}http    :{C.Z} {sanitize_text(ep.server_header)} "
                           f"{sanitize_text(ep.powered_by)}".rstrip())
            if ep.capabilities:
                out.append(f"    {C.DIM}caps    :{C.Z} "
                           f"{', '.join(sanitize_text(c) for c in ep.capabilities)}")
            if ep.session_id:
                out.append(f"    {C.DIM}session :{C.Z} {sanitize_text(ep.session_id)} "
                           f"{C.DIM}(correlator, not auth){C.Z}")
            if ep.instructions:
                snip = ep.instructions[:150] + ("…" if len(ep.instructions) > 150 else "")
                poison = f"  {C.CRIT}[POISONED]{C.Z}" if ep.instructions_poisoned else ""
                out.append(f"    {C.DIM}notes   :{C.Z} {sanitize_text(snip)}{poison}")
            out.append(f"    {C.DIM}tools   :{C.Z} {len(ep.tools)}")
            for t in ep.tools:
                tagstr = f" {C.DIM}[{','.join(t.tags)}]{C.Z}" if t.tags else ""
                flags = ""
                if t.poisoned:
                    flags += f"  {C.CRIT}<-- POISONED{C.Z}"
                if t.param_vulns:
                    classes = ",".join(sorted({pv["class"] for pv in t.param_vulns}))
                    flags += f"  {C.CRIT}<-- {sanitize_text(classes)}{C.Z}"
                elif t.injection_surface:
                    flags += (f"  {C.WARN}<-- free-form input "
                              f"({','.join(sanitize_text(p) for p in t.freeform_params)}){C.Z}")
                out.append(f"      - {sanitize_text(t.name)}{tagstr}{flags}")
            if ep.resources:
                out.append(f"    {C.DIM}resources:{C.Z} {len(ep.resources)} "
                           f"({', '.join(sanitize_text(r) for r in map(str, ep.resources[:5]))})")
            if ep.prompts:
                out.append(f"    {C.DIM}prompts :{C.Z} {len(ep.prompts)} "
                           f"({', '.join(sanitize_text(p) for p in map(str, ep.prompts[:5]))})")
        for f in ep.findings:
            mark = C.WARN
            if "POISON" in f or "injected" in f or "high-impact" in f or "injection surface" in f:
                mark = C.CRIT
            if "requires authentication" in f.lower() or "authenticated as" in f.lower():
                mark = C.OK
            out.append(f"    {mark}![{C.Z} {sanitize_text(f)}")
    crit = sum(1 for e in endpoints if e.risk_level == "critical")
    out.append(f"\n{C.HEAD}== {len(endpoints)} endpoint(s) in {elapsed:.1f}s "
               f"({crit} critical) =={C.Z}")
    if violations:
        out.append(f"\n{C.WARN}== policy: {len(violations)} violation(s) =={C.Z}")
        for v in violations:
            out.append(f"  {C.CRIT}![{C.Z} {v['rule']}: {sanitize_text(v['detail'])} "
                       f"{C.DIM}({sanitize_text(v['endpoint'])}){C.Z}")
    return "\n".join(out)


def render_json(endpoints, elapsed, scope, violations=None):
    return json.dumps({
        "tool": "mcpsweep", "version": __version__, "scope": scope,
        "elapsed_s": round(elapsed, 2), "endpoint_count": len(endpoints),
        "endpoints": [e.to_dict() for e in endpoints],
        "policy_violations": violations or [],
    }, indent=2)


def render_markdown(endpoints, elapsed, scope, violations=None):
    L = ["# MCP discovery report", "",
         f"- **scope:** `{scope}`", f"- **endpoints found:** {len(endpoints)}",
         f"- **scan time:** {elapsed:.1f}s", "",
         "| Endpoint | Server | Risk | Tools | Notable |", "|---|---|---|---|---|"]
    for ep in endpoints:
        notable = []
        if ep.auth_required:
            notable.append("auth required")
        if ep.instructions_poisoned:
            notable.append("poisoned instructions")
        if any(t.poisoned for t in ep.tools):
            notable.append("poisoned tool")
        if any(t.injection_surface for t in ep.tools):
            notable.append("injection surface")
        notable += sorted({tag for t in ep.tools for tag in t.tags
                           if tag in ("rce", "sql", "money", "destructive", "secret")})
        L.append(f"| `{sanitize_text(ep.url)}` | {sanitize_text(ep.server_name)} "
                 f"v{sanitize_text(ep.server_version)} | "
                 f"{ep.risk_level} ({ep.risk_score}) | {len(ep.tools)} | "
                 f"{sanitize_text(', '.join(notable) or '-')} |")
    L.append("")
    for ep in endpoints:
        if ep.auth_required:
            continue
        L.append(f"## {sanitize_text(ep.url)}")
        L.append(f"*{sanitize_text(ep.server_name)} v{sanitize_text(ep.server_version)} · "
                 f"proto {sanitize_text(ep.protocol)} · "
                 f"{sanitize_text(ep.transport)} · risk {ep.risk_level} ({ep.risk_score})*")
        L.append("")
        for f in ep.findings:
            L.append(f"- {sanitize_text(f)}")
        if ep.tools:
            L += ["", "| Tool | Risk tags | Poisoned | Free-form params |", "|---|---|---|---|"]
            for t in ep.tools:
                L.append(f"| `{sanitize_text(t.name)}` | {sanitize_text(', '.join(t.tags) or '-')} | "
                         f"{'⚠️ yes' if t.poisoned else 'no'} | "
                         f"{sanitize_text(', '.join(t.freeform_params) or '-')} |")
        L.append("")
    if violations:
        L += ["## Policy violations", "", "| Rule | Detail | Endpoint |", "|---|---|---|"]
        for v in violations:
            L.append(f"| `{v['rule']}` | {sanitize_text(v['detail'])} | `{sanitize_text(v['endpoint'])}` |")
        L.append("")
    return "\n".join(L)


def _headers_from_args(args):
    headers = {}
    for h in args.header or []:
        if ":" not in h or not h.split(":", 1)[0].strip():
            raise ValueError(f"invalid header {h!r} (expected 'Key: Value')")
        k, v = h.split(":", 1)
        headers[k.strip()] = v.strip()
    if args.bearer:
        headers["Authorization"] = f"Bearer {args.bearer}"
    return headers or None


def build_parser():
    p = argparse.ArgumentParser(
        prog="mcpsweep",
        description="Discover and fingerprint MCP-over-HTTP servers, enumerate their "
                    "tools, and flag risky or poisoned ones. Read-only (never calls a tool). "
                    "Subcommand: 'mcpsweep diff old.json new.json'.",
        epilog="example: mcpsweep 10.10.0.31 --ports 8090 --proxy http://127.0.0.1:8080",
    )
    p.add_argument("targets", nargs="*",
                   help="host(s), CIDR block(s), or full URL(s); e.g. 10.10.0.31, 10.10.0.0/28, "
                        "http://h:8090/mcp/api")
    p.add_argument("--target-file", "-iL",
                   help="targets file: one-per-line text (# comments) OR JSON "
                        "(array, {\"targets\":[...]}, or a prior mcpsweep report)")
    p.add_argument("--exclude", help="comma-separated hosts to skip")
    p.add_argument("--stdio", action="append", metavar="CMD",
                   help="spawn a stdio MCP server and scan it, e.g. --stdio \"npx -y @scope/mcp\" (repeatable)")
    p.add_argument("--include-stdio", action="store_true",
                   help="also spawn the stdio servers found in an mcpServers/servers config (-iL)")
    p.add_argument("--yes-run-untrusted", action="store_true",
                   help="required to spawn stdio servers - they run third-party code")
    p.add_argument("--stdio-timeout", type=float, default=20.0,
                   help="per-request timeout for stdio servers (default 20)")
    p.add_argument("--ports", default=",".join(map(str, DEFAULT_PORTS)),
                   help="ports/ranges, e.g. '8090,8000,9000-9010'")
    p.add_argument("--paths", default=",".join(DEFAULT_PATHS), help="comma-separated URL paths")
    p.add_argument("--scheme", choices=["http", "https", "both"], default="http")
    p.add_argument("--header", "-H", action="append", help="extra header 'Key: Value' (repeatable)")
    p.add_argument("--bearer", help="bearer token (adds Authorization: Bearer <token>)")
    p.add_argument("--proxy", help="route all traffic via a proxy, e.g. http://127.0.0.1:8080")
    p.add_argument("--insecure", "-k", action="store_true", help="skip TLS verification")
    p.add_argument("--timeout", type=float, default=8.0, help="per-request timeout seconds")
    p.add_argument("--concurrency", "-c", type=int, default=16, help="parallel probes")
    p.add_argument("--max-hosts", type=int, default=4096,
                   help="refuse when expanded hosts exceed N (0 = no limit; default 4096)")
    p.add_argument("--max-pages", type=int, default=32,
                   help="max nextCursor pages followed per list method (default 32)")
    p.add_argument("--connect-scan", action="store_true",
                   help="TCP-connect each host:port before probing paths; skip closed ports")
    p.add_argument("--connect-timeout", type=float, default=0.4,
                   help="timeout in seconds for --connect-scan (default 0.4)")
    p.add_argument("--full", action="store_true", help="also enumerate resources and prompts")
    p.add_argument("--no-transport-probe", action="store_true",
                   help="skip the read-only transport checks (DNS-rebinding, CORS, LAN exposure)")
    p.add_argument("--auth-probe", action="store_true",
                   help="for auth-gated servers, fetch OAuth metadata (RFC 9728/8414) and classify; implied by --full")
    p.add_argument("--deep", action="store_true",
                   help="deep analysis: classify parameter sinks, resource/prompt & annotation risks")
    p.add_argument("--read-resources", action="store_true",
                   help="also fetch resource contents and scan for secrets/injection (implies --deep; light-dynamic)")
    p.add_argument("--deep-max-bytes", type=int, default=65536,
                   help="max bytes read from each resources/read response (default 64K); "
                        "the body is not fetched past this cap")
    p.add_argument("--deep-max-resources", type=int, default=50, help="max resources fetched (default 50)")
    p.add_argument("--severity", choices=list(SEV_ORDER), help="only report endpoints at/above this level")
    p.add_argument("--fail-on", choices=list(SEV_ORDER),
                   help="exit code 2 if any endpoint is at/above this level (for CI)")
    p.add_argument("--baseline", metavar="FILE", help="evaluate the scan against a JSON baseline/policy")
    p.add_argument("--write-baseline", metavar="FILE",
                   help="write a baseline policy generated from this scan (bootstrap)")
    p.add_argument("--fail-on-policy", action="store_true", help="exit 4 if any baseline/policy violation")
    p.add_argument("--active", action="store_true",
                   help="CALL safe-read tools to VERIFY BOLA/secret exposure (needs --i-have-authorization)")
    p.add_argument("--active-all", action="store_true",
                   help="active-probe ALL tools, not just safe-read (dangerous; labs only)")
    p.add_argument("--i-have-authorization", action="store_true",
                   help="required ack to actually call tools in active mode")
    p.add_argument("--active-dry-run", action="store_true",
                   help="active mode: print what would be called, call nothing")
    p.add_argument("--active-max-calls", type=int, default=20, help="cap on tool calls in active mode (default 20)")
    p.add_argument("--active-log", metavar="FILE", help="write an audit log of every active tool call")
    p.add_argument("--format", "-f", choices=["text", "json", "md", "sarif", "html"], default="text")
    p.add_argument("--output", "-o", help="write report to a file instead of stdout")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--verbose", "-v", action="count", default=0,
                   help="explain probe misses: -v shows HTTP responses that weren't MCP, "
                        "-vv also shows connection errors")
    p.add_argument("--quiet", "-q", action="store_true", help="suppress live progress")
    p.add_argument("--version", "-V", action="version", version=f"mcpsweep {__version__}")
    return p


def _extract_targets(obj):
    """Pull target strings from a parsed JSON structure.

    Accepts, in order of preference:
      * a list of strings / objects with a "url" / "host" / "target" key
      * a {"targets": [...]} object
      * a prior mcpsweep report ({"endpoints": [{"url": ...}]}) to re-scan
      * an MCP client config ({"mcpServers": {name: {"url": ...}}}) - the format
        used by Claude Desktop / Cursor / Claude Code; stdio servers (no "url")
        are skipped since they are not HTTP-scannable.
    """
    def from_item(it):
        if isinstance(it, str):
            return it.strip()
        if isinstance(it, dict):
            return str(it.get("url") or it.get("host") or it.get("target") or "").strip()
        return ""

    if isinstance(obj, list):
        items = obj
    elif isinstance(obj, dict) and isinstance(obj.get("targets"), list):
        items = obj["targets"]
    elif isinstance(obj, dict) and isinstance(obj.get("endpoints"), list):
        items = obj["endpoints"]
    elif isinstance(obj, dict) and isinstance(obj.get("mcpServers"), dict):
        items = list(obj["mcpServers"].values())
    elif isinstance(obj, dict) and isinstance(obj.get("servers"), dict):
        items = list(obj["servers"].values())        # VS Code / others
    else:
        items = []
    return [t for t in (from_item(i) for i in items) if t]


def _extract_stdio(obj):
    """Pull stdio server specs (command/args/env) from an MCP client config."""
    specs = []
    for key in ("mcpServers", "servers"):
        block = obj.get(key) if isinstance(obj, dict) else None
        if isinstance(block, dict):
            for name, c in block.items():
                if isinstance(c, dict) and c.get("command") and not c.get("url"):
                    specs.append({"name": name, "command": c["command"],
                                  "args": c.get("args") or [], "env": c.get("env") or {}})
    return specs


def _read_config_stdio(path):
    try:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
    except OSError:
        return []
    if raw.lstrip()[:1] != "{":
        return []
    try:
        return _extract_stdio(json.loads(raw))
    except json.JSONDecodeError:
        return []


def _stdio_spec_from_cli(s):
    import shlex
    parts = shlex.split(s)
    if not parts:
        return None
    return {"name": None, "command": parts[0], "args": parts[1:], "env": {}}


def _read_target_file(path):
    with open(path, encoding="utf-8") as fh:
        raw = fh.read()
    if raw.lstrip()[:1] in "[{":                       # JSON array or object
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as e:
            raise SystemExit(f"error: {path} looks like JSON but failed to parse: {e}")
        return _extract_targets(obj)
    # plain text: one target per line, '#' comments
    out = []
    for line in raw.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "diff":
        return diff_main(argv[1:])
    if argv and argv[0] == "lint-config":
        return lint_config_main(argv[1:])

    args = build_parser().parse_args(argv)
    targets = list(args.targets)
    config_stdio = []
    if args.target_file:
        targets += _read_target_file(args.target_file)
        config_stdio = _read_config_stdio(args.target_file)

    stdio_specs = [s for s in (_stdio_spec_from_cli(x) for x in (args.stdio or [])) if s]
    if args.include_stdio:
        stdio_specs += config_stdio
    elif config_stdio:
        names = ", ".join(s["name"] for s in config_stdio)
        print(f"note: skipped {len(config_stdio)} stdio server(s) (use --include-stdio to scan): {names}",
              file=sys.stderr)
    stdio_refused = False
    if stdio_specs and not args.yes_run_untrusted:
        print("error: scanning stdio servers spawns third-party code; pass --yes-run-untrusted to proceed",
              file=sys.stderr)
        stdio_refused = True
        stdio_specs = []

    if not targets and not stdio_specs:
        if not stdio_refused:
            if args.target_file:
                print(f"error: no scannable targets found in {args.target_file}", file=sys.stderr)
            else:
                print("error: provide at least one target, --target-file, or --stdio", file=sys.stderr)
        return 2

    try:
        headers = _headers_from_args(args)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    try:
        ports = parse_ports(args.ports)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if args.max_hosts < 0:
        print("error: --max-hosts must be >= 0", file=sys.stderr)
        return 2
    if args.max_pages < 1:
        print("error: --max-pages must be >= 1", file=sys.stderr)
        return 2

    if args.no_color or args.format != "text" or not sys.stdout.isatty():
        C.disable()

    paths = [p if p.startswith("/") else "/" + p for p in args.paths.split(",") if p.strip()]
    schemes = ("http", "https") if args.scheme == "both" else (args.scheme,)
    exclude = {h.strip() for h in (args.exclude or "").split(",") if h.strip()}
    scope = f"{','.join(targets)} ports={args.ports} scheme={args.scheme}"

    if not args.quiet and args.format == "text":
        print(f"{C.HEAD}mcpsweep {__version__}{C.Z}  targets={len(targets)}  ports={len(ports)}  "
              f"paths={len(paths)}  proxy={args.proxy or 'off'}  "
              f"auth={'yes' if _sent_credentials(headers) else 'no'}",
              file=sys.stderr)

    def live(ep: MCPEndpoint):
        if not args.quiet and args.format == "text":
            tag = _level_color(ep.risk_level)
            print(f"  {C.OK}found{C.Z} {ep.url}  {tag}{ep.risk_level}{C.Z}  "
                  f"({len(ep.tools)} tools)", file=sys.stderr)

    def diag(url, status, reason):
        if args.verbose and args.format == "text":
            if status is not None or args.verbose >= 2:
                print(f"  {C.DIM}miss{C.Z} {sanitize_text(url)}: {sanitize_text(reason)}",
                      file=sys.stderr)

    t0 = time.time()
    try:
        endpoints = scan(targets, ports, paths, schemes, proxy=args.proxy, timeout=args.timeout,
                         concurrency=args.concurrency, insecure=args.insecure, full=args.full,
                         headers=headers, exclude=exclude, on_found=live, on_diag=diag,
                         auth_probe=(args.auth_probe or args.full),
                         deep=(args.deep or args.read_resources), read_resources=args.read_resources,
                         deep_max_bytes=args.deep_max_bytes, deep_max_resources=args.deep_max_resources,
                         transport_probe=not args.no_transport_probe,
                         max_hosts=args.max_hosts, max_list_pages=args.max_pages,
                         connect_scan=args.connect_scan, connect_timeout=args.connect_timeout)
    except HostLimitError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130

    if stdio_specs:
        from .stdio import probe_stdio
        if not args.quiet and args.format == "text":
            print(f"  {C.DIM}spawning {len(stdio_specs)} stdio server(s) - runs third-party code{C.Z}",
                  file=sys.stderr)
        for spec in stdio_specs:
            try:
                ep = probe_stdio(spec, timeout=args.stdio_timeout, full=args.full,
                                 deep=(args.deep or args.read_resources),
                                 max_pages=args.max_pages)
            except KeyboardInterrupt:
                break
            if ep:
                endpoints.append(ep)
                live(ep)
            elif not args.quiet and args.format == "text":
                print(f"  {C.WARN}stdio{C.Z} {spec.get('name') or spec['command']}: no MCP response",
                      file=sys.stderr)
        endpoints.sort(key=lambda e: (-e.risk_score, e.host, e.port, e.path))

    elapsed = time.time() - t0

    active_refused = False
    if args.active or args.active_all:
        tier = 2 if args.active_all else 1
        if not args.active_dry_run and not args.i_have_authorization:
            print("error: active mode calls tools on the target; pass --i-have-authorization "
                  "(or --active-dry-run to preview)", file=sys.stderr)
            active_refused = True
        else:
            from . import active as _active
            audit = [] if args.active_log else None
            if not args.quiet and args.format == "text":
                mode = "dry-run" if args.active_dry_run else ("tier2/all" if tier == 2 else "tier1/safe-read")
                print(f"  {C.WARN}active probing ({mode}) - calls tools on the target{C.Z}", file=sys.stderr)
            for ep in endpoints:
                if ep.auth_required or ep.transport == "stdio":
                    continue
                _active.run(ep, tier, args.proxy, args.timeout, args.insecure, headers,
                            args.active_max_calls, args.active_dry_run, audit)
            endpoints.sort(key=lambda e: (-e.risk_score, e.host, e.port, e.path))
            if args.active_log and audit is not None:
                try:
                    with open(args.active_log, "w", encoding="utf-8") as fh:
                        json.dump(audit, fh, indent=2)
                    print(f"wrote active audit log {args.active_log} ({len(audit)} calls)", file=sys.stderr)
                except OSError as e:
                    print(f"error: cannot write active log: {e}", file=sys.stderr)

    policy_violations = []
    if args.write_baseline:
        from . import policy as _policy
        try:
            with open(args.write_baseline, "w", encoding="utf-8") as fh:
                json.dump(_policy.write_baseline(endpoints), fh, indent=2)
            print(f"wrote baseline {args.write_baseline} ({len(endpoints)} servers)", file=sys.stderr)
        except OSError as e:
            print(f"error: cannot write baseline: {e}", file=sys.stderr)
    if args.baseline:
        from . import policy as _policy
        try:
            pol = _policy.load_policy(args.baseline)
        except Exception as e:
            print(f"error: cannot load baseline {args.baseline}: {e}", file=sys.stderr)
            return 2
        policy_violations = _policy.evaluate(endpoints, pol)

    if args.severity:
        thr = SEV_ORDER[args.severity]
        endpoints = [e for e in endpoints if SEV_ORDER.get(e.risk_level, 0) >= thr]

    if args.format == "json":
        out = render_json(endpoints, elapsed, scope, policy_violations)
    elif args.format == "md":
        out = render_markdown(endpoints, elapsed, scope, policy_violations)
    elif args.format == "sarif":
        out = _report.render_sarif(endpoints, scope, policy_violations)
    elif args.format == "html":
        out = _report.render_html(endpoints, scope, elapsed)
    else:
        out = render_console(endpoints, elapsed, policy_violations)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out + "\n")
        print(f"wrote {args.output} ({len(endpoints)} endpoints)", file=sys.stderr)
    else:
        print(out)

    if args.fail_on_policy and policy_violations:
        return 4
    if args.fail_on:
        thr = SEV_ORDER[args.fail_on]
        if any(SEV_ORDER.get(e.risk_level, 0) >= thr for e in endpoints):
            return 2
    if stdio_refused or active_refused:
        return 2
    return 0 if endpoints else 1


def diff_main(argv):
    p = argparse.ArgumentParser(prog="mcpsweep diff",
                                description="Compare two mcpsweep JSON reports (drift detection).")
    p.add_argument("old", help="older JSON report")
    p.add_argument("new", help="newer JSON report")
    p.add_argument("--format", "-f", choices=["text", "json"], default="text")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--fail-on-drift", action="store_true", help="exit 3 if any drift is found")
    a = p.parse_args(argv)
    d = _diff.diff_reports(a.old, a.new)
    if a.format == "json":
        print(json.dumps(d, indent=2))
    else:
        print(_diff.render_diff_text(d, color=not a.no_color and sys.stdout.isatty()))
    if a.fail_on_drift and _diff.has_drift(d):
        return 3
    return 0


def lint_config_main(argv):
    from . import configlint
    p = argparse.ArgumentParser(prog="mcpsweep lint-config",
                                description="Statically lint local MCP client config files for "
                                            "dangerous stdio definitions and plaintext secrets.")
    p.add_argument("files", nargs="+", help="config file(s): claude_desktop_config.json, mcp.json, ...")
    p.add_argument("--format", "-f", choices=["text", "json"], default="text")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--fail-on-findings", action="store_true", help="exit 4 if any finding")
    a = p.parse_args(argv)
    color = not a.no_color and sys.stdout.isatty()
    R = "\033[1;31m" if color else ""
    C = "\033[1;36m" if color else ""
    Z = "\033[0m" if color else ""
    results, total, failed = {}, 0, False
    for f in a.files:
        try:
            found = configlint.lint_config(f)
        except Exception as e:
            print(f"error: cannot lint {f}: {e}", file=sys.stderr)
            failed = True
            continue
        results[f] = found
        total += len(found)
    if a.format == "json":
        print(json.dumps(results, indent=2))
    else:
        for f, found in results.items():
            print(f"{C}== {f} =={Z}")
            if not found:
                print("  no issues")
            for x in found:
                print(f"  {R}![{Z} {sanitize_text(x['detail'])}")
    if a.fail_on_findings and total:
        return 4
    # A file that could not be read or parsed was not checked: never report clean.
    return 2 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
