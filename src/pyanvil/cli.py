"""PyAnvil CLI entrypoint for CI gates, local audits, benchmarks, and MCP serving."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from pyanvil.breakers import probe_asgi_security, scan_source_tree
from pyanvil.mcp_server import serve_mcp_stdio
from pyanvil.models import AuditFinding
from pyanvil.ratchet import check_asgi_ratchet, lock_asgi_routes
from pyanvil.sarif import write_sarif
from pyanvil.target_loader import load_symbol, workspace_path


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, BaseModel):
        path.write_text(data.model_dump_json(indent=2), encoding="utf-8")
    else:
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _emit_findings(
    findings: list[AuditFinding],
    sarif_path: str | None,
    json_path: str | None,
    ci_gate: bool,
) -> int:
    if sarif_path:
        write_sarif(findings, Path(sarif_path))
    if json_path:
        _write_json(Path(json_path), [f.model_dump() for f in findings])

    errors = [f for f in findings if f.severity == "error"]
    for f in findings:
        print(f"[{f.severity.upper()}] {f.rule_id} ({f.file_path}:{f.line}): {f.message}")
    if not findings:
        print("[PASS] Zero issues detected.")
    return 1 if (ci_gate and errors) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pyanvil", description="Deterministic Python Last-30% & Speed Gate"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser(
        "scan", help="AST scan Python source for async blockers, N+1 loops, and SQL flaws"
    )
    p_scan.add_argument("--target", required=True, help="Directory or Python file to scan")
    p_scan.add_argument("--sarif", help="Write SARIF 2.1.0 report to path")
    p_scan.add_argument("--json", help="Write JSON findings to path")
    p_scan.add_argument(
        "--ci-gate", action="store_true", help="Exit 1 if any error-severity finding occurs"
    )

    p_probe = sub.add_parser(
        "probe", help="Probe FastAPI/ASGI app for 4-hole SaaS security & 500 crashes"
    )
    p_probe.add_argument(
        "--app", required=True, help="Target app spec ('module:app' or 'file.py:app')"
    )
    p_probe.add_argument("--python", help="Optional Python executable for isolated cross-venv run")
    p_probe.add_argument("--sarif", help="Write SARIF 2.1.0 report to path")
    p_probe.add_argument("--json", help="Write JSON findings to path")
    p_probe.add_argument(
        "--ci-gate", action="store_true", help="Exit 1 if any error-severity finding occurs"
    )

    p_ratchet = sub.add_parser(
        "ratchet", help="Lock or verify behavioral ASGI route & function contracts"
    )
    r_sub = p_ratchet.add_subparsers(dest="ratchet_cmd", required=True)

    p_rlock = r_sub.add_parser("lock", help="Lock current working routes into a ratchet lockfile")
    p_rlock.add_argument(
        "--app", required=True, help="Target app spec ('module:app' or 'file.py:app')"
    )
    p_rlock.add_argument("--lockfile", default="pyanvil.lock.json", help="Output lockfile path")

    p_rcheck = r_sub.add_parser("check", help="Replay lockfile and fail on behavioral regressions")
    p_rcheck.add_argument(
        "--app", required=True, help="Target app spec ('module:app' or 'file.py:app')"
    )
    p_rcheck.add_argument("--lockfile", default="pyanvil.lock.json", help="Lockfile path")
    p_rcheck.add_argument("--sarif", help="Write SARIF 2.1.0 report to path")
    p_rcheck.add_argument(
        "--ci-gate", action="store_true", help="Exit 1 if any regression is detected"
    )

    p_bench = sub.add_parser(
        "bench", help="Execute a Spec-to-Benchmark callable returning Hotpath/Controller result"
    )
    p_bench.add_argument(
        "--spec", required=True, help="Callable spec ('module:run_spec' or 'file.py:run_spec')"
    )
    p_bench.add_argument("--json", help="Write JSON result to path")
    p_bench.add_argument(
        "--ci-gate", action="store_true", help="Exit 1 if benchmark contract fails"
    )

    p_mcp = sub.add_parser("mcp", help="Start stdio JSON-RPC 2.0 MCP server for AI coding agents")
    p_mcp.add_argument(
        "--enable-execution", action="store_true", help="Allow running trusted workspace code"
    )
    p_mcp.add_argument("--python", help="Path of the trusted Python interpreter for MCP workers")
    p_mcp.add_argument(
        "--workspace-root",
        default=None,
        help="Restrict MCP file/module paths to workspace root (defaults to current directory)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        findings = scan_source_tree(Path(args.target))
        return _emit_findings(findings, args.sarif, args.json, args.ci_gate)

    if args.command == "probe":
        if args.python:
            from pyanvil.target_loader import run_isolated_worker

            payload = run_isolated_worker(
                "probe_asgi", {"app": args.app}, python_executable=args.python
            )
            findings = [AuditFinding.model_validate(item) for item in payload["findings"]]
        else:
            app = load_symbol(args.app)
            findings = probe_asgi_security(app)
        return _emit_findings(findings, args.sarif, args.json, args.ci_gate)

    if args.command == "ratchet":
        app = load_symbol(args.app)
        if args.ratchet_cmd == "lock":
            lock = lock_asgi_routes(app, Path(args.lockfile))
            print(f"[LOCKED] {len(lock.routes)} route(s) written to {args.lockfile}")
            return 0
        res = check_asgi_ratchet(app, Path(args.lockfile))
        print(
            f"[RATCHET] checked_routes={res.checked_routes} "
            f"checked_functions={res.checked_functions} passed={res.passed}"
        )
        return _emit_findings(res.findings, args.sarif, None, args.ci_gate)

    if args.command == "bench":
        spec_fn = load_symbol(args.spec)
        result = spec_fn()
        if args.json:
            _write_json(Path(args.json), result)
        passed = bool(
            getattr(
                result, "passed", result.get("passed", False) if isinstance(result, dict) else False
            )
        )
        findings = list(
            getattr(
                result, "findings", result.get("findings", []) if isinstance(result, dict) else []
            )
        )
        print(f"[BENCH] passed={passed}")
        for f in findings:
            msg = f.message if isinstance(f, AuditFinding) else str(f)
            print(f"[FAIL] {msg}")
        return 1 if (args.ci_gate and not passed) else 0

    if args.command == "mcp":
        ws_root = workspace_path(Path("."), Path(args.workspace_root or "."))
        if not ws_root.is_dir():
            parser.error("--workspace-root must be a directory")
        serve_mcp_stdio(
            workspace_root=ws_root,
            enable_execution=args.enable_execution,
            python_executable=args.python,
        )
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
