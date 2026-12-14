"""Zero-dependency JSON-RPC 2.0 stdio MCP server for AI coding agents."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from pyanvil import __version__
from pyanvil.breakers import probe_asgi_security, scan_source_tree
from pyanvil.hotpath import verify_control_law
from pyanvil.ratchet import check_asgi_ratchet
from pyanvil.target_loader import load_symbol

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "pyanvil_scan_source",
        "description": (
            "Scan a Python codebase via AST for async event-loop blockers (time.sleep, requests), "
            "N+1 loop queries, unscoped destructive SQL, and f-string SQL injection."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Path to Python file or directory."}
            },
            "required": ["target"],
        },
    },
    {
        "name": "pyanvil_probe_asgi",
        "description": (
            "Probe a FastAPI/ASGI app in-memory for unauthenticated bill-burner/cost routes, "
            "cross-tenant IDOR access, and boundary edge-case 500 traceback leaks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {
                    "type": "string",
                    "description": "Target ASGI app as 'module:attr' or 'file.py:attr'.",
                }
            },
            "required": ["app"],
        },
    },
    {
        "name": "pyanvil_ratchet_check",
        "description": (
            "Replay locked behavioral route & function contracts from a pyanvil.lock.json file "
            "to detect AI-introduced regressions, dropped JSON fields, or latency spikes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {
                    "type": "string",
                    "description": "Target ASGI app as 'module:attr' or 'file.py:attr'.",
                },
                "lockfile": {"type": "string", "description": "Path to pyanvil.lock.json."},
            },
            "required": ["app", "lockfile"],
        },
    },
    {
        "name": "pyanvil_verify_control_law",
        "description": (
            "Falsify a discrete-time controller step function under bursty disturbance for "
            "hysteresis deadlock, limit-cycle hunting, overshoot, and settling time."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "fn": {"type": "string", "description": "Target callable as 'module:step_fn'."},
                "setpoint": {"type": "number", "default": 4096.0},
                "max_overshoot_pct": {"type": "number", "default": 30.0},
                "max_settling_ticks": {"type": "integer", "default": 15},
            },
            "required": ["fn"],
        },
    },
]


def _execute_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "pyanvil_scan_source":
        findings = scan_source_tree(Path(str(args["target"])))
        return {
            "passed": not any(f.severity == "error" for f in findings),
            "finding_count": len(findings),
            "findings": [f.model_dump() for f in findings],
        }
    if name == "pyanvil_probe_asgi":
        app = load_symbol(str(args["app"]))
        findings = probe_asgi_security(app)
        return {
            "passed": not any(f.severity == "error" for f in findings),
            "finding_count": len(findings),
            "findings": [f.model_dump() for f in findings],
        }
    if name == "pyanvil_ratchet_check":
        app = load_symbol(str(args["app"]))
        res = check_asgi_ratchet(app, Path(str(args["lockfile"])))
        return res.model_dump()
    if name == "pyanvil_verify_control_law":
        fn = load_symbol(str(args["fn"]))
        res = verify_control_law(
            fn,
            setpoint=float(args.get("setpoint", 4096.0)),
            max_overshoot_pct=float(args.get("max_overshoot_pct", 30.0)),
            max_settling_ticks=int(args.get("max_settling_ticks", 15)),
        )
        return res.model_dump()
    raise ValueError(f"Unknown MCP tool: {name}")


def handle_mcp_request(req: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP message and return a response dict."""
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "pyanvil", "version": __version__},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}
    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        tool_args = dict(params.get("arguments") or {})
        try:
            payload = _execute_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "isError": not bool(payload.get("passed", True)),
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Tool execution error: {exc}"}],
                    "isError": True,
                },
            }

    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_mcp_stdio(instream: TextIO | None = None, outstream: TextIO | None = None) -> None:
    """Run newline-delimited JSON-RPC 2.0 MCP server loop on stdin/stdout."""
    fin = instream or sys.stdin
    fout = outstream or sys.stdout
    for raw_line in fin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            fout.write(json.dumps(err_resp) + "\n")
            fout.flush()
            continue

        resp = handle_mcp_request(req)
        if resp is not None:
            fout.write(json.dumps(resp) + "\n")
            fout.flush()
