"""Hardened zero-SDK JSON-RPC 2.0 stdio MCP server with MCP tool annotations & env scrubbing."""

from __future__ import annotations

import io
import json
import math
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any, TextIO

from pyanvil import __version__
from pyanvil.breakers import scan_source_tree
from pyanvil.target_loader import WorkspaceError, run_isolated_worker, workspace_path

MAX_RPC_LINE_CHARS = 65536
PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "pyanvil_scan_source",
        "title": "AST Source & SQL Security Scanner",
        "description": "AST scan Python code for async blockers, N+1 queries, and unsafe SQL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Path to Python file or directory.",
                }
            },
            "required": ["target"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "AST Source & SQL Security Scanner",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "pyanvil_probe_asgi",
        "title": "In-Memory ASGI 4-Hole Security Prober",
        "description": "Probe trusted ASGI apps with writes. Requires --enable-execution.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {
                    "type": "string",
                    "minLength": 3,
                    "description": "Target ASGI app as 'module:attr' or 'file.py:attr'.",
                },
            },
            "required": ["app"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "In-Memory ASGI 4-Hole Security Prober",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    },
    {
        "name": "pyanvil_ratchet_check",
        "title": "Behavioral Lockfile Regression Check",
        "description": "Replay trusted routes and functions. Requires --enable-execution.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {
                    "type": "string",
                    "minLength": 3,
                    "description": "Target ASGI app as 'module:attr' or 'file.py:attr'.",
                },
                "lockfile": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Path to pyanvil.lock.json.",
                },
            },
            "required": ["app", "lockfile"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Behavioral Lockfile Regression Check",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    },
    {
        "name": "pyanvil_verify_control_law",
        "title": "Discrete-Time Control-Law Falsifier",
        "description": "Run a trusted controller under load. Requires --enable-execution.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "fn": {
                    "type": "string",
                    "minLength": 3,
                    "description": "Target callable as 'module:step_fn' or 'file.py:step_fn'.",
                },
                "setpoint": {"type": "number", "default": 4096.0},
                "max_overshoot_pct": {"type": "number", "default": 30.0},
                "max_settling_ticks": {"type": "integer", "default": 15},
            },
            "required": ["fn"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Discrete-Time Control-Law Falsifier",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    },
]

_TOOLS_BY_NAME: dict[str, dict[str, Any]] = {t["name"]: t for t in MCP_TOOLS}


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Non-finite number")
    return number


def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


class ToolInputError(ValueError):
    """An input error safe to report without echoing untrusted strings."""


def _validate_tool_args(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
    schema = _TOOLS_BY_NAME[tool_name]["inputSchema"]
    props: dict[str, dict[str, Any]] = schema["properties"]
    required = set(schema.get("required", []))

    extra = set(args.keys()) - set(props.keys())
    if extra:
        raise ToolInputError("Unexpected tool argument")
    missing = required - set(args.keys())
    if missing:
        raise ToolInputError(f"Missing required argument(s): {', '.join(sorted(missing))}")

    for key, val in args.items():
        expected = props[key].get("type")
        if expected == "string":
            min_len = int(props[key].get("minLength", 0))
            if not isinstance(val, str) or len(val.strip()) < min_len:
                raise ToolInputError(f"Argument '{key}' must be a non-empty string")
        elif expected == "number":
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise ToolInputError(f"Argument '{key}' must be a number")
        elif expected == "integer":
            if isinstance(val, bool) or not isinstance(val, int):
                raise ToolInputError(f"Argument '{key}' must be an integer")
    return args


def _execute_tool(
    name: str,
    args: dict[str, Any],
    workspace_root: Path | None = None,
    enable_execution: bool = False,
    python_executable: str | None = None,
) -> dict[str, Any]:
    workspace_root = workspace_root or Path.cwd()
    if name == "pyanvil_scan_source":
        target_path = workspace_path(Path(args["target"]), workspace_root)
        if target_path.is_file() and target_path.suffix != ".py":
            raise ToolInputError("Expected a Python source file or directory")
        findings = scan_source_tree(target_path)
        return {
            "passed": not any(f.severity == "error" for f in findings),
            "finding_count": len(findings),
            "findings": [f.model_dump() for f in findings],
        }

    if not enable_execution:
        raise ToolInputError("Dynamic tools require operator opt-in via --enable-execution")
    if name == "pyanvil_probe_asgi":
        return run_isolated_worker(
            "probe_asgi",
            {"app": str(args["app"])},
            python_executable=python_executable,
            workspace_root=workspace_root,
        )
    if name == "pyanvil_ratchet_check":
        lock_path = workspace_path(Path(args["lockfile"]), workspace_root)
        if not lock_path.is_file():
            raise ToolInputError("Expected a regular lockfile")
        return run_isolated_worker(
            "ratchet_check",
            {"app": str(args["app"]), "lockfile": str(lock_path)},
            python_executable=python_executable,
            workspace_root=workspace_root,
        )
    if name == "pyanvil_verify_control_law":
        return run_isolated_worker(
            "verify_control_law",
            {
                "fn": str(args["fn"]),
                "setpoint": float(args.get("setpoint", 4096.0)),
                "max_overshoot_pct": float(args.get("max_overshoot_pct", 30.0)),
                "max_settling_ticks": int(args.get("max_settling_ticks", 15)),
            },
            python_executable=python_executable,
            workspace_root=workspace_root,
        )
    raise ValueError(f"Unknown MCP tool: {name}")


def handle_mcp_request(
    req: Any,
    *,
    workspace_root: Path | None = None,
    enable_execution: bool = False,
    python_executable: str | None = None,
) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP message and return a response dict."""
    if (
        not isinstance(req, dict)
        or req.get("jsonrpc") != "2.0"
        or not isinstance(req.get("method"), str)
        or ("id" in req and type(req["id"]) not in (int, str))
    ):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request"},
        }

    if "id" not in req:
        return None

    req_id = req["id"]
    method = req["method"]
    raw_params = req.get("params", {})
    if not isinstance(raw_params, dict):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": "Expected object parameters"},
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        version = raw_params.get("protocolVersion")
        if version not in PROTOCOL_VERSIONS:
            version = PROTOCOL_VERSIONS[-1]
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "pyanvil", "version": __version__},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}
    if method == "tools/call":
        if (
            set(raw_params) - {"name", "arguments", "_meta"}
            or not isinstance(raw_params.get("arguments", {}), dict)
            or not isinstance(raw_params.get("_meta", {}), dict)
        ):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid tools/call parameters"},
            }
        tool_name = raw_params.get("name")
        if not isinstance(tool_name, str) or tool_name not in _TOOLS_BY_NAME:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Missing or unknown tool name"},
            }
        sink_out, sink_err = io.StringIO(), io.StringIO()
        try:
            tool_args = _validate_tool_args(tool_name, raw_params.get("arguments", {}))
            with redirect_stdout(sink_out), redirect_stderr(sink_err):
                payload = _execute_tool(
                    tool_name,
                    tool_args,
                    workspace_root=workspace_root,
                    enable_execution=enable_execution,
                    python_executable=python_executable,
                )
                report = json.dumps(payload, indent=2, allow_nan=False)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": report}],
                    "isError": False,  # A completed report can contain failed checks.
                },
            }
        except Exception as exc:
            detail = (
                str(exc) if isinstance(exc, (ToolInputError, WorkspaceError))
                else "Check target paths, syntax, dependencies and worker configuration"
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Tool execution error: {detail}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": "Method not found"},
    }


def serve_mcp_stdio(
    instream: TextIO | None = None,
    outstream: TextIO | None = None,
    *,
    workspace_root: Path | None = None,
    enable_execution: bool = False,
    python_executable: str | None = None,
) -> None:
    """Run newline-delimited JSON-RPC 2.0 MCP server loop on stdin/stdout."""
    fin = instream or sys.stdin
    fout = outstream or sys.stdout
    if instream is None and isinstance(fin, io.TextIOWrapper):
        fin.reconfigure(encoding="utf-8", errors="surrogateescape")
    while raw_line := fin.readline(MAX_RPC_LINE_CHARS + 2):
        if len(raw_line.removesuffix("\n").removesuffix("\r")) > MAX_RPC_LINE_CHARS:
            while raw_line and not raw_line.endswith("\n"):
                raw_line = fin.readline(MAX_RPC_LINE_CHARS + 2)
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Request exceeds 65536 characters"},
            }
            fout.write(json.dumps(err_resp) + "\n")
            fout.flush()
            continue
        line = raw_line.strip()
        if not line:
            continue
        try:
            line.encode("utf-8")  # Reject any invalid input bytes preserved by surrogateescape.
            req = json.loads(
                line,
                object_pairs_hook=unique_keys,
                parse_float=_finite_float,
                parse_constant=_finite_float,
            )
        except (json.JSONDecodeError, UnicodeError, RecursionError):
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
            fout.write(json.dumps(err_resp) + "\n")
            fout.flush()
            continue
        except ValueError:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid JSON value or duplicate key"},
            }
            fout.write(json.dumps(err_resp) + "\n")
            fout.flush()
            continue

        resp = handle_mcp_request(
            req,
            workspace_root=workspace_root,
            enable_execution=enable_execution,
            python_executable=python_executable,
        )
        if resp is not None:
            fout.write(json.dumps(resp) + "\n")
            fout.flush()
