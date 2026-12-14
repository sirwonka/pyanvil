"""Tests for CLI commands, SARIF 2.1.0 output, and stdio JSON-RPC 2.0 MCP server."""

from __future__ import annotations

import io
import json
from pathlib import Path

from pyanvil.cli import main as cli_main
from pyanvil.mcp_server import serve_mcp_stdio
from pyanvil.models import AuditFinding
from pyanvil.sarif import findings_to_sarif


def test_sarif_schema_structure() -> None:
    findings = [
        AuditFinding(
            rule_id="PYA-SEC-001",
            severity="error",
            title="Unauthenticated cost route",
            message="POST /api/ai/generate returned 200 without auth.",
            file_path="app.py",
            line=12,
            remediation="Add auth dependency.",
        )
    ]
    doc = findings_to_sarif(findings)
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["tool"]["driver"]["name"] == "pyanvil"
    assert doc["runs"][0]["results"][0]["ruleId"] == "PYA-SEC-001"
    assert (
        doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"]
        == 12
    )


def test_cli_scan_ci_gate_and_sarif(tmp_path: Path) -> None:
    bad = tmp_path / "bad.py"
    bad.write_text("import time\nasync def f():\n    time.sleep(1)\n", encoding="utf-8")
    sarif_out = tmp_path / "out.sarif"

    rc_fail = cli_main(["scan", "--target", str(tmp_path), "--sarif", str(sarif_out), "--ci-gate"])
    assert rc_fail == 1
    assert sarif_out.is_file()
    parsed = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert len(parsed["runs"][0]["results"]) == 1

    bad.write_text(
        "import asyncio\nasync def f():\n    await asyncio.sleep(0.01)\n", encoding="utf-8"
    )
    rc_pass = cli_main(["scan", "--target", str(tmp_path), "--ci-gate"])
    assert rc_pass == 0


def test_mcp_stdio_roundtrip_all_tools(tmp_path: Path) -> None:
    app_file = tmp_path / "sample_app.py"
    app_file.write_text(
        (
            "import math\n"
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n\n"
            "@app.get('/items')\n"
            "async def items():\n"
            "    return {'ok': True, 'count': 1}\n\n"
            "@app.post('/api/ai/generate')\n"
            "async def gen():\n"
            "    return {'spent': 1}\n\n"
            "def v3_step(state, d):\n"
            "    b = int(state.get('b', 4096))\n"
            "    cd = int(state.get('cd', 0))\n"
            "    fh = 0.25 * d + 0.75 * float(state.get('fh', 0.0))\n"
            "    if cd > 0: cd -= 1\n"
            "    elif fh > 0.02: b, cd = max(256, math.floor(0.8 * b)), 5\n"
            "    elif b != 4096:\n"
            "        step = (\n"
            "            math.ceil(0.55 * (4096 - b)) if b < 4096 "
            "else math.floor(0.55 * (4096 - b))\n"
            "        )\n"
            "        b = 4096 if abs(4096 - (b + step)) <= 16 else (b + step)\n"
            "        cd = 1\n"
            "    return float(b), {'b': b, 'cd': cd, 'fh': fh}\n"
        ),
        encoding="utf-8",
    )

    # Lock routes first via CLI
    lock_file = tmp_path / "pyanvil.lock.json"
    assert (
        cli_main(["ratchet", "lock", "--app", f"{app_file}:app", "--lockfile", str(lock_file)]) == 0
    )

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "pyanvil_scan_source", "arguments": {"target": str(tmp_path)}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "pyanvil_probe_asgi", "arguments": {"app": f"{app_file}:app"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "pyanvil_ratchet_check",
                "arguments": {"app": f"{app_file}:app", "lockfile": str(lock_file)},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "pyanvil_verify_control_law",
                "arguments": {"fn": f"{app_file}:v3_step", "setpoint": 4096.0},
            },
        },
    ]

    in_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    out_buf = io.StringIO()
    serve_mcp_stdio(in_buf, out_buf)

    responses = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
    assert len(responses) == 6  # notification produces no response
    assert responses[0]["result"]["serverInfo"]["name"] == "pyanvil"
    assert len(responses[1]["result"]["tools"]) == 4

    scan_payload = json.loads(responses[2]["result"]["content"][0]["text"])
    assert scan_payload["passed"] is True

    probe_payload = json.loads(responses[3]["result"]["content"][0]["text"])
    assert probe_payload["passed"] is False  # caught unauthed /api/ai/generate

    ratchet_payload = json.loads(responses[4]["result"]["content"][0]["text"])
    assert ratchet_payload["passed"] is True

    ctrl_payload = json.loads(responses[5]["result"]["content"][0]["text"])
    assert ctrl_payload["passed"] is True
