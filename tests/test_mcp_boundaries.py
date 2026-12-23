"""Defensive regression fixtures for MCP framing, path handling, and worker isolation."""

from __future__ import annotations

import io
import json
import sys
import tomllib
from pathlib import Path

import pytest

from pyanvil.breakers import scan_source_tree
from pyanvil.cli import main
from pyanvil.mcp_server import handle_mcp_request, serve_mcp_stdio
from pyanvil.target_loader import build_scrubbed_env


def _call(name: str, **args: object) -> dict:
    return {
        "jsonrpc": "2.0",
        "method": "tools/call",
        "id": "check",
        "params": {"name": name, "arguments": args},
    }


def test_stdio_rejects_invalid_ids_duplicate_keys_and_nonfinite_numbers(monkeypatch) -> None:
    def unexpected(*args, **kwargs):
        pytest.fail("Notification or invalid input executed a tool")

    monkeypatch.setattr("pyanvil.mcp_server._execute_tool", unexpected)
    request = _call("pyanvil_scan_source", target=".")
    request.pop("id")
    lines = [
        json.dumps(request),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        *(json.dumps({**request, "id": i}) for i in [None, False, 1.0, {}, []]),
        '{"jsonrpc":"2.0","method":"notifications/initialized","id":null}',
        '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"x":1,"x":2}}',
        '{"jsonrpc":"2.0","method":"ping","id":NaN}',
        '{"jsonrpc":"2.0","method":"ping","id":1e999}',
        "x" * 140000 + json.dumps({**request, "id": "tail"}),
        '{"jsonrpc":"2.0","id":0,"method":"ping"}',
    ]
    out = io.StringIO()
    serve_mcp_stdio(io.StringIO("\n".join(lines)), out)
    responses = [json.loads(line) for line in out.getvalue().splitlines()]
    assert len(responses) == len(lines) - 2
    assert all(r["id"] is None and r["error"]["code"] == -32600 for r in responses[:-1])
    assert responses[-1] == {"jsonrpc": "2.0", "id": 0, "result": {}}


def test_protocol_negotiation_and_tool_errors() -> None:
    req = {"jsonrpc": "2.0", "method": "initialize", "id": "init"}
    for version in ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "unknown"):
        response = handle_mcp_request({**req, "params": {"protocolVersion": version}})
        assert response["result"]["protocolVersion"] == (
            version if version != "unknown" else "2025-11-25"
        )
    assert handle_mcp_request({**req, "params": None})["error"]["code"] == -32602
    assert handle_mcp_request(_call("unknown"))["error"]["code"] == -32602
    for args in ({"fn": "app:step", "setpoint": False}, {"fn": "app:step", "python": "other"}):
        req = _call("pyanvil_verify_control_law", **args)
        result = handle_mcp_request(req, enable_execution=True)["result"]
        assert result["isError"] is True
        detail = result["content"][0]["text"]
        assert "Argument" in detail or "Unexpected" in detail


def test_mcp_strict_envelope_and_sanitized_errors(tmp_path) -> None:
    request = _call("pyanvil_scan_source", target="private-input.py")
    for fields in ({"extra": 1}, {"arguments": None}, {"arguments": []}, {"_meta": "bad"}):
        malformed = {**request, "params": {**request["params"], **fields}}
        assert handle_mcp_request(malformed)["error"]["code"] == -32602
    request["params"]["_meta"] = {}
    result = handle_mcp_request(request, workspace_root=tmp_path)["result"]
    assert result["isError"] is True
    assert "private-input" not in result["content"][0]["text"]


def test_stdio_utf8_and_frame_size_excluding_newline(monkeypatch) -> None:
    frame = '{"jsonrpc":"2.0","method":"ping","id":"\u2605"}'.ljust(65536).encode()
    raw = b'{"jsonrpc":"2.0","method":"ping","id":"\xff"}\n' + frame + b"\r\n"
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw), encoding="ascii"))
    out = io.StringIO()
    serve_mcp_stdio(outstream=out)
    invalid, valid = [json.loads(line) for line in out.getvalue().splitlines()]
    assert invalid["error"]["code"] == -32700
    assert valid == {"jsonrpc": "2.0", "result": {}, "id": "\u2605"}


def test_mcp_defaults_to_cwd_and_requires_operator_execution_opt_in(tmp_path, monkeypatch) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "outside.py").write_text("x = 1", encoding="utf-8")
    (root / "inside.py").write_text("x = 1", encoding="utf-8")
    monkeypatch.chdir(root)
    outside = _call("pyanvil_scan_source", target="../outside.py")
    assert handle_mcp_request(outside)["result"]["isError"] is True
    monkeypatch.chdir(tmp_path)
    inside = _call("pyanvil_scan_source", target="inside.py")
    assert handle_mcp_request(inside, workspace_root=root)["result"]["isError"] is False
    req = _call("pyanvil_probe_asgi", app="inside:app")
    result = handle_mcp_request(req, workspace_root=root)["result"]
    assert result["isError"] is True
    assert "--enable-execution" in result["content"][0]["text"]


def test_linked_ancestor_and_interior_directory_rejected(tmp_path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "other"
    outside.mkdir()
    (outside / "app.py").write_text("async def f(): time.sleep(1)", encoding="utf-8")
    alias = root / "linked"
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(outside), str(alias))
    else:
        alias.symlink_to(outside, target_is_directory=True)
    try:
        assert scan_source_tree(root) == []
        with pytest.raises(ValueError, match="symlinked"):
            scan_source_tree(alias / "app.py")
        with pytest.raises(ValueError, match="symlinked"):
            main(["mcp", "--workspace-root", str(alias)])
        for target in ("linked", "linked/app.py"):
            req = _call("pyanvil_scan_source", target=target)
            assert handle_mcp_request(req, workspace_root=root)["result"]["isError"] is True
    finally:
        if sys.platform == "win32":
            alias.rmdir()
        else:
            alias.unlink()


def test_ratchet_replay_keeps_function_specs_inside_workspace(tmp_path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "app.py").write_text("app = object()", encoding="utf-8")
    (tmp_path / "outside.py").write_text("fn = str", encoding="utf-8")
    lock = root / "lock.json"
    req = _call("pyanvil_ratchet_check", app="app:app", lockfile="lock.json")
    for target in ("../outside.py:fn", "json:loads", "app:app"):
        lock.write_text(json.dumps({"functions": [{"target": target}]}), encoding="utf-8")
        result = handle_mcp_request(req, workspace_root=root, enable_execution=True)["result"]
        assert result["isError"] is (target != "app:app")


def test_operator_interpreter_and_worker_bootstrap(tmp_path, monkeypatch, capsys) -> None:
    root = tmp_path / "workspace"
    package = root / "sample"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "app.py").write_text(
        "import os, sys\n"
        "from fastapi import FastAPI\n"
        "if not sys.flags.isolated or 'PYTHONPATH' in os.environ or 'TEST_CANARY' in os.environ:\n"
        "    raise RuntimeError('Unexpected worker environment')\n"
        "print('application chatter', end='')\n"
        "app = FastAPI()\n",
        encoding="utf-8",
    )
    (root / "pyanvil.py").write_text("raise RuntimeError('shadowed worker')", encoding="utf-8")
    (tmp_path / "sitecustomize.py").write_text(
        "raise SystemExit('unexpected startup hook')", encoding="utf-8"
    )
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    monkeypatch.setenv("TEST_CANARY", "synthetic")
    assert {"PYTHONPATH", "TEST_CANARY"}.isdisjoint(build_scrubbed_env())
    request = _call("pyanvil_probe_asgi", app="sample.app:app")
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(request)))
    args = ["--python", sys.executable]
    assert main(["mcp", "--workspace-root", str(root), "--enable-execution", *args]) == 0
    response = json.loads(capsys.readouterr().out)
    assert response["result"]["isError"] is False
    monkeypatch.chdir(root)
    assert main(["probe", "--app", "sample.app:app", "--ci-gate", *args]) == 0


def test_registry_starts_packaged_server() -> None:
    root = Path(__file__).parents[1]
    config = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))
    project = config["project"]
    manifest = json.loads((root / "server.json").read_bytes())
    (package,) = manifest["packages"]
    assert package["identifier"] == project["name"] == "sirwonka-pyanvil"
    assert package["identifier"] in project["scripts"]
    assert package["transport"] == {"type": "stdio"}
    assert package["packageArguments"] == [{"type": "positional", "value": "mcp"}]
    assert manifest["version"] == project["version"] == package["version"]
    assert f"mcp-name: {manifest['name']}" in (root / "README.md").read_text("utf-8")
    skill = (root / "skills" / "pyanvil" / "SKILL.md").read_text("utf-8")
    assert f'version: "{project["version"]}"' in skill.split("---", 2)[1]
