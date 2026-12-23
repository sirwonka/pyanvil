"""Engine 1: Deterministic Behavioral Regression Ratchet for ASGI routes & Python functions."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

from pyanvil.models import (
    AuditFinding,
    FunctionCase,
    FunctionContract,
    RatchetLockfile,
    RatchetVerifyResult,
    RouteContract,
)
from pyanvil.target_loader import asgi_lifespan_client, load_symbol, workspace_path

_DISCOVERY_EXCLUSIONS = {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}


def _type_tag(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "list"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def extract_schema_skeleton(payload: Any, prefix: str = "$") -> dict[str, str]:
    """Build a deterministic JSON-path -> type skeleton invariant across dynamic IDs/timestamps."""
    out: dict[str, str] = {}
    if isinstance(payload, dict):
        out[prefix] = "object"
        for key in sorted(payload.keys()):
            out.update(extract_schema_skeleton(payload[key], f"{prefix}.{key}"))
    elif isinstance(payload, list):
        out[prefix] = "list"
        if payload:
            out.update(extract_schema_skeleton(payload[0], f"{prefix}[]"))
    else:
        out[prefix] = _type_tag(payload)
    return out


async def _async_lock_asgi_routes(
    app: Any,
    lock_path: Path,
    seeds: list[dict[str, Any]] | None = None,
    max_latency_ms: float = 500.0,
) -> RatchetLockfile:
    routes: list[RouteContract] = []
    targets: list[dict[str, Any]] = list(seeds or [])

    async with asgi_lifespan_client(app) as client:
        if not targets:
            spec_resp = await client.get("/openapi.json")
            if spec_resp.status_code == 200:
                paths = spec_resp.json().get("paths", {})
                for route_path, methods in sorted(paths.items()):
                    if route_path in _DISCOVERY_EXCLUSIONS or "{" in route_path:
                        continue
                    if "get" in methods:
                        targets.append({"method": "GET", "path": route_path})

        for item in targets:
            method = str(item.get("method", "GET")).upper()
            path = str(item["path"])
            body = item.get("request_body")
            headers = dict(item.get("headers") or {})
            resp = await client.request(method, path, json=body, headers=headers)
            try:
                skeleton = extract_schema_skeleton(resp.json())
            except Exception:
                skeleton = {"$": "text"}
            routes.append(
                RouteContract(
                    method=method,
                    path=path,
                    request_body=body,
                    headers=headers,
                    expected_status=resp.status_code,
                    schema_skeleton=skeleton,
                    max_latency_ms=max_latency_ms,
                )
            )

    existing_functions: list[FunctionContract] = []
    if lock_path.is_file():
        existing = RatchetLockfile.model_validate_json(lock_path.read_text(encoding="utf-8"))
        existing_functions = existing.functions

    lockfile = RatchetLockfile(routes=routes, functions=existing_functions)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path.write_text(lockfile.model_dump_json(indent=2), encoding="utf-8")
    return lockfile


def lock_asgi_routes(
    app: Any,
    lock_path: Path,
    seeds: list[dict[str, Any]] | None = None,
    max_latency_ms: float = 500.0,
) -> RatchetLockfile:
    """Record working ASGI/FastAPI route contracts into a lockfile."""
    return asyncio.run(
        _async_lock_asgi_routes(app, lock_path, seeds=seeds, max_latency_ms=max_latency_ms)
    )


def lock_function_cases(
    target_spec: str,
    cases_inputs: list[tuple[list[Any], dict[str, Any]]],
    lock_path: Path,
    max_call_ms: float = 250.0,
) -> RatchetLockfile:
    """Record working Python function input/output invariants into a lockfile."""
    fn = load_symbol(target_spec)
    locked_cases: list[FunctionCase] = []
    for args, kwargs in cases_inputs:
        out = fn(*args, **kwargs)
        locked_cases.append(
            FunctionCase(
                args=list(args),
                kwargs=dict(kwargs),
                expected_output=out,
                output_type=_type_tag(out),
            )
        )

    if lock_path.is_file():
        lockfile = RatchetLockfile.model_validate_json(lock_path.read_text(encoding="utf-8"))
    else:
        lockfile = RatchetLockfile()

    remaining = [f for f in lockfile.functions if f.target != target_spec]
    remaining.append(
        FunctionContract(target=target_spec, cases=locked_cases, max_call_ms=max_call_ms)
    )
    lockfile = RatchetLockfile(routes=lockfile.routes, functions=remaining)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path.write_text(lockfile.model_dump_json(indent=2), encoding="utf-8")
    return lockfile


async def _async_check_asgi_ratchet(
    app: Any | None, lockfile: RatchetLockfile, workspace_root: Path | None
) -> RatchetVerifyResult:
    findings: list[AuditFinding] = []
    checked_routes = 0
    checked_functions = 0

    if app is not None and lockfile.routes:
        async with asgi_lifespan_client(app) as client:
            for route in lockfile.routes:
                checked_routes += 1
                t0 = time.perf_counter_ns()
                resp = await client.request(
                    route.method,
                    route.path,
                    json=route.request_body,
                    headers=route.headers,
                )
                elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

                if resp.status_code != route.expected_status:
                    findings.append(
                        AuditFinding(
                            rule_id="PYA-RATCHET-001",
                            severity="error",
                            title="Route status regression",
                            message=(
                                f"{route.method} {route.path} returned HTTP {resp.status_code}, "
                                f"expected locked HTTP {route.expected_status}."
                            ),
                            file_path=route.path,
                            line=1,
                            remediation=(
                                "Restore route behavior or explicitly re-lock "
                                "intentional contract changes."
                            ),
                        )
                    )
                    continue

                try:
                    actual_skeleton = extract_schema_skeleton(resp.json())
                except Exception:
                    actual_skeleton = {"$": "text"}

                for json_path, expected_type in route.schema_skeleton.items():
                    if json_path not in actual_skeleton:
                        findings.append(
                            AuditFinding(
                                rule_id="PYA-RATCHET-002",
                                severity="error",
                                title="Response field removed",
                                message=(
                                    f"{route.method} {route.path} dropped locked "
                                    f"field '{json_path}'."
                                ),
                                file_path=route.path,
                                line=1,
                                remediation=(
                                    "Restore the missing JSON field to avoid breaking "
                                    "downstream clients."
                                ),
                            )
                        )
                    elif actual_skeleton[json_path] != expected_type:
                        findings.append(
                            AuditFinding(
                                rule_id="PYA-RATCHET-003",
                                severity="error",
                                title="Response field type drift",
                                message=(
                                    f"{route.method} {route.path} field '{json_path}' drifted from "
                                    f"'{expected_type}' to '{actual_skeleton[json_path]}'."
                                ),
                                file_path=route.path,
                                line=1,
                                remediation="Preserve locked field type contract.",
                            )
                        )

                if elapsed_ms > route.max_latency_ms:
                    findings.append(
                        AuditFinding(
                            rule_id="PYA-RATCHET-004",
                            severity="error",
                            title="Route latency budget exceeded",
                            message=(
                                f"{route.method} {route.path} took {elapsed_ms:.2f} ms "
                                f"(budget {route.max_latency_ms:.2f} ms)."
                            ),
                            file_path=route.path,
                            line=1,
                            remediation=(
                                "Profile blocking I/O or N+1 queries introduced in recent edits."
                            ),
                        )
                    )

    for fn_contract in lockfile.functions:
        checked_functions += 1
        fn = load_symbol(fn_contract.target, workspace_root=workspace_root)
        for idx, case in enumerate(fn_contract.cases):
            t0 = time.perf_counter_ns()
            actual = fn(*case.args, **case.kwargs)
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            if actual != case.expected_output or _type_tag(actual) != case.output_type:
                findings.append(
                    AuditFinding(
                        rule_id="PYA-RATCHET-005",
                        severity="error",
                        title="Function output regression",
                        message=(
                            f"{fn_contract.target} case #{idx} returned {actual!r} "
                            f"({_type_tag(actual)}), expected {case.expected_output!r} "
                            f"({case.output_type})."
                        ),
                        file_path=fn_contract.target,
                        line=1,
                        remediation=(
                            "Fix regression in pure logic or update lockfile intentionally."
                        ),
                    )
                )
            elif elapsed_ms > fn_contract.max_call_ms:
                findings.append(
                    AuditFinding(
                        rule_id="PYA-RATCHET-004",
                        severity="error",
                        title="Function latency budget exceeded",
                        message=(
                            f"{fn_contract.target} case #{idx} took {elapsed_ms:.2f} ms "
                            f"(budget {fn_contract.max_call_ms:.2f} ms)."
                        ),
                        file_path=fn_contract.target,
                        line=1,
                        remediation="Optimize hot loop or offload to native kernel.",
                    )
                )

    passed = not any(f.severity == "error" for f in findings)
    return RatchetVerifyResult(
        passed=passed,
        checked_routes=checked_routes,
        checked_functions=checked_functions,
        findings=findings,
    )


def check_asgi_ratchet(
    app: Any | None, lock_path: Path, *, workspace_root: Path | None = None
) -> RatchetVerifyResult:
    """Replay locked routes and functions and fail on any contract regression."""
    if workspace_root is not None:
        lock_path = workspace_path(lock_path, workspace_root)
    raw = json.loads(lock_path.read_text(encoding="utf-8"))
    lockfile = RatchetLockfile.model_validate(raw)
    return asyncio.run(_async_check_asgi_ratchet(app, lockfile, workspace_root))
