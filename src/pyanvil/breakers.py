"""Engine 2: AST Slowdown/SQL Scanner & Live ASGI '4-Hole' SaaS Security/Edge-Case Breaker."""

from __future__ import annotations

import ast
import asyncio
import re
from pathlib import Path
from typing import Any

from pyanvil.models import AuditFinding
from pyanvil.target_loader import asgi_lifespan_client, is_link, reject_symlink_chain

_COST_PATH_TOKENS = (
    "ai",
    "generate",
    "chat",
    "completion",
    "llm",
    "stripe",
    "credit",
    "billing",
    "email",
    "relay",
    "send",
    "upload",
)

_TENANT_RESOURCE_TOKENS = ("files", "documents", "projects", "tenants", "accounts", "records")
_SCOPE_COLUMN = re.compile(r"(?<![:\w])(?:tenant|user|owner|org|account)_id\b", re.I)
_DESTRUCTIVE_SQL = re.compile(
    r"\b(?:delete\s+from|update\s+\S+(?:\s+(?:as\s+)?\w+)?\s+set)\s", re.I
)
_SKIP_DIRS = {".venv", "__pycache__", ".git", ".pytest_cache", ".ruff_cache", "dist", "build"}


def _iter_python_files(target: Path) -> list[Path]:
    reject_symlink_chain(target.absolute().parent)
    if is_link(target):
        raise ValueError(f"Refusing to scan symlinked target path: {target}")
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    if target.is_file():
        return [target] if target.suffix == ".py" else []
    if not target.is_dir():
        raise ValueError("Expected a regular file or directory")
    files: list[Path] = []
    for parent, dirs, names in target.walk():
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not is_link(parent / d)]
        for name in names:
            path = parent / name
            if path.suffix == ".py" and not is_link(path) and path.is_file():
                files.append(path)
    return sorted(files)


def _call_dotted_name(node: ast.Call) -> str:
    parts: list[str] = []
    cur: ast.AST = node.func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


class _SourceVisitor(ast.NodeVisitor):
    def __init__(self, rel_path: str) -> None:
        self.rel_path = rel_path
        self.findings: list[AuditFinding] = []
        self._async_depth = 0
        self._loop_depth = 0

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._async_depth += 1
        self.generic_visit(node)
        self._async_depth -= 1

    def visit_For(self, node: ast.For) -> None:
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_dotted_name(node)

        if self._async_depth > 0:
            if name == "time.sleep" or re.match(
                r"^requests\.(get|post|put|delete|patch|request)$", name
            ):
                self.findings.append(
                    AuditFinding(
                        rule_id="PYA-PERF-001",
                        severity="error",
                        title="Blocking I/O inside async def",
                        message=(
                            f"Synchronous blocking call '{name}()' inside async function "
                            "freezes the event loop."
                        ),
                        file_path=self.rel_path,
                        line=node.lineno,
                        remediation=(
                            "Use asyncio.sleep() or an async HTTP client (httpx.AsyncClient)."
                        ),
                    )
                )
            elif name == "urllib.request.urlopen":
                self.findings.append(
                    AuditFinding(
                        rule_id="PYA-PERF-001",
                        severity="error",
                        title="Blocking urlopen inside async def",
                        message=(
                            "Synchronous urllib.request.urlopen() inside async function "
                            "stalls all concurrent requests."
                        ),
                        file_path=self.rel_path,
                        line=node.lineno,
                        remediation="Replace with httpx.AsyncClient.",
                    )
                )

        if self._loop_depth > 0:
            if name.endswith((".execute", ".query", ".fetchall", ".fetchone")) or re.search(
                r"\b(client|httpx|requests)\.(get|post|put|delete)$", name
            ):
                self.findings.append(
                    AuditFinding(
                        rule_id="PYA-PERF-002",
                        severity="warning",
                        title="Loop-nested query or HTTP call (N+1 risk)",
                        message=(
                            f"Call '{name}()' executed inside a loop can cause "
                            "O(N) latency degradation."
                        ),
                        file_path=self.rel_path,
                        line=node.lineno,
                        remediation=(
                            "Batch queries (WHERE id IN ...) or use concurrent gather/bulk."
                        ),
                    )
                )

        self.generic_visit(node)

    def _check_sql_text(self, text: str, lineno: int, is_fstring: bool) -> None:
        # A column in SET, a placeholder, or a comment is not a tenant predicate.
        sql = re.sub(r"'(?:''|[^'])*'|--[^\n]*|/\*.*?\*/", " ", text, flags=re.S)
        for statement in sql.split(";"):
            destructive = _DESTRUCTIVE_SQL.search(statement)
            if destructive is None:
                continue
            where = re.split(r"\bwhere\b", statement[destructive.end():], maxsplit=1, flags=re.I)
            if len(where) < 2 or not _SCOPE_COLUMN.search(where[1]):
                self.findings.append(
                    AuditFinding(
                        rule_id="PYA-SEC-004",
                        severity="error",
                        title="Unscoped destructive SQL without tenant/owner predicate",
                        message=(
                            "SQL DELETE/UPDATE filters without tenant_id/user_id/owner_id "
                            "scoping (cross-tenant IDOR risk)."
                        ),
                        file_path=self.rel_path,
                        line=lineno,
                        remediation=("Add 'AND tenant_id = :tenant_id' (or owner_id) to WHERE."),
                    )
                )
        if is_fstring and re.search(
            r"\b(?:select|delete\s+from|update|insert\s+into)\s", sql, re.I
        ):
            self.findings.append(
                AuditFinding(
                    rule_id="PYA-SEC-005",
                    severity="error",
                    title="F-string SQL interpolation (SQL injection risk)",
                    message="SQL statement constructed via Python f-string interpolation.",
                    file_path=self.rel_path,
                    line=lineno,
                    remediation="Use parameterized SQL placeholders (?, :param, or $1).",
                )
            )

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str):
            self._check_sql_text(node.value, node.lineno, is_fstring=False)

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
        raw = "".join(
            v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else " {expr} "
            for v in node.values
        )
        self._check_sql_text(raw, node.lineno, is_fstring=True)
        # Literal fragments are not independent statements.
        for value in node.values:
            if isinstance(value, ast.FormattedValue):
                self.visit(value)


def scan_source_tree(target: Path) -> list[AuditFinding]:
    """Scan Python source files for async blockers, N+1 loops, and unscoped/interpolated SQL."""
    findings: list[AuditFinding] = []
    files = _iter_python_files(target)
    base = target if target.is_dir() else target.parent
    for py_file in files:
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_file))
        rel = str(py_file.relative_to(base)) if py_file.is_relative_to(base) else py_file.name
        visitor = _SourceVisitor(rel)
        visitor.visit(tree)
        findings.extend(visitor.findings)
    return findings


async def _async_probe_asgi_security(app: Any) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    async with asgi_lifespan_client(app) as client:
        spec_resp = await client.get("/openapi.json")
        if spec_resp.status_code != 200:
            findings.append(
                AuditFinding(
                    rule_id="PYA-PROBE-000",
                    severity="warning",
                    title="OpenAPI schema unavailable",
                    message=(
                        f"GET /openapi.json returned HTTP {spec_resp.status_code}; "
                        "skipping route probes."
                    ),
                    file_path="/openapi.json",
                    line=1,
                    remediation=("Ensure FastAPI/ASGI OpenAPI schema is enabled for staging/CI."),
                )
            )
            return findings

        paths: dict[str, Any] = spec_resp.json().get("paths", {})
        for route_path, methods in sorted(paths.items()):
            lower_path = route_path.lower()
            segments = [seg for seg in lower_path.split("/") if seg and not seg.startswith("{")]

            for method_name, op in sorted(methods.items()):
                method = method_name.upper()
                if method not in {"GET", "POST", "PUT", "DELETE", "PATCH"}:
                    continue

                # 1. Unauthenticated Cost / Bill-Burner / Privileged Route (PYA-SEC-001)
                if method in {"POST", "PUT", "DELETE", "PATCH"} and any(
                    tok in seg for seg in segments for tok in _COST_PATH_TOKENS
                ):
                    concrete_path = re.sub(r"\{[^}]+\}", "1", route_path)
                    payload = (
                        {"prompt": "probe", "amount": 1, "to": "probe@example.com"}
                        if method in {"POST", "PUT", "PATCH"}
                        else None
                    )
                    resp = await client.request(method, concrete_path, json=payload)
                    if 200 <= resp.status_code < 300:
                        findings.append(
                            AuditFinding(
                                rule_id="PYA-SEC-001",
                                severity="error",
                                title="Unauthenticated cost/privileged route",
                                message=(
                                    f"{method} {route_path} succeeded (HTTP {resp.status_code}) "
                                    "with zero Authorization/API-key credentials "
                                    "(bill-burner / free-credits risk)."
                                ),
                                file_path=route_path,
                                line=1,
                                remediation=(
                                    "Require authenticated principal dependency (401/403) "
                                    "before executing side effects."
                                ),
                            )
                        )

                # 2. Cross-Tenant IDOR Destructive/Read Access (PYA-SEC-002)
                if (
                    "{" in route_path
                    and method in {"DELETE", "GET"}
                    and any(tok in segments for tok in _TENANT_RESOURCE_TOKENS)
                ):
                    concrete_path = re.sub(r"\{[^}]+\}", "1", route_path)
                    resp = await client.request(
                        method,
                        concrete_path,
                        headers={
                            "Authorization": "Bearer pyanvil-foreign-tenant-probe",
                            "X-Tenant-ID": "foreign_tenant_probe",
                            "X-User-ID": "foreign_user_probe",
                        },
                    )
                    if 200 <= resp.status_code < 300:
                        findings.append(
                            AuditFinding(
                                rule_id="PYA-SEC-002",
                                severity="error",
                                title="Cross-tenant IDOR resource access",
                                message=(
                                    f"{method} {route_path} returned HTTP {resp.status_code} for "
                                    "ID '1' under foreign caller headers "
                                    "(X-Tenant-ID: foreign_tenant_probe)."
                                ),
                                file_path=route_path,
                                line=1,
                                remediation=(
                                    "Enforce ownership/tenant_id verification against "
                                    "authenticated session claims."
                                ),
                            )
                        )

                # 3. Last-30% Edge-Case 500 Crash & Traceback Leak (PYA-SEC-003)
                if method in {"POST", "PUT", "PATCH"} and "requestBody" in op:
                    concrete_path = re.sub(r"\{[^}]+\}", "1", route_path)
                    edge_cases: list[tuple[str, Any, dict[str, str]]] = [
                        ("empty_json", {}, {}),
                        ("negative_values", {"amount": -1, "count": -1, "id": -1}, {}),
                        (
                            "expired_bearer",
                            {"prompt": "probe"},
                            {"Authorization": "Bearer expired.token.probe"},
                        ),
                    ]
                    for case_name, body, hdrs in edge_cases:
                        try:
                            resp = await client.request(
                                method, concrete_path, json=body, headers=hdrs
                            )
                        except Exception as exc:
                            findings.append(
                                AuditFinding(
                                    rule_id="PYA-SEC-003",
                                    severity="error",
                                    title="Unhandled edge-case exception",
                                    message=(
                                        f"{method} {route_path} raised "
                                        f"{type(exc).__name__} on {case_name}: {exc}"
                                    ),
                                    file_path=route_path,
                                    line=1,
                                    remediation=(
                                        "Validate boundary inputs with Pydantic and "
                                        "return structured 4xx responses."
                                    ),
                                )
                            )
                            break
                        if (
                            resp.status_code >= 500
                            or "Traceback (most recent call last)" in resp.text
                        ):
                            findings.append(
                                AuditFinding(
                                    rule_id="PYA-SEC-003",
                                    severity="error",
                                    title="Edge-case 500 crash / traceback leak",
                                    message=(
                                        f"{method} {route_path} failed with HTTP "
                                        f"{resp.status_code} on '{case_name}' boundary probe."
                                    ),
                                    file_path=route_path,
                                    line=1,
                                    remediation=(
                                        "Handle empty/negative/expired-auth edge cases "
                                        "cleanly with 400/401/422."
                                    ),
                                )
                            )
                            break

    return findings


def probe_asgi_security(app: Any) -> list[AuditFinding]:
    """Execute live ASGI probes for unauthed cost routes, IDOR, and 500 crashes."""
    return asyncio.run(_async_probe_asgi_security(app))
