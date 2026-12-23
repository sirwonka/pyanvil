# Architectural Decisions

## 1. Deterministic Execution Gates Over Stochastic LLM Reviews
- **Choice:** All ratchet, security, performance, and benchmark checks execute deterministically via Python `ast`, ASGI `lifespan` + `httpx.ASGITransport`, `tracemalloc`, and `time.perf_counter_ns()` rather than calling an LLM to review code.
- **Why:** Stochastic AI code reviews produce high false-positive noise and miss runtime regressions, unauthed routes, and boundary limit-cycles.

## 2. Schema-Skeleton Locking Instead of Exact Value Snapshots
- **Choice:** `extract_schema_skeleton` hashes JSON structure and value types (`$`, `$.items[]`, `int`, `str`, `float`, `bool`, `null`) rather than exact dynamic values like UUIDs or timestamps.
- **Why:** Prevents brittle test failures on non-deterministic IDs while catching dropped fields, status regressions, and type drift immediately.

## 3. Zero-Dependency Stdlib JSON-RPC 2.0 `stdio` MCP Server
- **Choice:** Implement `serve_mcp_stdio(instream, outstream)` directly over `json` + `sys.stdin`/`sys.stdout` without pulling heavy MCP SDK dependency trees.
- **Why:** Keeps `pyanvil` lightweight (`httpx` + `pydantic` only), fast to boot via `uvx`, and 100% unit-testable in-memory with `io.StringIO`.

## 4. Module-Scope Pydantic Models Under PEP 563
- **Choice:** Keep all `BaseModel` subclasses at module scope with `ConfigDict(extra="forbid")`.
- **Why:** Avoids FastAPI OpenAPI schema resolution failures under `from __future__ import annotations`.

## 5. MCP Tool Annotations, Workspace Containment & Secret-Scrubbed Subprocess Probing (`v0.2.0`)
- **Choice:** Declare explicit 4-boolean MCP `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) + `additionalProperties: False` on all 4 MCP tools, reject duplicate JSON keys and boolean JSON-RPC IDs, guard `scan_source_tree` against symlinks, and execute MCP ASGI/controller checks inside an allowlisted-environment child Python worker (`STRICT_ENV_ALLOWLIST`) scoped to `--workspace-root`.
- **Why** Dynamic tools can trigger application side effects. Only the server operator may enable them or choose an interpreter. Resolve workspace targets before import, bootstrap the worker in isolated mode and exclude ambient Python search paths.
