# Changelog

## v0.2.0 (unreleased)

- Use the distribution name `sirwonka-pyanvil` to avoid a PyPI name collision. Keep the existing CLI and Python import.
- Added registry launch metadata and a local agent skill.
- Restricted MCP path resolution, worker environments and dynamic execution.
- Tightened JSON-RPC validation and separated completed checks from tool failures.

## v0.1.0 (2026-12-13)

- Initial public release of `pyanvil` (`Apache-2.0`).
- Added Behavioral Regression Ratchet (`pyanvil ratchet lock` / `check`) for ASGI/FastAPI routes and Python functions.
- Added AST + Live ASGI SaaS Breakers (`pyanvil scan`, `pyanvil probe`) detecting blocking async I/O, N+1 loops, unscoped SQL deletes, unauthenticated cost routes, cross-tenant IDOR, and `500` traceback leaks.
- Added Spec-to-Benchmark Hotpath Crossover & Control-Loop Falsifier (`pyanvil bench`).
- Added SARIF `2.1.0` exporter and zero-dependency `stdio` MCP server (`pyanvil mcp`).
- Added GitHub Pages showcase (`docs/`), Three.js forge hero loop/banner, OpenGraph/Twitter/JSON-LD SEO metadata, and `social-preview.png`.
