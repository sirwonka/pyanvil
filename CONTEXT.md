# PyAnvil Context

`pyanvil` is a deterministic verification harness and stdio MCP server for Python `3.12+` applications built with AI coding agents. It eliminates the "70% prototype wall" and "slow Python" cliff by replacing stochastic LLM self-reviews with three deterministic execution gates:

1. **Behavioral Regression Ratchet (`pyanvil.ratchet`):** Locks working ASGI/FastAPI route contracts (HTTP status, JSON schema skeleton, latency budget) and Python function outputs into `pyanvil.lock.json` so subsequent AI edits cannot silently break existing features.
2. **SaaS Security & Async Slowdown Breaker (`pyanvil.breakers`):** Combines Python AST scanning (blocking calls in `async def`, N+1 loop queries, unscoped `DELETE`/`UPDATE` SQL, raw f-string SQL) with live ASGI probing for unauthenticated cost/AI/billing routes, cross-tenant IDOR, and boundary edge-case `500` traceback leaks.
3. **Spec-to-Benchmark Crossover & Control-Loop Falsifier (`pyanvil.hotpath`):** Verifies numerical parity (`max_atol`), crossover speedup (`min_speedup_x`), `p99` latency, and `tracemalloc` memory multipliers for native C/Rust/buffer offloads, plus discrete-time burst falsification for control laws (catching hysteresis deadlocks and limit-cycle hunting).
