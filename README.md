<p align="center"><img src="assets/hero-banner.png" alt="PyAnvil — Ship the last 30% of AI-built Python" width="100%"></p>

<p align="center">
  <a href="https://github.com/sirwonka/pyanvil/actions/workflows/ci.yml"><img src="https://github.com/sirwonka/pyanvil/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/python-3.12%2B-3776ab.svg" alt="Python 3.12+">
  <img src="https://img.shields.io/badge/MCP-stdio%20server-0ea5e9.svg" alt="MCP Server">
  <img src="https://img.shields.io/badge/SARIF-2.1.0-22c55e.svg" alt="SARIF 2.1.0">
  <a href="https://sirwonka.github.io/pyanvil/"><img src="https://img.shields.io/badge/docs-GitHub%20Pages-0b0f17.svg" alt="Live Docs"></a>
</p>

# PyAnvil

**Deterministic "Last-30%" Ratchet, SaaS Security Breaker & Native Speed Gate for AI-Built Python ([Live Docs](https://sirwonka.github.io/pyanvil/)).**

Vibe coding gets FastAPI and Python prototypes to 70% fast, then stalls when AI coding agents introduce silent regressions, unauthenticated bill-burner endpoints, or $O(N)$ event-loop stalls. `pyanvil` replaces stochastic *"AI reviewing AI"* with **deterministic regression testing, AST/ASGI security probing, native speed falsification, and a stdio MCP server with no MCP SDK dependency** (`pyanvil mcp`) so Claude Code, Cursor, Codex, and Antigravity cannot finish until your code passes real runtime gates.

---

## Why Builders Hit the 70% Wall (and How PyAnvil Breaks It)

| Failure Mode in AI-Built Python | PyAnvil Gate | Deterministic Check |
| :--- | :--- | :--- |
| **"Fix one bug, break two others"** (regression spiral) | **1. Behavioral Ratchet** (`pyanvil ratchet`) | Locks HTTP status, JSON schema skeleton, function outputs, and route latency into `pyanvil.lock.json`. |
| **Unauthed AI/Stripe endpoints, IDOR `DELETE`, `500` leaks, `time.sleep` in `async def`** | **2. 4-Hole SaaS & AST Breaker** (`pyanvil scan` + `probe`) | AST scans for blocking async I/O, N+1 loops, and unscoped SQL; probes live ASGI routes for unauthed cost endpoints, cross-tenant IDOR, and boundary crashes. |
| **"Adding features makes it slow af" / broken control loops** | **3. Spec-to-Benchmark Falsifier** (`pyanvil bench`) | Measures exact payload crossover (`min_speedup_x`), numerical parity (`max_atol`), `p99`, `tracemalloc` ratio, and catches controller deadlocks & limit-cycle hunting. |

---

## Quickstart (`uv`)

```powershell
git clone https://github.com/sirwonka/pyanvil.git
cd pyanvil
uv sync --extra dev

# 1. Run AST slowdown & SQL security scan
uv run pyanvil scan --target ./src --sarif pyanvil_artifacts/sarif/self.sarif --ci-gate

# 2. Probe a FastAPI/ASGI app in-memory (no running server needed)
uv run pyanvil probe --app my_app.main:app --ci-gate

# 3. Lock working routes so AI edits cannot regress them
uv run pyanvil ratchet lock --app my_app.main:app --lockfile pyanvil.lock.json
uv run pyanvil ratchet check --app my_app.main:app --lockfile pyanvil.lock.json --ci-gate

# 4. Run the standalone crossover & control-loop falsifier showcase
uv run python benchmarks/verify_last30_and_native_showcase.py
```

---

## Distribution name

The wheel distribution is `sirwonka-pyanvil`. The CLI and Python import remain `pyanvil`. The unqualified PyPI project `pyanvil` belongs to an unrelated library. Use an isolated environment and this checkout until a release is available.

## Wire Into Claude Code / Cursor / Antigravity (MCP Server)

Add `pyanvil` as a local `stdio` MCP server so your AI agent runs deterministic gates automatically before finishing edits:

```json
{
  "mcpServers": {
    "pyanvil": {
      "command": "uv",
      "args": ["run", "--project", "/path/to/pyanvil", "pyanvil", "mcp"]
    }
  }
}
```

Start in the target workspace or pass `--workspace-root`. Static scans work by default. Enable dynamic MCP checks only for trusted, disposable fixtures with `pyanvil mcp --enable-execution`. The operator can add `--python` to select a trusted interpreter. Dynamic checks can change state or access the network through target code. See [SECURITY.md](SECURITY.md).

- `pyanvil_scan_source` (`readOnlyHint: true`) — Pure AST check for `time.sleep`/`requests` in `async def`, N+1 loops, unscoped `DELETE`/`UPDATE`, and f-string SQL.
- `pyanvil_probe_asgi` (`readOnlyHint: false`) — Isolated subprocess ASGI probing for unauthenticated cost/AI/billing routes, cross-tenant IDOR, and `500` edge-case crashes.
- `pyanvil_ratchet_check` (`readOnlyHint: false`) — Replays `pyanvil.lock.json` to block any status, field, type, or latency regression.
- `pyanvil_verify_control_law` (`readOnlyHint: false`) — Falsifies adaptive batch/rate controllers under bursty disturbances for deadlocks and limit cycles.

---

## Verified Benchmark Evidence

Our Spec-to-Silicon gate was validated on bare-metal x86-64 (`MSVC cl.exe /O2 /arch:AVX2` + `dumpbin /disasm` + Python `3.14`) and cross-platform CI (`benchmarks/verify_last30_and_native_showcase.py`):

- **Zero-Copy Native Boundary Crossover:** Single-entry `SeqCst` (`xchg`, `3.26 ns`) chunk pinning + AVX2 FMA achieved **`2.99x`** over C `memcpy` (`10.71x` over Python buffer copy) at `128 KiB` (`16,384` `f64`s) and **`5.63x`** (`22.29x` vs Python) at `2 MiB`, while per-element generation checks destroyed vectorization by **`2.85x–3.00x`**.
- **Control-Law Falsification:** `verify_control_law()` deterministically caught a `v1` hysteresis deadlock (`B = 1340`) and a `v2` low-load limit-cycle oscillation (`[4791, 5175, 5324]`), certifying the `v3` proportional restoration law (`[4096]` in `<= 15` ticks).

---

## GitHub Actions CI + SARIF 2.1.0 Gate

```yaml
- name: Run PyAnvil AST & Security Gate
  run: uv run pyanvil scan --target ./src --sarif pyanvil_artifacts/sarif/pyanvil.sarif --ci-gate

- name: Upload SARIF 2.1.0
  if: always() && hashFiles('pyanvil_artifacts/sarif/pyanvil.sarif') != ''
  uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
  with:
    sarif_file: pyanvil_artifacts/sarif/pyanvil.sarif
```

---

## Open-Core & Pro / R&D Lab Tiers

`pyanvil` core CLI, AST/ASGI breakers, behavioral ratchet, SARIF 2.1.0, and stdio MCP server are **Apache-2.0 open source**.

Building a high-throughput Python product or R&D kernel and want automated `PyO3`/C++ SIMD offload packs, pre-launch signed SaaS audit scorecards, or multi-arch CI runners? Email **[sirwonka.dev@gmail.com](mailto:sirwonka.dev@gmail.com?subject=PyAnvil%20Pro%20%2F%20R%26D%20Inquiry)**.

<!-- mcp-name: io.github.sirwonka/pyanvil -->
