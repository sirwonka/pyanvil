"""Engine 3: Spec-to-Benchmark Crossover Verifier & Discrete-Time Control-Loop Falsifier."""

from __future__ import annotations

import time
import tracemalloc
from collections.abc import Callable, Sequence
from typing import Any

from pyanvil.models import (
    AuditFinding,
    ControllerAuditResult,
    HotpathContract,
    HotpathResult,
    HotpathSizeRow,
)


def _default_max_abs_error(expected: Any, actual: Any) -> float:
    if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
        return abs(float(expected) - float(actual))
    if isinstance(expected, Sequence) and isinstance(actual, Sequence):
        if len(expected) != len(actual):
            return float("inf")
        return max(
            (abs(float(a) - float(b)) for a, b in zip(expected, actual, strict=True)), default=0.0
        )
    return 0.0 if expected == actual else float("inf")


def _bench_callable(fn: Callable[[Any], Any], payload: Any, iters: int) -> tuple[float, float, Any]:
    """Return (mean_ns, p99_us, last_output)."""
    # Warmup
    out = fn(payload)
    latencies_ns: list[float] = []
    for _ in range(iters):
        t0 = time.perf_counter_ns()
        out = fn(payload)
        latencies_ns.append(float(time.perf_counter_ns() - t0))
    latencies_ns.sort()
    mean_ns = sum(latencies_ns) / len(latencies_ns)
    p99_idx = min(len(latencies_ns) - 1, int(len(latencies_ns) * 0.99))
    return mean_ns, latencies_ns[p99_idx] / 1000.0, out


def verify_crossover(
    baseline_fn: Callable[[Any], Any],
    accelerated_fn: Callable[[Any], Any],
    input_gen: Callable[[int], Any],
    contract: HotpathContract,
    comparator: Callable[[Any, Any], float] | None = None,
) -> HotpathResult:
    """Falsify a native/accelerated offload against numerical parity, speed, p99 & memory."""
    err_fn = comparator or _default_max_abs_error
    rows: list[HotpathSizeRow] = []
    findings: list[AuditFinding] = []

    crossover_elements: int | None = None
    worst_abs_error = 0.0
    target_speedup_x = 0.0
    target_p99_us = 0.0
    memory_multiplier_x = 1.0

    sizes = sorted(set(list(contract.sizes) + [contract.benchmark_elements]))
    for n in sizes:
        payload = input_gen(n)
        iters = 200 if n <= 4096 else (50 if n <= 16384 else 20)
        base_ns, _, base_out = _bench_callable(baseline_fn, payload, iters)
        acc_ns, acc_p99_us, acc_out = _bench_callable(accelerated_fn, payload, iters)
        max_err = err_fn(base_out, acc_out)
        worst_abs_error = max(worst_abs_error, max_err)
        speedup = base_ns / max(acc_ns, 1.0)

        if crossover_elements is None and speedup > 1.0:
            crossover_elements = n

        if n == contract.benchmark_elements:
            target_speedup_x = speedup
            target_p99_us = acc_p99_us

            tracemalloc.start()
            _ = baseline_fn(payload)
            _, base_peak = tracemalloc.get_traced_memory()
            tracemalloc.reset_peak()
            _ = accelerated_fn(payload)
            _, acc_peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            memory_multiplier_x = (acc_peak / max(base_peak, 1)) if base_peak > 0 else 1.0

        rows.append(
            HotpathSizeRow(
                elements=n,
                baseline_ns=round(base_ns, 1),
                accelerated_ns=round(acc_ns, 1),
                speedup_x=round(speedup, 2),
                max_abs_error=max_err,
            )
        )

    if worst_abs_error > contract.max_atol:
        findings.append(
            AuditFinding(
                rule_id="PYA-BENCH-001",
                severity="error",
                title="Numerical parity violation",
                message=(
                    f"{contract.name} max absolute error {worst_abs_error:.3e} exceeds "
                    f"contract max_atol {contract.max_atol:.3e}."
                ),
                file_path=contract.name,
                line=1,
                remediation=(
                    "Fix floating-point precision, boundary indexing, or FFI marshaling bug."
                ),
            )
        )

    if target_speedup_x < contract.min_speedup_x:
        findings.append(
            AuditFinding(
                rule_id="PYA-BENCH-002",
                severity="error",
                title="Speedup below contract threshold",
                message=(
                    f"{contract.name} achieved {target_speedup_x:.2f}x at "
                    f"N={contract.benchmark_elements}, below required "
                    f"{contract.min_speedup_x:.2f}x."
                ),
                file_path=contract.name,
                line=1,
                remediation=(
                    "Move inner loop across FFI boundary or eliminate per-call buffer copies."
                ),
            )
        )

    if target_p99_us > contract.max_p99_us:
        findings.append(
            AuditFinding(
                rule_id="PYA-BENCH-003",
                severity="error",
                title="Hotpath p99 latency budget exceeded",
                message=(
                    f"{contract.name} p99={target_p99_us:.2f} us exceeds budget "
                    f"{contract.max_p99_us:.2f} us."
                ),
                file_path=contract.name,
                line=1,
                remediation="Reduce lock/barrier contention or shrink batch slice.",
            )
        )

    if memory_multiplier_x > contract.max_memory_multiplier:
        findings.append(
            AuditFinding(
                rule_id="PYA-BENCH-004",
                severity="error",
                title="Peak memory multiplier exceeded",
                message=(
                    f"{contract.name} peak memory ratio {memory_multiplier_x:.2f}x exceeds "
                    f"limit {contract.max_memory_multiplier:.2f}x."
                ),
                file_path=contract.name,
                line=1,
                remediation="Use zero-copy buffer views or bounded arena pools.",
            )
        )

    passed = not any(f.severity == "error" for f in findings)
    return HotpathResult(
        passed=passed,
        contract_name=contract.name,
        crossover_elements=crossover_elements,
        target_speedup_x=round(target_speedup_x, 2),
        target_p99_us=round(target_p99_us, 2),
        memory_multiplier_x=round(memory_multiplier_x, 2),
        max_abs_error=worst_abs_error,
        rows=rows,
        findings=findings,
    )


def verify_control_law(
    step_fn: Callable[[dict[str, Any], float], tuple[float, dict[str, Any]]],
    setpoint: float = 4096.0,
    burst_ticks: int = 20,
    post_ticks: int = 80,
    max_overshoot_pct: float = 30.0,
    max_settling_ticks: int = 15,
    tolerance_pct: float = 8.0,
) -> ControllerAuditResult:
    """Falsify a discrete-time controller under bursty disturbance for deadlock & hunting."""
    state: dict[str, Any] = {}
    outputs: list[float] = []
    findings: list[AuditFinding] = []

    total_ticks = burst_ticks + post_ticks
    for tick in range(1, total_ticks + 1):
        disturbance = 0.10 if tick <= burst_ticks else 0.0
        val, state = step_fn(state, disturbance)
        outputs.append(float(val))

    post = outputs[burst_ticks:]
    tail = post[-30:] if len(post) >= 30 else post
    tail_unique = sorted({round(x, 4) for x in tail})

    max_post = max(post) if post else setpoint
    max_overshoot_pct_actual = ((max_post - setpoint) / max(setpoint, 1.0)) * 100.0

    # Detect deadlock (stuck strictly below setpoint tolerance with zero change in tail)
    tol = setpoint * (tolerance_pct / 100.0)
    deadlock_detected = len(tail_unique) == 1 and tail_unique[0] < (setpoint - tol)
    limit_cycle_detected = len(tail_unique) > 1

    settling_tick: int | None = None
    if not limit_cycle_detected and not deadlock_detected:
        for idx in range(len(post)):
            if all(abs(v - setpoint) <= tol for v in post[idx:]):
                settling_tick = idx + 1
                break

    if deadlock_detected:
        findings.append(
            AuditFinding(
                rule_id="PYA-CTRL-001",
                severity="error",
                title="Controller permanent hysteresis deadlock",
                message=(
                    f"Controller output deadlocked at {tail_unique[0]} (setpoint {setpoint}) "
                    "after disturbance cleared."
                ),
                file_path="controller",
                line=1,
                remediation=(
                    "Ensure nominal recovery branch is reachable outside low-load thresholds."
                ),
            )
        )

    if limit_cycle_detected:
        findings.append(
            AuditFinding(
                rule_id="PYA-CTRL-002",
                severity="error",
                title="Controller post-burst limit-cycle hunting",
                message=f"Controller oscillates indefinitely in tail states: {tail_unique}.",
                file_path="controller",
                line=1,
                remediation=(
                    "Clamp ceiling inside the active branch instead of falling through to backoff."
                ),
            )
        )

    if max_overshoot_pct_actual > max_overshoot_pct:
        findings.append(
            AuditFinding(
                rule_id="PYA-CTRL-003",
                severity="error",
                title="Controller overshoot exceeded limit",
                message=(
                    f"Post-burst overshoot {max_overshoot_pct_actual:.2f}% exceeds "
                    f"budget {max_overshoot_pct:.2f}%."
                ),
                file_path="controller",
                line=1,
                remediation="Add explicit ceiling clamp or proportional damping.",
            )
        )

    if settling_tick is None or settling_tick > max_settling_ticks:
        findings.append(
            AuditFinding(
                rule_id="PYA-CTRL-004",
                severity="error",
                title="Controller settling time exceeded budget",
                message=(
                    f"Controller settled at tick {settling_tick} post-burst "
                    f"(budget <= {max_settling_ticks} ticks)."
                ),
                file_path="controller",
                line=1,
                remediation="Use proportional restoration toward setpoint with short cooldown.",
            )
        )

    passed = not any(f.severity == "error" for f in findings)
    return ControllerAuditResult(
        passed=passed,
        deadlock_detected=deadlock_detected,
        limit_cycle_detected=limit_cycle_detected,
        max_overshoot_pct=round(max_overshoot_pct_actual, 2),
        settling_tick=settling_tick,
        tail_unique_states=tail_unique,
        findings=findings,
    )
