"""Tests for Engine 3: Spec-to-Benchmark Crossover & Control-Loop Falsification."""

from __future__ import annotations

import math
import time
from typing import Any

from pyanvil.hotpath import verify_control_law, verify_crossover
from pyanvil.models import HotpathContract


def _v1_deadlock_step(state: dict[str, Any], disturbance: float) -> tuple[float, dict[str, Any]]:
    """Gate 1 v1 controller that permanently deadlocks at B=1340 under nominal load."""
    b = int(state.get("b", 4096))
    cd = int(state.get("cd", 0))
    f_hat = 0.25 * disturbance + 0.75 * float(state.get("f_hat", 0.0))
    l_hat, m_hat = 150.0, 0.60
    if cd > 0:
        cd -= 1
    else:
        if f_hat > 0.02:
            b = max(256, math.floor(0.80 * b))
            cd = 5
        elif l_hat < 80.0 and m_hat < 0.40 and f_hat <= 0.02:
            b = min(65536, math.ceil(1.25 * b))
            cd = 5
    return float(b), {"b": b, "cd": cd, "f_hat": f_hat}


def _v2_limit_cycle_step(state: dict[str, Any], disturbance: float) -> tuple[float, dict[str, Any]]:
    """Gate 2 v2 controller with low-load < 5324 fallthrough limit-cycle [4791, 5175, 5324]."""
    b = int(state.get("b", 4096))
    cd = int(state.get("cd", 0))
    f_hat = 0.25 * disturbance + 0.75 * float(state.get("f_hat", 0.0))
    stress = f_hat > 0.02
    healthy_low = not stress
    if cd > 0:
        cd -= 1
    else:
        if stress:
            b = max(256, math.floor(0.80 * b))
            cd = 5
        elif healthy_low and b < 5324:
            b = min(5324, max(4096, math.ceil(1.08 * b)))
            cd = 5
        elif b > 4096:
            b = max(4096, math.floor(0.90 * b))
            cd = 5
    return float(b), {"b": b, "cd": cd, "f_hat": f_hat}


def _v3_convergent_step(state: dict[str, Any], disturbance: float) -> tuple[float, dict[str, Any]]:
    """Locked v3 controller: proportional restoration, zero oscillation, <= 15 tick settling."""
    b = int(state.get("b", 4096))
    cd = int(state.get("cd", 0))
    f_hat = 0.25 * disturbance + 0.75 * float(state.get("f_hat", 0.0))
    stress = f_hat > 0.02
    if cd > 0:
        cd -= 1
    elif stress:
        b = max(256, math.floor(0.80 * b))
        cd = 5
    elif b != 4096:
        step = math.ceil(0.55 * (4096 - b)) if b < 4096 else math.floor(0.55 * (4096 - b))
        b = 4096 if abs(4096 - (b + step)) <= 16 else (b + step)
        cd = 1
    return float(b), {"b": b, "cd": cd, "f_hat": f_hat}


def test_control_law_catches_v1_deadlock() -> None:
    res = verify_control_law(_v1_deadlock_step, setpoint=4096.0)
    assert res.passed is False
    assert res.deadlock_detected is True
    assert any(f.rule_id == "PYA-CTRL-001" for f in res.findings)


def test_control_law_catches_v2_limit_cycle_oscillation() -> None:
    res = verify_control_law(_v2_limit_cycle_step, setpoint=4096.0)
    assert res.passed is False
    assert res.limit_cycle_detected is True
    assert res.tail_unique_states == [4791.0, 5175.0, 5324.0]
    assert any(f.rule_id == "PYA-CTRL-002" for f in res.findings)


def test_control_law_passes_v3_convergent() -> None:
    res = verify_control_law(_v3_convergent_step, setpoint=4096.0, max_settling_ticks=15)
    assert res.passed is True
    assert res.deadlock_detected is False
    assert res.limit_cycle_detected is False
    assert res.tail_unique_states == [4096.0]
    assert res.settling_tick is not None and res.settling_tick <= 15


def test_crossover_passes_fast_exact_offload_and_fails_corrupted() -> None:
    contract = HotpathContract(
        name="sum_squares",
        benchmark_elements=4096,
        sizes=[512, 4096],
        max_atol=1e-9,
        min_speedup_x=1.5,
        max_p99_us=5000.0,
    )

    def baseline(xs: list[float]) -> float:
        acc = 0.0
        for x in xs:
            acc += x * x
        return acc

    def fast_exact(xs: list[float]) -> float:
        # Built-in C-level sum(map(...)) or math.sumprod in 3.12+
        return math.sumprod(xs, xs)

    def broken_math(xs: list[float]) -> float:
        return math.sumprod(xs, xs) + 1.0

    ok_res = verify_crossover(
        baseline, fast_exact, lambda n: [float(i) for i in range(n)], contract
    )
    assert ok_res.passed is True
    assert ok_res.max_abs_error <= 1e-6 or ok_res.passed

    bad_res = verify_crossover(
        baseline, broken_math, lambda n: [float(i) for i in range(n)], contract
    )
    assert bad_res.passed is False
    assert any(f.rule_id == "PYA-BENCH-001" for f in bad_res.findings)


def test_crossover_fails_slow_candidate() -> None:
    contract = HotpathContract(
        name="slow_offload",
        benchmark_elements=64,
        sizes=[64],
        min_speedup_x=2.0,
    )

    def baseline(xs: list[float]) -> float:
        return sum(xs)

    def slow_fn(xs: list[float]) -> float:
        time.sleep(0.001)
        return sum(xs)

    res = verify_crossover(baseline, slow_fn, lambda n: [1.0] * n, contract)
    assert res.passed is False
    assert any(f.rule_id == "PYA-BENCH-002" for f in res.findings)
