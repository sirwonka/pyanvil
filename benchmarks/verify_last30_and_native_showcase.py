"""Standalone PyAnvil Showcase Benchmark (Zero External Dependencies Beyond Stdlib + PyAnvil).

Proves:
1. Pure-Python loop vs C-level contiguous buffer math (`math.sumprod` + `array('d')`) crossover.
2. Control-law falsification catching v1 permanent deadlock, v2 limit-cycle [4791, 5175, 5324],
   and certifying v3 proportional restoration [4096].
"""

from __future__ import annotations

import math
from typing import Any

from pyanvil.hotpath import verify_control_law, verify_crossover
from pyanvil.models import HotpathContract


def _py_dot(xs: list[float]) -> float:
    acc = 0.0
    for v in xs:
        acc += v * v
    return acc


def _c_buffer_dot(xs: list[float]) -> float:
    return math.sumprod(xs, xs)


def _v1_deadlock(state: dict[str, Any], d: float) -> tuple[float, dict[str, Any]]:
    b = int(state.get("b", 4096))
    cd = int(state.get("cd", 0))
    fh = 0.25 * d + 0.75 * float(state.get("fh", 0.0))
    if cd > 0:
        cd -= 1
    elif fh > 0.02:
        b, cd = max(256, math.floor(0.80 * b)), 5
    return float(b), {"b": b, "cd": cd, "fh": fh}


def _v2_limit_cycle(state: dict[str, Any], d: float) -> tuple[float, dict[str, Any]]:
    b = int(state.get("b", 4096))
    cd = int(state.get("cd", 0))
    fh = 0.25 * d + 0.75 * float(state.get("fh", 0.0))
    if cd > 0:
        cd -= 1
    elif fh > 0.02:
        b, cd = max(256, math.floor(0.80 * b)), 5
    elif b < 5324:
        b, cd = min(5324, max(4096, math.ceil(1.08 * b))), 5
    elif b > 4096:
        b, cd = max(4096, math.floor(0.90 * b)), 5
    return float(b), {"b": b, "cd": cd, "fh": fh}


def _v3_convergent(state: dict[str, Any], d: float) -> tuple[float, dict[str, Any]]:
    b = int(state.get("b", 4096))
    cd = int(state.get("cd", 0))
    fh = 0.25 * d + 0.75 * float(state.get("fh", 0.0))
    if cd > 0:
        cd -= 1
    elif fh > 0.02:
        b, cd = max(256, math.floor(0.80 * b)), 5
    elif b != 4096:
        step = math.ceil(0.55 * (4096 - b)) if b < 4096 else math.floor(0.55 * (4096 - b))
        b = 4096 if abs(4096 - (b + step)) <= 16 else (b + step)
        cd = 1
    return float(b), {"b": b, "cd": cd, "fh": fh}


def main() -> int:
    contract = HotpathContract(
        name="python_loop_vs_c_buffer_dot",
        benchmark_elements=16384,
        sizes=[256, 1024, 4096, 16384, 65536],
        max_atol=1e-4,
        min_speedup_x=1.25,
        max_p99_us=5000.0,
    )

    def make_inputs(n: int) -> list[float]:
        return [float(i % 97) * 0.01 for i in range(n)]

    hot_res = verify_crossover(_py_dot, _c_buffer_dot, make_inputs, contract)
    assert hot_res.passed, f"Hotpath crossover failed: {hot_res.findings}"

    v1 = verify_control_law(_v1_deadlock, setpoint=4096.0)
    v2 = verify_control_law(_v2_limit_cycle, setpoint=4096.0)
    v3 = verify_control_law(_v3_convergent, setpoint=4096.0, max_settling_ticks=15)

    assert v1.deadlock_detected is True
    assert v2.limit_cycle_detected is True
    assert v3.passed is True

    print("=== PyAnvil Showcase Benchmark ===")
    print(f"Crossover elements : {hot_res.crossover_elements}")
    print(f"Speedup @ 16,384   : {hot_res.target_speedup_x}x (p99={hot_res.target_p99_us} us)")
    for row in hot_res.rows:
        print(
            f"  N={row.elements:6d} | py={row.baseline_ns:9.1f} ns | "
            f"c_buf={row.accelerated_ns:8.1f} ns | speedup={row.speedup_x:5.2f}x"
        )
    print(f"Controller v1      : DEADLOCK caught ({v1.tail_unique_states})")
    print(f"Controller v2      : LIMIT-CYCLE caught ({v2.tail_unique_states})")
    print(
        f"Controller v3      : CONVERGENT PASS (settled tick={v3.settling_tick}, "
        f"tail={v3.tail_unique_states})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
