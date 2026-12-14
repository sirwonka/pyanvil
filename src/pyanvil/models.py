"""Strict Pydantic v2 data contracts for PyAnvil verification gates."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class AuditFinding(BaseModel):
    """Single deterministic finding emitted by a PyAnvil scanner, breaker, or benchmark."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    severity: Literal["error", "warning", "note"]
    title: str
    message: str
    file_path: str = "app"
    line: int = 1
    remediation: str = ""


class RouteContract(BaseModel):
    """Locked behavioral contract for an HTTP/ASGI route."""

    model_config = ConfigDict(extra="forbid")

    method: str
    path: str
    request_body: Any = None
    headers: dict[str, str] = Field(default_factory=dict)
    expected_status: int
    schema_skeleton: dict[str, str] = Field(default_factory=dict)
    max_latency_ms: float = 500.0


class FunctionCase(BaseModel):
    """Single deterministic input/output case for a Python callable."""

    model_config = ConfigDict(extra="forbid")

    args: list[Any] = Field(default_factory=list)
    kwargs: dict[str, Any] = Field(default_factory=dict)
    expected_output: Any = None
    output_type: str = "unknown"


class FunctionContract(BaseModel):
    """Locked behavioral contract for a Python callable target."""

    model_config = ConfigDict(extra="forbid")

    target: str
    cases: list[FunctionCase] = Field(default_factory=list)
    max_call_ms: float = 250.0


class RatchetLockfile(BaseModel):
    """Persisted behavioral ratchet snapshot preventing AI edit regressions."""

    model_config = ConfigDict(extra="forbid")

    version: str = "1.0"
    routes: list[RouteContract] = Field(default_factory=list)
    functions: list[FunctionContract] = Field(default_factory=list)


class RatchetVerifyResult(BaseModel):
    """Outcome of replaying a RatchetLockfile against the current app/code."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    checked_routes: int
    checked_functions: int
    findings: list[AuditFinding] = Field(default_factory=list)


class HotpathContract(BaseModel):
    """Quantitative specification contract for a Python vs native/accelerated kernel."""

    model_config = ConfigDict(extra="forbid")

    name: str
    benchmark_elements: int = 16384
    sizes: list[int] = Field(default_factory=lambda: [256, 1024, 4096, 16384, 65536])
    max_atol: float = 1e-9
    min_speedup_x: float = 2.0
    max_p99_us: float = 5000.0
    max_memory_multiplier: float = 2.5


class HotpathSizeRow(BaseModel):
    """Measured crossover telemetry for a single payload size."""

    model_config = ConfigDict(extra="forbid")

    elements: int
    baseline_ns: float
    accelerated_ns: float
    speedup_x: float
    max_abs_error: float


class HotpathResult(BaseModel):
    """Full Spec-to-Benchmark verification result for a native/vectorized offload."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    contract_name: str
    crossover_elements: int | None
    target_speedup_x: float
    target_p99_us: float
    memory_multiplier_x: float
    max_abs_error: float
    rows: list[HotpathSizeRow] = Field(default_factory=list)
    findings: list[AuditFinding] = Field(default_factory=list)


class ControllerAuditResult(BaseModel):
    """Discrete-time falsification result for adaptive batch/rate controllers."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    deadlock_detected: bool
    limit_cycle_detected: bool
    max_overshoot_pct: float
    settling_tick: int | None
    tail_unique_states: list[float] = Field(default_factory=list)
    findings: list[AuditFinding] = Field(default_factory=list)
