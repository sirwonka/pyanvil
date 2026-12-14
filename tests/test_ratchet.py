"""Tests for Engine 1: Behavioral Regression Ratchet (ASGI routes & Python functions)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from pydantic import BaseModel

from pyanvil.ratchet import (
    check_asgi_ratchet,
    extract_schema_skeleton,
    lock_asgi_routes,
    lock_function_cases,
)


class ItemResponse(BaseModel):
    item_id: int
    name: str
    price: float
    active: bool


def _build_app(mode: str = "healthy") -> FastAPI:
    state: dict[str, str] = {}

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        state["booted"] = "yes"
        yield
        state.clear()

    app = FastAPI(lifespan=lifespan)

    @app.get("/api/items")
    async def list_items() -> dict[str, object]:
        if mode == "status_regression":
            from fastapi import HTTPException

            raise HTTPException(status_code=500, detail="broken edit")
        if mode == "missing_field":
            return {"booted": state.get("booted"), "items": [{"item_id": 1, "name": "widget"}]}
        if mode == "type_drift":
            return {
                "booted": state.get("booted"),
                "items": [{"item_id": 1, "name": "widget", "price": "19.99", "active": True}],
            }
        return {
            "booted": state.get("booted"),
            "items": [{"item_id": 1, "name": "widget", "price": 19.99, "active": True}],
        }

    return app


def test_schema_skeleton_ignores_dynamic_values() -> None:
    s1 = extract_schema_skeleton({"id": 101, "ts": "2026-12-13T00:00:00Z", "items": [{"ok": True}]})
    s2 = extract_schema_skeleton(
        {"id": 999, "ts": "2026-12-14T12:34:56Z", "items": [{"ok": False}]}
    )
    assert s1 == s2


def test_asgi_ratchet_passes_when_unchanged(tmp_path: Path) -> None:
    lock_path = tmp_path / "pyanvil.lock.json"
    app_v1 = _build_app("healthy")
    lock = lock_asgi_routes(app_v1, lock_path)
    assert len(lock.routes) == 1
    assert lock.routes[0].schema_skeleton["$.booted"] == "str"

    res = check_asgi_ratchet(_build_app("healthy"), lock_path)
    assert res.passed is True
    assert res.checked_routes == 1
    assert res.findings == []


def test_asgi_ratchet_catches_status_regression(tmp_path: Path) -> None:
    lock_path = tmp_path / "pyanvil.lock.json"
    lock_asgi_routes(_build_app("healthy"), lock_path)
    res = check_asgi_ratchet(_build_app("status_regression"), lock_path)
    assert res.passed is False
    assert any(f.rule_id == "PYA-RATCHET-001" for f in res.findings)


def test_asgi_ratchet_catches_dropped_field(tmp_path: Path) -> None:
    lock_path = tmp_path / "pyanvil.lock.json"
    lock_asgi_routes(_build_app("healthy"), lock_path)
    res = check_asgi_ratchet(_build_app("missing_field"), lock_path)
    assert res.passed is False
    assert any(f.rule_id == "PYA-RATCHET-002" for f in res.findings)


def test_asgi_ratchet_catches_type_drift(tmp_path: Path) -> None:
    lock_path = tmp_path / "pyanvil.lock.json"
    lock_asgi_routes(_build_app("healthy"), lock_path)
    res = check_asgi_ratchet(_build_app("type_drift"), lock_path)
    assert res.passed is False
    assert any(f.rule_id == "PYA-RATCHET-003" for f in res.findings)


def test_function_ratchet_locks_and_detects_regression(tmp_path: Path) -> None:
    mod_file = tmp_path / "calc_mod.py"
    mod_file.write_text(
        "def compute_fee(cents: int) -> int:\n    return (cents * 3) // 100\n", encoding="utf-8"
    )

    lock_path = tmp_path / "pyanvil.lock.json"
    lock_function_cases(f"{mod_file}:compute_fee", [([1000], {}), ([2500], {})], lock_path)

    res_ok = check_asgi_ratchet(None, lock_path)
    assert res_ok.passed is True
    assert res_ok.checked_functions == 1

    # Simulate an AI edit introducing a rounding bug
    mod_file.write_text(
        "def compute_fee(cents: int) -> int:\n    return int(cents * 0.02)\n", encoding="utf-8"
    )
    res_bad = check_asgi_ratchet(None, lock_path)
    assert res_bad.passed is False
    assert any(f.rule_id == "PYA-RATCHET-005" for f in res_bad.findings)
