"""Tests for Engine 2: AST Slowdown/SQL Scanner & Live ASGI 4-Hole SaaS Breaker."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from pyanvil.breakers import probe_asgi_security, scan_source_tree


class GeneratePayload(BaseModel):
    prompt: str = "hello"
    amount: int = 1


def _build_vulnerable_vibe_app() -> FastAPI:
    app = FastAPI()

    # Hole 1: Unauthenticated AI bill-burner / Stripe credit endpoint
    @app.post("/api/ai/generate")
    async def ai_generate(body: GeneratePayload) -> dict[str, object]:
        if body.amount < 0:
            raise ValueError("negative amount exploded")  # Hole 3: Unhandled 500 crash
        return {"credits_spent": body.amount, "result": "ok"}

    # Hole 2: Cross-tenant IDOR DELETE without checking X-Tenant-ID ownership
    @app.delete("/api/files/{file_id}")
    async def delete_file(file_id: str) -> dict[str, str]:
        return {"deleted": file_id}

    return app


def _build_hardened_app() -> FastAPI:
    app = FastAPI()

    def _require_tenant(authorization: str | None, tenant_id: str | None) -> str:
        if not authorization or authorization == "Bearer expired.token.probe":
            raise HTTPException(status_code=401, detail="unauthorized")
        if not tenant_id or tenant_id == "foreign_tenant_probe":
            raise HTTPException(status_code=403, detail="forbidden")
        return tenant_id

    @app.post("/api/ai/generate")
    async def ai_generate(
        body: GeneratePayload,
        authorization: str | None = Header(default=None),
        x_tenant_id: str | None = Header(default=None),
    ) -> dict[str, object]:
        _require_tenant(authorization, x_tenant_id)
        if body.amount < 0:
            raise HTTPException(status_code=422, detail="invalid amount")
        return {"credits_spent": body.amount}

    @app.delete("/api/files/{file_id}")
    async def delete_file(
        file_id: str,
        authorization: str | None = Header(default=None),
        x_tenant_id: str | None = Header(default=None),
    ) -> dict[str, str]:
        _require_tenant(authorization, x_tenant_id)
        return {"deleted": file_id}

    return app


def test_probe_catches_vulnerable_vibe_app_holes() -> None:
    app = _build_vulnerable_vibe_app()
    findings = probe_asgi_security(app)
    rule_ids = {f.rule_id for f in findings}
    assert "PYA-SEC-001" in rule_ids
    assert "PYA-SEC-002" in rule_ids
    assert "PYA-SEC-003" in rule_ids


def test_probe_passes_hardened_app() -> None:
    app = _build_hardened_app()
    findings = probe_asgi_security(app)
    errors = [f for f in findings if f.severity == "error"]
    assert errors == []


def test_ast_scanner_detects_async_blockers_n_plus_1_and_unscoped_sql(tmp_path: Path) -> None:
    bad_file = tmp_path / "slow_routes.py"
    bad_file.write_text(
        (
            "import time\n"
            "import requests\n\n"
            "async def handler(db, ids):\n"
            "    time.sleep(0.5)\n"
            "    requests.get('https://example.com')\n"
            "    for item_id in ids:\n"
            "        db.execute(f'DELETE FROM files WHERE id = {item_id}')\n"
        ),
        encoding="utf-8",
    )
    findings = scan_source_tree(tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert "PYA-PERF-001" in rule_ids
    assert "PYA-PERF-002" in rule_ids
    assert "PYA-SEC-004" in rule_ids
    assert "PYA-SEC-005" in rule_ids


def test_ast_scanner_clean_on_scoped_async_code(tmp_path: Path) -> None:
    good_file = tmp_path / "clean_routes.py"
    good_file.write_text(
        (
            "import asyncio\n\n"
            "async def handler(db, tenant_id: str, file_id: str) -> None:\n"
            "    await asyncio.sleep(0.01)\n"
            "    db.execute('DELETE FROM files WHERE id = :id AND tenant_id = :tid', "
            "{'id': file_id, 'tid': tenant_id})\n"
        ),
        encoding="utf-8",
    )
    findings = scan_source_tree(tmp_path)
    assert findings == []


def test_ast_scanner_rejects_symlink_target(tmp_path: Path, monkeypatch) -> None:
    import pytest

    real_file = tmp_path / "real.py"
    real_file.write_text("X = 1\n", encoding="utf-8")
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == real_file)
    with pytest.raises(ValueError, match="Refusing to scan symlinked target"):
        scan_source_tree(real_file)


def test_sql_scan_checks_each_where_predicate_and_whole_fstrings(tmp_path: Path) -> None:
    source = tmp_path / "routes.py"
    source.write_text(
        "db.execute('DELETE FROM files')\n"
        "db.execute('UPDATE files SET tenant_id = :t WHERE id = :f')\n"
        "db.execute('DELETE FROM files WHERE id = :tenant_id -- tenant_id')\n"
        "db.execute('DELETE FROM files WHERE tenant_id = :t; DELETE FROM files')\n"
        "db.execute(f'DELETE FROM files WHERE id = {item} AND tenant_id = :t')\n",
        encoding="utf-8",
    )
    assert [(f.rule_id, f.line) for f in scan_source_tree(source)] == [
        ("PYA-SEC-004", 1),
        ("PYA-SEC-004", 2),
        ("PYA-SEC-004", 3),
        ("PYA-SEC-004", 4),
        ("PYA-SEC-005", 5),
    ]
