"""Safe target symbol resolution and ASGI lifespan client helpers."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx


def load_symbol(spec: str) -> Any:
    """Resolve `module.path:attr` or `path/to/file.py:attr` into a Python object."""
    if ":" not in spec:
        raise ValueError(f"Target spec must be 'module:attr' or 'file.py:attr', got: {spec!r}")
    module_or_path, attr_name = spec.rsplit(":", 1)
    if module_or_path.endswith(".py") or "/" in module_or_path or "\\" in module_or_path:
        file_path = Path(module_or_path).resolve()
        if not file_path.is_file():
            raise FileNotFoundError(f"Target Python file not found: {file_path}")
        mod_name = f"pyanvil_target_{file_path.stem}_{abs(hash(str(file_path)))}"
        mod_spec = importlib.util.spec_from_file_location(mod_name, file_path)
        if mod_spec is None or mod_spec.loader is None:
            raise ImportError(f"Could not create module spec for {file_path}")
        module = importlib.util.module_from_spec(mod_spec)
        sys.modules[mod_name] = module
        mod_spec.loader.exec_module(module)
    else:
        cwd_str = str(Path.cwd())
        if cwd_str not in sys.path:
            sys.path.insert(0, cwd_str)
        module = importlib.import_module(module_or_path)

    obj: Any = module
    for part in attr_name.split("."):
        obj = getattr(obj, part)
    return obj


@asynccontextmanager
async def asgi_lifespan_client(app: Any) -> AsyncIterator[httpx.AsyncClient]:
    """Run ASGI lifespan startup/shutdown around an in-memory httpx AsyncClient."""
    in_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    out_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    lifespan_task: asyncio.Task[Any] | None = None
    lifespan_active = False

    async def receive() -> dict[str, Any]:
        return await in_queue.get()

    async def send(message: dict[str, Any]) -> None:
        await out_queue.put(message)

    try:
        lifespan_task = asyncio.create_task(
            app(
                {"type": "lifespan", "asgi": {"version": "3.0", "spec_version": "2.0"}},
                receive,
                send,
            )
        )
        await in_queue.put({"type": "lifespan.startup"})
        msg = await asyncio.wait_for(out_queue.get(), timeout=3.0)
        if msg.get("type") == "lifespan.startup.complete":
            lifespan_active = True
    except Exception:
        if lifespan_task is not None and not lifespan_task.done():
            lifespan_task.cancel()
        lifespan_task = None

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://pyanvil.local"
        ) as client:
            yield client
    finally:
        if lifespan_active and lifespan_task is not None:
            try:
                await in_queue.put({"type": "lifespan.shutdown"})
                await asyncio.wait_for(out_queue.get(), timeout=3.0)
            except Exception:
                if not lifespan_task.done():
                    lifespan_task.cancel()
            try:
                await asyncio.wait_for(lifespan_task, timeout=2.0)
            except Exception:
                if not lifespan_task.done():
                    lifespan_task.cancel()
        elif lifespan_task is not None and not lifespan_task.done():
            lifespan_task.cancel()
