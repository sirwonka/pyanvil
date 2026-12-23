"""Safe target symbol resolution, strict env-scrubbed subprocess isolation, and ASGI lifespan."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import json
import os
import subprocess
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, redirect_stdout
from importlib.machinery import PathFinder
from pathlib import Path
from typing import Any

import httpx

STRICT_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "PATH",
        "SYSTEMROOT",
        "PATHEXT",
        "COMSPEC",
        "TEMP",
        "TMP",
        "LANG",
        "LC_ALL",
    }
)


def build_scrubbed_env() -> dict[str, str]:
    """Inherit only the explicitly selected process and locale settings."""
    return {key: os.environ[key] for key in STRICT_ENV_ALLOWLIST if key in os.environ}


def _validate_spec_syntax(spec: str) -> tuple[str, str]:
    if not isinstance(spec, str) or not spec.strip():
        raise ValueError("Target spec cannot be empty")
    if spec.startswith("-") or any(ord(ch) < 32 for ch in spec):
        raise ValueError(f"Invalid characters or leading '-' in target spec: {spec!r}")
    if ":" not in spec:
        raise ValueError(f"Target spec must be 'module:attr' or 'file.py:attr', got: {spec!r}")
    module_or_path, attr_name = spec.rsplit(":", 1)
    if not module_or_path or not attr_name:
        raise ValueError(f"Target spec must provide both module/file and attribute: {spec!r}")
    return module_or_path, attr_name


class WorkspaceError(ValueError):
    """A safe workspace policy message with no paths or target output."""


def is_link(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


def reject_symlink_chain(candidate: Path) -> None:
    """Inspect lexical ancestors before resolving anything, including Windows junctions."""
    path = candidate.absolute()
    for component in (*reversed(path.parents), path):
        if is_link(component):
            raise WorkspaceError("Refusing symlinked path component")


def workspace_path(candidate: Path, workspace_root: Path) -> Path:
    """Anchor relative inputs to the configured root and exclude traversal before I/O."""
    root = workspace_root.absolute()
    if ".." in candidate.parts or (candidate.anchor and not candidate.is_absolute()):
        raise WorkspaceError("Path escapes workspace root")
    path = root / candidate
    if not path.is_relative_to(root):
        raise WorkspaceError("Path escapes workspace root")
    if os.name == "nt" and any(":" in p for p in path.relative_to(root).parts):
        raise WorkspaceError("Alternate data streams are not supported")
    reject_symlink_chain(path)
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(root.resolve(strict=True)):
        raise WorkspaceError("Path escapes workspace root")
    return resolved


def _workspace_module(name: str, root: Path) -> Any:
    """Resolve each package under root before executing any of its code."""
    directory = root
    parts = name.split(".")
    if not all(part.isidentifier() for part in parts):
        raise ValueError("Invalid module name")
    for index, part in enumerate(parts, start=1):
        prefix = ".".join(parts[:index])
        reject_symlink_chain(directory / part)
        spec = PathFinder.find_spec(prefix, [str(directory)])
        if spec is None:
            raise ValueError("Target module must be inside workspace root")
        if spec.origin is not None:
            source = workspace_path(Path(spec.origin), root)
            if source.suffix != ".py" or not source.is_file():
                raise ValueError("Expected a Python source module")
        elif index == len(parts):
            raise ValueError("Expected a Python source module")
        if index < len(parts):
            if spec.submodule_search_locations is None:
                raise ValueError("Expected a package")
            directory = workspace_path(directory / part, root)
        # Reject collisions with builtins, cached modules or other import hooks.
        actual = importlib.util.find_spec(prefix)
        if actual is None or actual.origin != spec.origin:
            raise ValueError("Target module resolves outside workspace root")
    return importlib.import_module(name)


def load_symbol(spec: str, workspace_root: Path | None = None) -> Any:
    """Resolve `module.path:attr` or `path/to/file.py:attr` into a Python object."""
    module_or_path, attr_name = _validate_spec_syntax(spec)
    if workspace_root is not None:
        workspace_root = workspace_path(Path("."), workspace_root)
        if sys.path[0:1] != [str(workspace_root)]:
            sys.path.insert(0, str(workspace_root))
    if module_or_path.endswith(".py") or "/" in module_or_path or "\\" in module_or_path:
        raw_path = Path(module_or_path)
        if workspace_root is not None:
            file_path = workspace_path(raw_path, workspace_root)
        else:
            reject_symlink_chain(raw_path)
            file_path = raw_path.resolve()
        if file_path.suffix != ".py":
            raise ValueError("Target must be a Python source file")
        if not file_path.is_file():
            raise FileNotFoundError(f"Target Python file not found: {file_path}")
        mod_name = f"pyanvil_target_{file_path.stem}_{abs(hash(str(file_path)))}"
        mod_spec = importlib.util.spec_from_file_location(mod_name, file_path)
        if mod_spec is None or mod_spec.loader is None:
            raise ImportError(f"Could not create module spec for {file_path}")
        module = importlib.util.module_from_spec(mod_spec)
        sys.modules[mod_name] = module
        mod_spec.loader.exec_module(module)
    elif workspace_root is not None:
        module = _workspace_module(module_or_path, workspace_root)
    else:
        cwd_str = str(Path.cwd())
        if cwd_str not in sys.path:
            sys.path.insert(0, cwd_str)
        module = importlib.import_module(module_or_path)

    obj: Any = module
    for part in attr_name.split("."):
        obj = getattr(obj, part)
    return obj


def run_isolated_worker(
    action: str,
    payload: dict[str, Any],
    *,
    python_executable: str | Path | None = None,
    workspace_root: Path | None = None,
    timeout_sec: float = 30.0,
) -> dict[str, Any]:
    """Execute dynamic ASGI/callable verification in a secret-scrubbed child Python process."""
    if timeout_sec <= 0:
        raise ValueError("timeout_sec must be positive")
    py_exe = Path(python_executable if python_executable is not None else sys.executable)
    if str(py_exe).startswith("-") or not py_exe.is_file():
        raise ValueError("Expected the path of a trusted Python interpreter")
    if os.name == "nt" and py_exe.suffix.lower() != ".exe":
        raise ValueError("Invalid python_executable path")

    cwd_path = workspace_path(Path("."), workspace_root) if workspace_root else Path.cwd()
    pkg_src = str(Path(__file__).resolve().parents[1])
    # Bootstrap the trusted worker before adding the target directory to sys.path.
    bootstrap = (
        "import sys; sys.path.insert(0, sys.argv[1]); "
        "from pyanvil.target_loader import _worker_main; raise SystemExit(_worker_main())"
    )

    req_json = json.dumps(
        {
            "action": action,
            "payload": payload,
            "workspace_root": str(cwd_path) if workspace_root is not None else None,
        }
    )
    proc = subprocess.run(  # noqa: S603 - fixed argv list, shell=False, strict allowlisted env
        [str(py_exe.absolute()), "-I", "-B", "-X", "utf8", "-c", bootstrap, pkg_src],
        cwd=str(cwd_path),
        env=build_scrubbed_env(),
        input=req_json,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        check=False,
    )
    if proc.returncode != 0:
        if workspace_root is not None:
            # Tracebacks and arbitrary app output do not belong on the MCP channel.
            raise RuntimeError(f"Isolated worker failed (exit {proc.returncode})")
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise RuntimeError(f"Isolated worker failed: {detail}")
    parsed = json.loads(proc.stdout)
    if not isinstance(parsed, dict):
        raise RuntimeError("Isolated worker returned invalid payload")
    return parsed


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


def _worker_run() -> dict[str, Any]:
    from pyanvil.breakers import probe_asgi_security
    from pyanvil.hotpath import verify_control_law
    from pyanvil.ratchet import check_asgi_ratchet, lock_asgi_routes

    req = json.loads(sys.stdin.read())
    action = req["action"]
    payload = req["payload"]
    ws_raw = req.get("workspace_root")
    ws_root = Path(ws_raw) if isinstance(ws_raw, str) and ws_raw else None

    sys.path.insert(0, str(Path.cwd()))
    if action == "probe_asgi":
        app = load_symbol(str(payload["app"]), workspace_root=ws_root)
        findings = probe_asgi_security(app)
        out: dict[str, Any] = {
            "passed": not any(f.severity == "error" for f in findings),
            "finding_count": len(findings),
            "findings": [f.model_dump() for f in findings],
        }
    elif action == "ratchet_check":
        app = load_symbol(str(payload["app"]), workspace_root=ws_root)
        res = check_asgi_ratchet(app, Path(str(payload["lockfile"])), workspace_root=ws_root)
        out = res.model_dump()
    elif action == "ratchet_lock":
        app = load_symbol(str(payload["app"]), workspace_root=ws_root)
        lock = lock_asgi_routes(app, Path(str(payload["lockfile"])))
        out = lock.model_dump()
    elif action == "verify_control_law":
        fn = load_symbol(str(payload["fn"]), workspace_root=ws_root)
        ctrl = verify_control_law(
            fn,
            setpoint=float(payload.get("setpoint", 4096.0)),
            max_overshoot_pct=float(payload.get("max_overshoot_pct", 30.0)),
            max_settling_ticks=int(payload.get("max_settling_ticks", 15)),
        )
        out = ctrl.model_dump()
    else:
        raise ValueError(f"Unsupported worker action: {action}")

    return out


def _worker_main() -> int:
    with redirect_stdout(sys.stderr):
        out = _worker_run()
    sys.stdout.write(json.dumps(out, allow_nan=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(_worker_main())
