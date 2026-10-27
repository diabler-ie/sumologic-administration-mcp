"""Prepared writes shared by confirmation, Teams approval, and HTTP dispatch.

Tool adapters still own Sumo payload semantics and object revalidation. This
layer owns the immutable tenant binding, review payload, expiry, and one-shot
execution capability. It performs no I/O at import time.
"""
from __future__ import annotations

import contextvars
import hashlib
import inspect
import json
import re
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from typing import Any, Awaitable, Callable, Iterator, TypeVar

from .config import Instance, TargetSnapshot, registry

T = TypeVar("T")
_SECRET = re.compile(r"(?i)password|secret|access_?key|api_?key|credential|authorization|^sig$")
_SIGNED_QUERY = re.compile(r"(?i)([?&](?:sig|signature|token|access_token|api_key|code)=)[^&\s\"'<>]+")


def sanitize_error(error: Any) -> str:
    """Strip bearer query values before an error reaches logs or persisted state."""
    return _SIGNED_QUERY.sub(r"\1[REDACTED]", str(error))


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: "[REDACTED]" if _SECRET.search(str(k)) and v else redact(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        if value.lstrip().startswith(("{", "[")):
            try:
                return json.dumps(redact(json.loads(value)), sort_keys=True)
            except ValueError:
                pass
        return sanitize_error(value)
    return value


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


@dataclass(frozen=True)
class Invocation:
    tool_name: str
    arguments_json: str = field(repr=False)
    targets: tuple[TargetSnapshot, ...] = field(default=(), repr=False)
    executing: bool = False

    def target_preview(self) -> list[dict[str, str]]:
        return [target.public() for target in self.targets]

    def validate(self) -> None:
        for target in self.targets:
            registry.validate_snapshot(target)


current_invocation: contextvars.ContextVar[Invocation | None] = contextvars.ContextVar("write_invocation", default=None)


def prepare_invocation(tool_name: str, arguments: dict[str, Any], target_names: list[str] | None = None) -> Invocation:
    if target_names is None:
        raw = arguments.get("instances")
        if raw:
            from .multi import _resolve_instances
            target_names = _resolve_instances(raw) if isinstance(raw, str) else list(raw)
        else:
            target_names = [arguments["instance"]] if arguments.get("instance") else []
        if tool_name in {"register_instance", "remove_instance"}:
            name = arguments.get("name", "")
            target_names = [name] if registry.find_by_name(name) is not None else []
    return Invocation(
        tool_name, canonical({k: v for k, v in arguments.items() if k != "confirm_token"}),
        tuple(registry.snapshot(n) for n in dict.fromkeys(target_names)),
    )


@contextmanager
def bind_invocation(invocation: Invocation) -> Iterator[None]:
    token = current_invocation.set(invocation)
    try:
        yield
    finally:
        current_invocation.reset(token)


@contextmanager
def tool_invocation(fn: Callable, args: tuple, kwargs: dict[str, Any]) -> Iterator[None]:
    """Capture targets before any tool-specific preflight awaits."""
    if current_invocation.get() is not None:
        yield
        return
    bound = inspect.signature(fn).bind_partial(*args, **kwargs)
    bound.apply_defaults()
    with bind_invocation(prepare_invocation(fn.__name__, dict(bound.arguments))):
        yield


def request_instance(name: str, method: str) -> Instance:
    """Validate the binding and return pinned credentials without a second lookup."""
    invocation = current_invocation.get()
    if invocation is None:
        return registry.get(name)
    if method.upper() not in {"GET", "HEAD", "OPTIONS"} and not invocation.executing:
        raise ValueError(f"{invocation.tool_name}: mutation refused before confirmation/approval.")
    for snapshot in invocation.targets:
        if snapshot.name == name:
            return registry.validate_snapshot(snapshot)
    raise ValueError(f"{invocation.tool_name}: '{name}' is outside the prepared target set.")


@dataclass(frozen=True)
class PreparedAction:
    invocation: Invocation = field(repr=False)
    parameters_json: str
    fingerprint: str
    policy: str
    expires_at: float

    @classmethod
    def prepare(cls, tool_name: str, parameters: dict[str, Any], *, policy: str,
                ttl: float, target_names: list[str] | None = None) -> PreparedAction:
        invocation = current_invocation.get() or prepare_invocation(
            tool_name, parameters.get("arguments", parameters), target_names,
        )
        if invocation.tool_name != tool_name:
            raise ValueError("Approval tool does not match the prepared invocation.")
        invocation.validate()
        original = json.loads(invocation.arguments_json)
        # Existing derived identity/baseline fields remain visible; the complete
        # original arguments prevent a helper from omitting requested changes.
        details = {**parameters, "requested_arguments": original, "target_bindings": invocation.target_preview()}
        fingerprint = hashlib.sha256(canonical({"tool": tool_name, "policy": policy, "details": details}).encode()).hexdigest()
        return cls(invocation, canonical(redact(details)), fingerprint, policy, time.monotonic() + ttl)

    def parameters(self) -> dict[str, Any]:
        return json.loads(self.parameters_json)


class ActionRunner:
    """One execution claim per prepared action, including bypassed approvals."""
    def __init__(self, action: PreparedAction):
        self.action = action
        self._lock = threading.Lock()
        self._claimed = False

    async def run(self, execute: Callable[[], Awaitable[T]]) -> T:
        with self._lock:
            if self._claimed:
                raise ValueError("Prepared action already consumed; execution refused.")
            self._claimed = True
            if time.monotonic() > self.action.expires_at:
                raise ValueError("Prepared action expired; request a fresh approval.")
        self.action.invocation.validate()
        with bind_invocation(replace(self.action.invocation, executing=True)):
            return await execute()
