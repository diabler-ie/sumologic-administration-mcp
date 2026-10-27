"""Instance registry and deployment URL configuration."""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

DEPLOYMENT_URLS: dict[str, str] = {
    "us1": "https://api.sumologic.com/api",
    "us2": "https://api.us2.sumologic.com/api",
    "eu": "https://api.eu.sumologic.com/api",
    "au": "https://api.au.sumologic.com/api",
    "de": "https://api.de.sumologic.com/api",
    "jp": "https://api.jp.sumologic.com/api",
    "ca": "https://api.ca.sumologic.com/api",
    "kr": "https://api.kr.sumologic.com/api",
    "ch": "https://api.ch.sumologic.com/api",
    "fed": "https://api.fed.sumologic.com/api",
}

# Legacy US1 endpoint — many orgs only authenticate here
LEGACY_US1_URL = "https://api.sumologic.com/api"

# SUMO_MCP_CONFIG_DIR overrides where instances.json, approval.json, jobs/, signals/,
# and server logs live — used by containerized deploys and by derived servers
# that must not share the default credential files.
DEFAULT_CONFIG_DIR = Path("~/.sumologic-mcp").expanduser()
CONFIG_DIR = Path(os.environ.get("SUMO_MCP_CONFIG_DIR") or DEFAULT_CONFIG_DIR).expanduser()
INSTANCES_FILE = CONFIG_DIR / "instances.json"


@dataclass(frozen=True)
class StatePaths:
    root: Path

    @property
    def jobs(self) -> Path:
        return self.root / "jobs"

    @property
    def signals(self) -> Path:
        return self.root / "signals"


state_paths = StatePaths(CONFIG_DIR)


@dataclass(frozen=True)
class Instance:
    name: str
    access_id: str
    access_key: str = field(repr=False)  # never let a logged repr leak the secret
    deployment: str
    base_url: str
    instance_type: str = "child"


@dataclass(frozen=True)
class TargetSnapshot:
    """Private immutable routing context; credentials are never displayed."""
    instance: Instance = field(repr=False)
    revision: str

    @property
    def name(self) -> str:
        return self.instance.name

    def public(self) -> dict[str, str]:
        return {"name": self.name, "base_url": self.instance.base_url, "revision": self.revision}


class InstanceRegistry:
    """In-memory registry of named Sumo Logic instances."""

    def __init__(self) -> None:
        self._instances: dict[str, Instance] = {}
        self._revisions: dict[str, str] = {}
        self._lock = threading.RLock()

    def add(self, instance: Instance) -> None:
        with self._lock:
            self._instances[instance.name] = instance
            self._revisions[instance.name] = uuid.uuid4().hex

    def find_by_name(self, name: str) -> Instance | None:
        """Return an instance by exact name, or None."""
        with self._lock:
            return self._instances.get(name)

    def find_by_credentials(self, access_id: str) -> Instance | None:
        """Return an existing instance that uses the same access_id, if any."""
        for inst in self._values():
            if inst.access_id == access_id:
                return inst
        return None

    def get(self, name: str) -> Instance:
        with self._lock:
            return self._get(name)

    def _get(self, name: str) -> Instance:
        if name not in self._instances:
            available = ", ".join(self._instances.keys()) or "(none)"
            raise ValueError(
                f"Instance '{name}' not registered. Available: {available}. "
                f"Use register_instance to add it."
            )
        return self._instances[name]

    def remove(self, name: str) -> bool:
        with self._lock:
            self._revisions.pop(name, None)
            return self._instances.pop(name, None) is not None

    def _values(self) -> list[Instance]:
        with self._lock:
            return list(self._instances.values())

    def snapshot(self, name: str) -> TargetSnapshot:
        with self._lock:
            inst = self._get(name)
            return TargetSnapshot(inst, self._revisions[name])

    def validate_snapshot(self, snapshot: TargetSnapshot) -> Instance:
        """Validate and return the captured routing data under one lock.

        Callers must use the returned Instance, never resolve its alias again.
        No lock is held during HTTP I/O or human approval.
        """
        with self._lock:
            if (self._revisions.get(snapshot.name) != snapshot.revision
                    or self._instances.get(snapshot.name) is not snapshot.instance):
                raise ValueError(
                    f"NOT executed on '{snapshot.name}': instance registration changed "
                    "after preparation. Re-run for a fresh confirmation or approval."
                )
            return snapshot.instance

    def commit_validated(self, instance: Instance, expected: Instance | None) -> None:
        """Atomically publish validated credentials and persist, or roll back."""
        with self._lock:
            if self._instances.get(instance.name) is not expected:
                raise ValueError("Instance registration changed during validation; retry.")
            for current in self._instances.values():
                if current.name == instance.name:
                    continue
                if current.name.lower() == instance.name.lower() or current.access_id == instance.access_id:
                    raise ValueError(f"Name or credentials already registered as '{current.name}'.")
            old_revision = self._revisions.get(instance.name)
            self.add(instance)
            try:
                self.save_to_file()
            except BaseException:
                self.remove(instance.name)
                if expected is not None and old_revision is not None:
                    self._instances[instance.name] = expected
                    self._revisions[instance.name] = old_revision
                raise

    def remove_persisted(self, name: str) -> bool:
        with self._lock:
            existing = self._instances.get(name)
            if existing is None:
                return False
            revision = self._revisions[name]
            self.remove(name)
            try:
                self.save_to_file()
            except BaseException:
                self._instances[name] = existing
                self._revisions[name] = revision
                raise
            return True

    def list_names(self, include_parent: bool = True) -> list[str]:
        """Return registered instance names, optionally excluding parent instances."""
        return [
            inst.name for inst in self._values()
            if include_parent or inst.instance_type != "parent"
        ]

    def list_child_names(self) -> list[str]:
        """Return only child instance names (excludes parent)."""
        return self.list_names(include_parent=False)

    def get_parent_names(self) -> list[str]:
        """Return names of parent instances."""
        return [
            inst.name for inst in self._values()
            if inst.instance_type == "parent"
        ]

    def list_all(self) -> list[dict[str, str]]:
        return [
            {
                "name": inst.name,
                "deployment": inst.deployment,
                "base_url": inst.base_url,
                "instance_type": inst.instance_type,
            }
            for inst in self._values()
        ]

    def load_from_file(self) -> int:
        with self._lock:
            return self._load_from_file()

    def _load_from_file(self) -> int:
        """Load instances from config file. Returns count loaded.

        All-or-nothing: entries are parsed and validated into a staging dict
        first, and the live registry is only touched after the whole file
        parses cleanly — a malformed entry must not leave a half-loaded
        registry behind a "0 loaded" return (2026-08-27 review finding,
        ported from qualys-mcp). Intra-file duplicates are still skipped
        with a warning; a malformed entry (missing key, wrong type) aborts
        the whole load.
        """
        if not INSTANCES_FILE.exists():
            return 0
        try:
            data = json.loads(INSTANCES_FILE.read_text())
            staged: dict[str, Instance] = {}
            seen_credentials: dict[str, str] = {}  # access_id -> instance name
            for entry in data.get("instances", []):
                aid = entry["access_id"]
                entry_name = entry["name"]

                # Skip duplicate credentials (keep the first one seen)
                if aid in seen_credentials:
                    logger.warning(
                        "Skipping duplicate instance %r — same credentials as %r",
                        entry_name,
                        seen_credentials[aid],
                    )
                    continue

                # Skip case-insensitive name collisions (keep the first one seen)
                name_lower = entry_name.lower()
                existing_lower = {n.lower() for n in self._instances} | {
                    n.lower() for n in staged
                }
                if name_lower in existing_lower:
                    logger.warning(
                        "Skipping instance %r — case-insensitive duplicate of an existing name",
                        entry_name,
                    )
                    continue

                staged[entry_name] = Instance(
                    name=entry_name,
                    access_id=aid,
                    access_key=entry["access_key"],
                    deployment=entry.get("deployment", "us1"),
                    base_url=entry.get("base_url", LEGACY_US1_URL),
                    instance_type=entry.get("instance_type", "child"),
                )
                seen_credentials[aid] = entry_name
        except Exception as e:
            logger.warning(
                "Failed to load instances from %s: %s — registry left unchanged",
                INSTANCES_FILE, e,
            )
            return 0
        for inst in staged.values():
            self.add(inst)
        return len(staged)

    def save_to_file(self) -> None:
        """Persist current instances to config file."""
        with self._lock:
            self._save_to_file()

    def _save_to_file(self) -> None:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = {
            "instances": [
                {
                    "name": inst.name,
                    "access_id": inst.access_id,
                    "access_key": inst.access_key,
                    "deployment": inst.deployment,
                    "base_url": inst.base_url,
                    "instance_type": inst.instance_type,
                }
                for inst in self._instances.values()
            ]
        }
        fd, tmp_path = tempfile.mkstemp(
            dir=str(CONFIG_DIR), suffix=".tmp", prefix="instances_",
        )
        try:
            with os.fdopen(fd, "w") as f:
                f.write(json.dumps(data, indent=2))
            os.chmod(tmp_path, 0o600)
            os.rename(tmp_path, str(INSTANCES_FILE))
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise


# Global registry
registry = InstanceRegistry()
