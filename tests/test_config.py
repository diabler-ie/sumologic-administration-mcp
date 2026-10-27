"""Unit tests for instance registry and config persistence."""

from __future__ import annotations

import json
import logging
import os
import stat
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from sumologic_mcp.config import Instance, InstanceRegistry


class TestInstanceRegistry:
    def test_add_and_get(self) -> None:
        reg = InstanceRegistry()
        inst = Instance(
            name="test",
            access_id="SUID1",
            access_key="key1",
            deployment="us1",
            base_url="https://api.sumologic.com/api",
        )
        reg.add(inst)
        assert reg.get("test") is inst

    def test_get_missing_raises(self) -> None:
        reg = InstanceRegistry()
        with pytest.raises(ValueError, match="not registered"):
            reg.get("nonexistent")

    def test_find_by_credentials(self) -> None:
        reg = InstanceRegistry()
        inst = Instance(
            name="a", access_id="SUID1", access_key="k",
            deployment="us1", base_url="https://api.sumologic.com/api",
        )
        reg.add(inst)
        assert reg.find_by_credentials("SUID1") is inst
        assert reg.find_by_credentials("SUID_OTHER") is None

    def test_list_child_names_excludes_parent(self) -> None:
        reg = InstanceRegistry()
        reg.add(Instance(
            name="parent", access_id="P1", access_key="k",
            deployment="us1", base_url="https://api.sumologic.com/api",
            instance_type="parent",
        ))
        reg.add(Instance(
            name="child1", access_id="C1", access_key="k",
            deployment="us1", base_url="https://api.sumologic.com/api",
            instance_type="child",
        ))
        assert reg.list_child_names() == ["child1"]
        assert "parent" in reg.list_names(include_parent=True)


class TestConfigRoundTrip:
    def test_save_and_load(self, tmp_path: Path) -> None:
        config_dir = tmp_path / ".sumologic-mcp"
        instances_file = config_dir / "instances.json"

        reg = InstanceRegistry()
        reg.add(Instance(
            name="acme", access_id="SUID_ACME", access_key="secret",
            deployment="us1", base_url="https://api.sumologic.com/api",
        ))
        reg.add(Instance(
            name="globex", access_id="SUID_GLOBEX", access_key="secret2",
            deployment="us2", base_url="https://api.us2.sumologic.com/api",
            instance_type="parent",
        ))

        with patch("sumologic_mcp.config.CONFIG_DIR", config_dir), \
             patch("sumologic_mcp.config.INSTANCES_FILE", instances_file):
            reg.save_to_file()

            reg2 = InstanceRegistry()
            count = reg2.load_from_file()

        assert count == 2
        acme = reg2.get("acme")
        assert acme.access_id == "SUID_ACME"
        assert acme.deployment == "us1"
        globex = reg2.get("globex")
        assert globex.instance_type == "parent"

    def test_file_permissions_0o600(self, tmp_path: Path) -> None:
        config_dir = tmp_path / ".sumologic-mcp"
        instances_file = config_dir / "instances.json"

        reg = InstanceRegistry()
        reg.add(Instance(
            name="test", access_id="SUID", access_key="key",
            deployment="us1", base_url="https://api.sumologic.com/api",
        ))

        with patch("sumologic_mcp.config.CONFIG_DIR", config_dir), \
             patch("sumologic_mcp.config.INSTANCES_FILE", instances_file):
            reg.save_to_file()

        mode = stat.S_IMODE(instances_file.stat().st_mode)
        assert mode == 0o600

    def test_duplicate_access_id_skipped(self, tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
        config_dir = tmp_path / ".sumologic-mcp"
        instances_file = config_dir / "instances.json"
        config_dir.mkdir()

        data = {
            "instances": [
                {"name": "first", "access_id": "SAME_ID", "access_key": "k1",
                 "deployment": "us1", "base_url": "https://api.sumologic.com/api"},
                {"name": "second", "access_id": "SAME_ID", "access_key": "k2",
                 "deployment": "us1", "base_url": "https://api.sumologic.com/api"},
            ]
        }
        instances_file.write_text(json.dumps(data))

        reg = InstanceRegistry()
        with patch("sumologic_mcp.config.INSTANCES_FILE", instances_file):
            with caplog.at_level(logging.WARNING, logger="sumologic_mcp.config"):
                count = reg.load_from_file()

        assert count == 1
        assert reg.find_by_name("first") is not None
        assert reg.find_by_name("second") is None
        assert "duplicate" in caplog.text.lower()

    def test_case_insensitive_name_collision_skipped(self, tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
        config_dir = tmp_path / ".sumologic-mcp"
        instances_file = config_dir / "instances.json"
        config_dir.mkdir()

        data = {
            "instances": [
                {"name": "Acme", "access_id": "ID1", "access_key": "k1",
                 "deployment": "us1", "base_url": "https://api.sumologic.com/api"},
                {"name": "acme", "access_id": "ID2", "access_key": "k2",
                 "deployment": "us1", "base_url": "https://api.sumologic.com/api"},
            ]
        }
        instances_file.write_text(json.dumps(data))

        reg = InstanceRegistry()
        with patch("sumologic_mcp.config.INSTANCES_FILE", instances_file):
            with caplog.at_level(logging.WARNING, logger="sumologic_mcp.config"):
                count = reg.load_from_file()

        assert count == 1
        assert reg.find_by_name("Acme") is not None
        assert reg.find_by_name("acme") is None
        assert "case-insensitive" in caplog.text.lower()

    def test_load_missing_file_returns_zero(self, tmp_path: Path) -> None:
        missing = tmp_path / "nonexistent.json"
        reg = InstanceRegistry()
        with patch("sumologic_mcp.config.INSTANCES_FILE", missing):
            assert reg.load_from_file() == 0


class TestTransactionalLoad2026_08_27:
    """Regression test for the 2026-08-27 review finding (ported from
    qualys-mcp): a malformed second entry aborted the load mid-loop,
    returning 0 while leaving the first instance registered."""

    def test_malformed_entry_leaves_registry_untouched(self, tmp_path: Path) -> None:
        instances_file = tmp_path / "instances.json"
        instances_file.write_text(json.dumps({
            "instances": [
                {
                    "name": "good", "access_id": "id1", "access_key": "key1",
                    "deployment": "us1",
                },
                {"name": "broken", "access_id": "id2"},  # missing access_key
            ],
        }))
        reg = InstanceRegistry()
        with patch("sumologic_mcp.config.INSTANCES_FILE", instances_file):
            assert reg.load_from_file() == 0
        assert reg.list_names() == []  # not half-loaded
