"""Tests for parent/child instance type behavior."""

from __future__ import annotations

import json

from sumologic_mcp.config import Instance, InstanceRegistry


def test_default_instance_type_is_child():
    inst = Instance(
        name="test", access_id="a", access_key="k",
        deployment="us1", base_url="https://api.sumologic.com/api",
    )
    assert inst.instance_type == "child"


def test_list_child_names_excludes_parent():
    reg = InstanceRegistry()
    reg.add(Instance("child1", "a1", "k1", "us1", "url1", "child"))
    reg.add(Instance("parent1", "a2", "k2", "us1", "url2", "parent"))
    reg.add(Instance("child2", "a3", "k3", "us1", "url3", "child"))

    assert reg.list_child_names() == ["child1", "child2"]
    assert reg.list_names() == ["child1", "parent1", "child2"]
    assert reg.get_parent_names() == ["parent1"]


def test_list_all_includes_instance_type():
    reg = InstanceRegistry()
    reg.add(Instance("child1", "a1", "k1", "us1", "url1", "child"))
    reg.add(Instance("parent1", "a2", "k2", "us1", "url2", "parent"))

    result = reg.list_all()
    assert result[0]["instance_type"] == "child"
    assert result[1]["instance_type"] == "parent"


def test_load_from_file_defaults_to_child(tmp_path):
    instances_file = tmp_path / "instances.json"
    instances_file.write_text(json.dumps({
        "instances": [
            {"name": "old", "access_id": "a", "access_key": "k",
             "deployment": "us1", "base_url": "https://api.sumologic.com/api"}
        ]
    }))

    import sumologic_mcp.config as config_mod
    original = config_mod.INSTANCES_FILE
    config_mod.INSTANCES_FILE = instances_file
    try:
        reg = InstanceRegistry()
        count = reg.load_from_file()
        assert count == 1
        assert reg.get("old").instance_type == "child"
    finally:
        config_mod.INSTANCES_FILE = original


def test_save_preserves_instance_type(tmp_path):
    instances_file = tmp_path / "instances.json"

    import sumologic_mcp.config as config_mod
    original = config_mod.INSTANCES_FILE
    original_dir = config_mod.CONFIG_DIR
    config_mod.INSTANCES_FILE = instances_file
    config_mod.CONFIG_DIR = tmp_path
    try:
        reg = InstanceRegistry()
        reg.add(Instance("child1", "a1", "k1", "us1", "url1", "child"))
        reg.add(Instance("parent1", "a2", "k2", "us1", "url2", "parent"))
        reg.save_to_file()

        data = json.loads(instances_file.read_text())
        types = {e["name"]: e["instance_type"] for e in data["instances"]}
        assert types == {"child1": "child", "parent1": "parent"}
    finally:
        config_mod.INSTANCES_FILE = original
        config_mod.CONFIG_DIR = original_dir
