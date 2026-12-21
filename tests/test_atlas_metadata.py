"""Settings descriptions and object templates shared by the RIPE Atlas modules."""

import json

import pytest
from pymisp import MISPObject

from misp_modules.modules.expansion import atlas_collect, atlas_dns, atlas_ping, atlas_tls
from misp_modules.modules.expansion._atlas import objects

LAUNCHERS = (atlas_ping, atlas_dns, atlas_tls)


@pytest.mark.parametrize("module", (*LAUNCHERS, atlas_collect), ids=lambda module: module.__name__.split(".")[-1])
def test_every_setting_is_described(module):
    config = module.version()["config"]
    assert isinstance(config, dict)
    for name, description in config.items():
        assert description.startswith(("Required.", "Optional.")), name
        if description.startswith("Optional."):
            assert "default" in description, name


def test_launcher_settings_keep_their_names():
    # Saved MISP settings are keyed by these names: renaming one loses its value.
    common = ["api_key", "opsec_ack", "probes_requested", "probe_source_type", "probe_source_value", "max_credits"]
    assert list(atlas_ping.moduleconfig) == [*common[:2], *common[2:], "allow_public"]
    assert list(atlas_dns.moduleconfig) == [*common[:2], "query_types", *common[2:], "allow_public"]
    assert list(atlas_tls.moduleconfig) == [*common[:2], "port", *common[2:], "allow_public"]
    assert list(atlas_collect.moduleconfig) == ["api_key"]


def test_opsec_setting_quotes_the_exact_value():
    from misp_modules.modules.expansion._atlas.config import OPSEC_ACK_VALUE

    for module in LAUNCHERS:
        assert module.moduleconfig["opsec_ack"].endswith(OPSEC_ACK_VALUE)


@pytest.mark.parametrize("name", (objects.OBJECT_NAME, objects.RESULT_OBJECT_NAME))
def test_bundled_template_is_used_until_pymisp_ships_it(name, tmp_path, monkeypatch):
    monkeypatch.setattr(objects, "PYMISP_OBJECTS_PATH", tmp_path)
    assert objects._template_kwargs(name) == {"misp_objects_path_custom": objects.BUNDLED_OBJECTS_PATH}
    template = json.loads((objects.BUNDLED_OBJECTS_PATH / name / "definition.json").read_text())
    misp_object = MISPObject(name, strict=True, **objects._template_kwargs(name))
    assert misp_object.template_uuid == template["uuid"]

    shipped = tmp_path / name
    shipped.mkdir()
    (shipped / "definition.json").write_text(json.dumps(template))
    assert objects._template_kwargs(name) == {}
