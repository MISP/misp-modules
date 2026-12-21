"""Unit tests for atlas_tls (mocked RIPE Atlas API, no network)."""

import json
from unittest.mock import patch

from misp_modules.modules.expansion import atlas_tls
from misp_modules.modules.expansion._atlas.config import OPSEC_ACK_VALUE

LAUNCHER = "misp_modules.modules.expansion._atlas.launcher.create_measurement"

ATTRIBUTE_UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"

BASE_CONFIG = {"api_key": "test-key", "opsec_ack": OPSEC_ACK_VALUE}

PROBES = [{"requested": 5, "type": "area", "value": "WW"}]


def _query(attribute_type, value, **config_overrides):
    config = dict(BASE_CONFIG)
    config.update(config_overrides)
    return json.dumps({
        "module": "atlas_tls",
        "attribute": {"type": attribute_type, "value": value, "uuid": ATTRIBUTE_UUID},
        "config": config,
    })


def _run(query, measurement_ids=(401, 402)):
    """Run the handler with the API mocked, returning the result and the payload."""
    captured = {}

    def fake_create(payload, api_key, deadline):
        captured["payload"] = payload
        return list(measurement_ids)[: len(payload["definitions"])]

    with patch(LAUNCHER, side_effect=fake_create) as create:
        result = atlas_tls.handler(query)
    return result, captured, create


def _relations(obj):
    return {attribute["object_relation"]: attribute for attribute in obj["Attribute"]}


def test_payload_for_a_name():
    """The request reviewed before the first TLS launch: one measurement per family."""
    _, captured, _ = _run(_query("domain", "www.example.com"))
    assert captured["payload"] == {
        "definitions": [
            {
                "type": "sslcert",
                "af": family,
                "target": "www.example.com",
                "hostname": "www.example.com",
                "port": 443,
                "resolve_on_probe": True,
                "description": f"MISP enrichment: TLS certificate of www.example.com (IPv{family})",
                "is_public": False,
            }
            for family in (4, 6)
        ],
        "probes": PROBES,
        "is_oneoff": True,
    }


def test_payload_for_a_composite_attribute():
    """domain|ip asks that address for that site, as RIPE Atlas msm 238904968 did."""
    _, captured, _ = _run(_query("domain|ip", "www.example.com|45.33.32.156"))
    assert captured["payload"] == {
        "definitions": [{
            "type": "sslcert",
            "af": 4,
            "target": "45.33.32.156",
            "hostname": "www.example.com",
            "port": 443,
            "resolve_on_probe": False,
            "description": "MISP enrichment: TLS certificate of www.example.com at 45.33.32.156",
            "is_public": False,
        }],
        "probes": PROBES,
        "is_oneoff": True,
    }


def test_composite_attribute_with_an_ipv6_address():
    _, captured, _ = _run(_query("domain|ip", "www.example.com|2600:3c01::f03c:91ff:fe18:bb2f"))
    definitions = captured["payload"]["definitions"]
    assert [definition["af"] for definition in definitions] == [6]


def test_address_alone_is_asked_without_sni():
    _, captured, _ = _run(_query("ip-dst", "45.33.32.156"))
    (definition,) = captured["payload"]["definitions"]
    assert "hostname" not in definition
    assert definition["target"] == "45.33.32.156"
    assert definition["description"] == "MISP enrichment: TLS certificate at 45.33.32.156"


def test_port_comes_from_the_configuration():
    _, captured, _ = _run(_query("hostname", "mail.example.com", port="993"))
    assert {definition["port"] for definition in captured["payload"]["definitions"]} == {993}


def test_invalid_port_launches_nothing():
    for port in ("0", "70000", "https"):
        result, _, create = _run(_query("hostname", "mail.example.com", port=port))
        assert "port" in result["error"]
        create.assert_not_called()


def test_objects_record_the_port_and_the_sni():
    result, _, _ = _run(_query("domain|ip", "www.example.com|45.33.32.156"))
    (obj,) = result["results"]["Object"]
    relations = _relations(obj)
    assert relations["measurement-type"]["value"] == "sslcert"
    assert relations["target"]["value"] == "45.33.32.156"
    assert relations["af"]["value"] == "4"
    assert relations["port"]["value"] == "443"
    assert relations["sni"]["value"] == "www.example.com"
    assert relations["msm-id"]["Tag"][0]["name"] == 'ripe-atlas:status="launched"'


def test_address_alone_has_no_sni_in_the_object():
    result, _, _ = _run(_query("ip-src", "45.33.32.156"))
    assert "sni" not in _relations(result["results"]["Object"][0])


def test_name_returns_one_object_per_measurement():
    result, _, _ = _run(_query("hostname", "www.example.com"))
    objects = result["results"]["Object"]
    assert [_relations(obj)["msm-id"]["value"] for obj in objects] == ["401", "402"]
    assert [_relations(obj)["af"]["value"] for obj in objects] == ["4", "6"]
    for obj in objects:
        assert obj["ObjectReference"][0]["referenced_uuid"] == ATTRIBUTE_UUID


def test_default_credit_limit_allows_both_families():
    """Two measurements of 5 probes at 20 credits per result are 200 credits."""
    result, _, create = _run(_query("domain", "www.example.com"))
    assert "error" not in result
    create.assert_called_once()


def test_cost_above_the_limit_launches_nothing():
    result, _, create = _run(_query("domain", "www.example.com", max_credits="199"))
    assert "200 credits" in result["error"]
    create.assert_not_called()


def test_non_public_address_launches_nothing():
    result, _, create = _run(_query("domain|ip", "www.example.com|192.168.1.10"))
    assert "non-public" in result["error"]
    create.assert_not_called()


def test_missing_acknowledgement_launches_nothing():
    result, _, create = _run(_query("domain", "www.example.com", opsec_ack=""))
    assert "opsec_ack" in result["error"]
    create.assert_not_called()


def test_introspection_and_version():
    assert atlas_tls.introspection()["input"] == ["ip-src", "ip-dst", "hostname", "domain", "domain|ip"]
    info = atlas_tls.version()
    assert "port" in info["config"]
    assert "composite_use_ip" not in info["config"]
