"""Unit tests for atlas_dns (mocked RIPE Atlas API, no network)."""

import json
from unittest.mock import patch

from misp_modules.modules.expansion import atlas_dns
from misp_modules.modules.expansion._atlas.config import OPSEC_ACK_VALUE

LAUNCHER = "misp_modules.modules.expansion._atlas.launcher.create_measurement"

ATTRIBUTE_UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"

BASE_CONFIG = {"api_key": "test-key", "opsec_ack": OPSEC_ACK_VALUE}


def _query(attribute_type, value, **config_overrides):
    config = dict(BASE_CONFIG)
    config.update(config_overrides)
    return json.dumps({
        "module": "atlas_dns",
        "attribute": {"type": attribute_type, "value": value, "uuid": ATTRIBUTE_UUID},
        "config": config,
    })


def _run(query, measurement_ids=(301, 302)):
    """Run the handler with the API mocked, returning the result and the payload."""
    captured = {}

    def fake_create(payload, api_key, deadline):
        captured["payload"] = payload
        return list(measurement_ids)[: len(payload["definitions"])]

    with patch(LAUNCHER, side_effect=fake_create) as create:
        result = atlas_dns.handler(query)
    return result, captured, create


def _relations(obj):
    return {attribute["object_relation"]: attribute for attribute in obj["Attribute"]}


def test_payload_with_the_defaults():
    """The request reviewed before the first DNS launch."""
    _, captured, _ = _run(_query("domain", "www.apple.com"))
    assert captured["payload"] == {
        "definitions": [
            {
                "type": "dns",
                "af": 4,
                "query_class": "IN",
                "query_type": query_type,
                "query_argument": "www.apple.com",
                "use_probe_resolver": True,
                "set_rd_bit": True,
                "include_abuf": True,
                "udp_payload_size": 1232,
                "description": f"MISP enrichment: DNS {query_type} query for www.apple.com",
                "is_public": False,
            }
            for query_type in ("A", "AAAA")
        ],
        "probes": [{"requested": 5, "type": "area", "value": "WW"}],
        "is_oneoff": True,
    }


def test_one_object_per_query_type():
    result, _, _ = _run(_query("hostname", "www.apple.com"))
    objects = result["results"]["Object"]
    assert [_relations(obj)["query-type"]["value"] for obj in objects] == ["A", "AAAA"]
    assert [_relations(obj)["msm-id"]["value"] for obj in objects] == ["301", "302"]


def test_object_holds_the_query_and_no_address_family():
    result, _, _ = _run(_query("domain", "www.apple.com"))
    relations = _relations(result["results"]["Object"][0])
    assert relations["measurement-type"]["value"] == "dns"
    assert relations["target"]["value"] == "www.apple.com"
    assert int(relations["probes-requested"]["value"]) == 5
    assert "af" not in relations
    assert [tag["name"] for tag in relations["msm-id"]["Tag"]] == ['ripe-atlas:status="launched"']


def test_objects_reference_the_attribute():
    result, _, _ = _run(_query("domain", "www.apple.com"))
    for obj in result["results"]["Object"]:
        assert [reference["referenced_uuid"] for reference in obj["ObjectReference"]] == [ATTRIBUTE_UUID]


def test_query_types_come_from_the_settings():
    _, captured, _ = _run(_query("domain", "example.org", query_types="mx, ns, MX"))
    assert [definition["query_type"] for definition in captured["payload"]["definitions"]] == ["MX", "NS"]


def test_unknown_query_type_launches_nothing():
    result, _, create = _run(_query("domain", "example.org", query_types="A,ANY"))
    assert "query_types" in result["error"]
    create.assert_not_called()


def test_composite_attribute_queries_the_domain():
    _, captured, _ = _run(_query("domain|ip", "example.org|203.0.113.10"))
    assert {definition["query_argument"] for definition in captured["payload"]["definitions"]} == {"example.org"}


def test_ip_value_launches_nothing():
    result, _, create = _run(_query("hostname", "203.0.113.10"))
    assert "need a name" in result["error"]
    create.assert_not_called()


def test_ip_attributes_are_not_accepted():
    result, _, create = _run(_query("ip-dst", "203.0.113.10"))
    assert "Unsupported attribute type" in result["error"]
    create.assert_not_called()


def test_default_credit_limit_allows_a_and_aaaa_from_five_probes():
    result, _, create = _run(_query("domain", "example.org"))
    assert "error" not in result
    create.assert_called_once()


def test_cost_above_the_limit_launches_nothing():
    result, _, create = _run(_query("domain", "example.org", probes_requested="6"))
    assert "240 credits" in result["error"]
    create.assert_not_called()


def test_missing_acknowledgement_launches_nothing():
    result, _, create = _run(_query("domain", "example.org", opsec_ack=""))
    assert "opsec_ack" in result["error"]
    create.assert_not_called()


def test_measurements_are_private_unless_allowed():
    _, captured, _ = _run(_query("domain", "example.org", allow_public="true"))
    assert all(definition["is_public"] for definition in captured["payload"]["definitions"])


def test_introspection_and_version():
    assert atlas_dns.introspection() == atlas_dns.mispattributes
    moduleinfo = atlas_dns.version()
    assert moduleinfo["config"] == atlas_dns.moduleconfig
    assert moduleinfo["module-type"] == ["expansion"]
