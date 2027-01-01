from unittest.mock import Mock, patch

import pytest

from misp_modules.modules.expansion import greynoise


@pytest.mark.parametrize("lookup", ["query_greynoise_ip_expansion", "query_greynoise_ip_hover"])
@pytest.mark.parametrize("level, label", [("1", "1 - Reasonably Ignore"), ("2", "2 - Commonly Seen")])
def test_business_service_trust_level_is_labelled(lookup, level, label):
    source = {"type": "ip-dst", "value": "192.0.2.1", "uuid": "32876e4a-916d-4935-9e51-7b69a76718f8"}
    client = Mock()
    client.ip.return_value = {
        "internet_scanner_intelligence": {"found": False},
        "business_service_intelligence": {
            "found": True,
            "name": "Example",
            "trust_level": level,
            "category": "example",
            "last_updated": "2024-03-01",
        },
    }
    parser = greynoise.GreyNoiseParser(source)
    with patch.object(greynoise, "GreyNoise", return_value=client):
        getattr(parser, lookup)("test-key")
    (obj,) = parser.get_result()["results"]["Object"]
    (trust_level,) = [a["value"] for a in obj["Attribute"] if a["object_relation"] == "trust-level"]
    assert trust_level == label
