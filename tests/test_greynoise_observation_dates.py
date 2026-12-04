from unittest.mock import Mock, patch

import pytest

from misp_modules.modules.expansion import greynoise


@pytest.mark.parametrize("lookup", ["query_greynoise_ip_expansion", "query_greynoise_ip_hover"])
@pytest.mark.parametrize("last_seen", ["2024-02-01T00:01:02Z", None])
def test_native_scanner_dates_exclude_business_record_updates(lookup, last_seen):
    source = {"type": "ip-dst", "value": "192.0.2.1", "uuid": "32876e4a-916d-4935-9e51-7b69a76718f8"}
    client = Mock()
    client.ip.return_value = {
        "internet_scanner_intelligence": {
            "found": True,
            "first_seen": "2024-01-01",
            "last_seen_timestamp": last_seen,
        },
        "business_service_intelligence": {
            "found": True,
            "name": "Example",
            "trust_level": "1",
            "category": "example",
            "last_updated": "2024-03-01",
        },
    }
    parser = greynoise.GreyNoiseParser(source)
    with patch.object(greynoise, "GreyNoise", return_value=client):
        getattr(parser, lookup)("test-key")
    result = parser.get_result()
    (obj,) = result["results"]["Object"]
    assert obj["first_seen"] == "2024-01-01T00:00:00+00:00"
    assert obj.get("last_seen") == ("2024-02-01T00:01:02+00:00" if last_seen else None)
