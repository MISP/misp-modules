from unittest.mock import Mock, patch

from misp_modules.modules.expansion import greynoise


def test_hover_joins_the_scan_destination_countries():
    source = {"type": "ip-dst", "value": "192.0.2.1", "uuid": "32876e4a-916d-4935-9e51-7b69a76718f8"}
    client = Mock()
    client.ip.return_value = {
        "internet_scanner_intelligence": {
            "found": True,
            "metadata": {
                "destination_countries": ["South Korea", "Japan"],
                "destination_country_codes": ["KR", "JP"],
            },
        },
        "business_service_intelligence": {
            "found": False,
            "name": "",
            "trust_level": "",
            "category": "",
            "last_updated": "",
        },
    }
    parser = greynoise.GreyNoiseParser(source)
    with patch.object(greynoise, "GreyNoise", return_value=client):
        parser.query_greynoise_ip_hover("test-key")
    (obj,) = parser.get_result()["results"]["Object"]
    values = {attribute["object_relation"]: attribute["value"] for attribute in obj["Attribute"]}
    assert values["destination-countries"] == "South Korea, Japan"
    assert values["destination-country-codes"] == "KR, JP"
