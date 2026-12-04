from unittest.mock import Mock, patch

from misp_modules.modules.expansion import shodan


def test_shodan_host_carries_latest_observation():
    source = {"type": "ip-dst", "value": "192.0.2.1", "uuid": "32876e4a-916d-4935-9e51-7b69a76718f8"}
    client = Mock()
    client.host.return_value = {"org": "Example", "last_update": "2021-01-22T08:49:35.190817", "data": []}
    parser = shodan.ShodanParser(source)
    with patch.object(shodan.shodan, "Shodan", return_value=client):
        parser.query_shodan("test-key")
    (obj,) = parser.get_result()["results"]["Object"]
    assert obj["name"] == "ip-api-address"
    assert obj["last_seen"] == "2021-01-22T08:49:35.190817+00:00"
    assert "first_seen" not in obj
