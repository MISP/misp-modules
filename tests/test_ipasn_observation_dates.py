from misp_modules.modules.expansion.ipasn import parse_result


def test_asn_history_observation_preserves_provider_date():
    source = {"type": "ip-dst", "value": "192.0.2.1", "uuid": "32876e4a-916d-4935-9e51-7b69a76718f8"}
    result = parse_result(source, {"response": {"2024-02-01": {"asn": "64500", "prefix": "192.0.2.0/24"}}})
    (obj,) = result["Object"]
    assert obj["last_seen"] == "2024-02-01T00:00:00+00:00"
    assert "first_seen" not in obj
