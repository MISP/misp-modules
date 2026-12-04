from misp_modules.modules.expansion.passive_ssh import PassivesshParser


def test_native_passive_ssh_dates_survive_serialization():
    source = {"type": "ip-dst", "value": "192.0.2.1", "uuid": "32876e4a-916d-4935-9e51-7b69a76718f8"}
    parser = PassivesshParser(source, {"first_seen": "2024-01-01", "last_seen": "2024-02-01", "hosts": ["192.0.2.1"]})
    parser.parse_passivessh_information()
    (obj,) = parser.get_result()["results"]["Object"]
    assert obj["first_seen"] == "2024-01-01T00:00:00+00:00"
    assert obj["last_seen"] == "2024-02-01T00:00:00+00:00"
