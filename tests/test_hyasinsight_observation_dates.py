from misp_modules.modules.expansion import hyasinsight


def test_dns_windows_are_scoped_to_their_record():
    source = {"type": "domain", "value": "example.org", "uuid": "32876e4a-916d-4935-9e51-7b69a76718f8"}
    parser = hyasinsight.HyasInsightParser(source)
    parser.create_misp_attributes_and_objects(
        [
            {"first_seen": "2024-01-01", "last_seen": "2024-02-01"},
            {"first_seen": "2024-03-01"},
        ],
        hyasinsight.PASSIVE_DNS_ENDPOINT,
        source["value"],
    )
    first, second = parser.get_results()["results"]["Object"]
    assert first["first_seen"] == "2024-01-01T00:00:00+00:00"
    assert first["last_seen"] == "2024-02-01T00:00:00+00:00"
    assert second["first_seen"] == "2024-03-01T00:00:00+00:00"
    assert "last_seen" not in second
