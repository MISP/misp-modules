from misp_modules.modules.expansion import reversinglabs_spectra_analyze as module


def test_observation_windows_follow_their_object_relations():
    obj = module.create_misp_object(
        "domain-ip",
        [
            {"object_relation": "domain", "value": "example.org"},
            {"object_relation": "first-seen", "value": "2024-01-01T01:00:00+01:00"},
            {"object_relation": "last-seen", "value": "2024-02-01T01:02:03Z"},
        ],
    )
    dates = module._deduplicate_object_attributes({"Object": [obj]})["Object"][0]
    assert dates["first_seen"] == "2024-01-01T00:00:00+00:00"
    assert dates["last_seen"] == "2024-02-01T01:02:03+00:00"
