from misp_modules.modules.expansion import crowdstrike_actor as module
from tests.crowdstrike_helpers import SOURCE, UTC, api, check_window, fields, query


def test_actor_search():
    actor = {
        "id": 123,
        "name": "Example",
        "known_as": "Alias, Another; Example, Alias",
        "description": "Profile",
        "objectives": [{"value": "Espionage"}],
        "first_activity_date": 1704067200,
        "last_activity_date": 1704153600,
        "last_modified_date": 1710000000,
    }
    with api(actor) as send:
        results = module.handler(query(kind="threat-actor", comment="preserve"))["results"]
    request = send.call_args.kwargs
    assert request["url"].endswith("/intel/combined/actors/v1")
    assert request["params"] == {"q": "Example", "fields": ["__full__"], "limit": 10}
    assert results["Attribute"][0]["comment"] == "preserve"
    (obj,) = results["Object"]
    assert obj["name"] == "intrusion-set" and "123" in obj["comment"]
    assert obj["ObjectReference"][0]["referenced_uuid"] == SOURCE
    assert fields(obj)["goals"] == "Espionage"
    assert fields(obj)["description"] == "Profile"
    assert [a["value"] for a in obj["Attribute"] if a["object_relation"] == "aliases"] == ["Alias", "Another"]
    check_window(obj, UTC, "2024-01-02T00:00:00+00:00")


def test_actor_dates_are_independent():
    with api(
        {"name": "One", "first_seen": UTC, "first_activity_date": 1704153600},
        {"name": "Two", "last_activity_date": 1704067200, "first_activity_date": 0},
        {"name": "Three", "created_date": 1704067200, "last_modified_date": 1704153600},
    ):
        one, two, three = module.handler(query())["results"]["Object"]
    check_window(one, UTC)
    check_window(two, None, UTC)
    check_window(three)


def test_empty_search():
    with api():
        assert "No matching" in module.handler(query())["error"]
