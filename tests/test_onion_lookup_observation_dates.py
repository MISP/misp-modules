import json

from misp_modules.modules.expansion.onion_lookup import createObject


def test_onion_service_preserves_both_observation_dates():
    obj = createObject(
        {
            "id": "example.onion",
            "first_seen": "2024-01-01",
            "last_seen": "2024-02-01",
            "languages": [],
            "titles": [],
            "tags": [],
        }
    )
    result = json.loads(obj.to_json())
    assert result["first_seen"] == "2024-01-01T00:00:00+00:00"
    assert result["last_seen"] == "2024-02-01T00:00:00+00:00"
