import json
from unittest.mock import patch

from misp_modules.modules.expansion import socradar_lookup as module


def test_full_mode_preserves_indicator_dates_and_tags():
    source = {"type": "domain", "value": "example.org", "uuid": "32876e4a-916d-4935-9e51-7b69a76718f8"}
    request = {"attribute": source, "config": {"socradar_api_key": "test-key"}}
    payload = {"details": {"first_seen_date": "2024-01-01", "last_seen_date": "2024-02-01", "score": 60}}
    with patch.object(module, "_call_indicator_details", return_value=payload):
        result = module.handler(json.dumps(request))
    (report,) = result["results"]["Object"]
    assert report["first_seen"] == "2024-01-01T00:00:00+00:00"
    assert report["last_seen"] == "2024-02-01T00:00:00+00:00"
    assert "socradar:score=60" in [tag["name"] for tag in report["Attribute"][0]["Tag"]]
    assert report["ObjectReference"][0]["referenced_uuid"] == source["uuid"]
