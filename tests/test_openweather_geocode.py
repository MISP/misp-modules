import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import openweather_geocode as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="Paris, fr", kind="target-location", config=None):
    return json.dumps(
        {
            "attribute": {"type": kind, "value": value, "uuid": UUID},
            "config": {"apikey": "test-secret"} if config is None else config,
        }
    )


@pytest.fixture
def call():
    with patch.object(module.requests, "get") as call:
        call.return_value.status_code = 200
        yield call


@pytest.mark.parametrize("dated", [False, True])
def test_expansion(call, dated):
    call.return_value.json.return_value = [
        {"name": "Paris", "country": "FR", "lat": 48.85, "lon": 2.35, "state": "Île-de-France"}
    ]
    request = json.loads(query())
    if dated:
        request["attribute"].update(first_seen="2023-01-01T04:00:00+02:00", last_seen="2023-01-05T05:30:00+01:00")
    results = module.handler(json.dumps(request))["results"]
    call.assert_called_once()
    params = call.call_args.kwargs
    assert params["timeout"] and params["allow_redirects"] is False
    assert results["Attribute"][0]["uuid"] == UUID
    (obj,) = results["Object"]
    if dated:
        assert obj["first_seen"] == "2023-01-01T02:00:00+00:00"
        assert obj["last_seen"] == "2023-01-05T04:30:00+00:00"
    else:
        assert "first_seen" not in obj and "last_seen" not in obj
    assert obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert all(a["to_ids"] is False for a in obj["Attribute"])
    fields = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert params["params"] == {"q": "Paris,FR", "limit": 2, "appid": "test-secret"}
    assert obj["name"] == "geolocation"
    assert fields == {
        "city": "Paris",
        "countrycode": "FR",
        "latitude": 48.85,
        "longitude": 2.35,
        "region": "Île-de-France",
    }


def test_rejects_bad_input_locally(call):
    assert module.handler() is False
    assert "error" in module.handler("{}")
    assert "error" in module.handler(query(kind="md5"))
    assert "error" in module.handler(query(value="123 Main St,US"))
    call.assert_not_called()


def test_credentials_required_before_lookup(call):
    assert "error" in module.handler(query(config={}))
    call.assert_not_called()


def test_handles_invalid_response_http_errors_and_timeouts(call):
    call.return_value.json.return_value = [{"name": "Paris", "country": "US", "lat": 33.6, "lon": -95.5}]
    assert "error" in module.handler(query())
    call.return_value.status_code = 429
    assert "429" in module.handler(query())["error"]
    call.side_effect = requests.Timeout("test-secret")
    assert "test-secret" not in module.handler(query())["error"]


def test_no_match_preserves_source(call):
    call.return_value.json.return_value = []
    result = module.handler(query())["results"]
    (obj,) = result["Object"]
    assert obj["name"] == "annotation"
    assert obj["ObjectReference"][0]["referenced_uuid"] == result["Attribute"][0]["uuid"] == UUID
    assert obj["Attribute"][0]["value"] == "OpenWeather returned no matching place."
    assert obj["Attribute"][0]["to_ids"] is False


def test_ambiguous_match(call):
    call.return_value.json.return_value = [{"name": "Paris"}] * 2
    assert "Multiple" in module.handler(query())["error"]
