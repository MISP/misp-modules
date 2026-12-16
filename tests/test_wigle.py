import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import wigle

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
BSSID = "02:00:00:00:00:AB"
CONFIG = {"api_name": "test-name", "api_token": "test-token"}
ATTRIBUTE = {"type": "mac-address", "value": BSSID, "uuid": UUID}


def query(config=CONFIG, **attribute):
    return json.dumps({"attribute": {**ATTRIBUTE, **attribute}, "config": config})


@pytest.fixture
def get():
    with patch.object(wigle.requests, "get") as get:
        get.return_value.status_code = 200
        yield get


def test_metadata():
    assert wigle.introspection() == {
        "topics": ["Geolocation and mapping"],
        "input": ["mac-address"],
        "format": "misp_standard",
        "output": [],
        "objects": ["annotation", "geolocation"],
        "analyst_data": False,
    }
    assert wigle.version()["module-type"] == ["expansion"]
    assert wigle.version()["config"] == ["api_name", "api_token"]
    assert wigle.handler() is False


@pytest.mark.parametrize("value", [BSSID, "02-00-00-00-00-ab", "0200000000ab"])
def test_expansion_links_estimate_to_original_attribute(get, value):
    network = {
        "netid": BSSID.lower(),
        "trilat": 0.0,
        "trilong": -12.34,
        "city": "Example City",
        "region": "Example Region",
        "country": "lu",
        "firsttime": "2025-01-01T10:00:00Z",
        "lasttime": "2025-02-01T12:00:00+02:00",
        "lastupdt": "2025-03-01T10:00:00Z",
        "ssid": "private-network-name",
    }
    get.return_value.json.return_value = {"success": True, "results": [network]}
    result = wigle.handler(query(value=value, object_relation="bssid"))["results"]
    get.assert_called_once_with(
        "https://api.wigle.net/api/v2/network/search",
        params={"netid": BSSID, "resultsPerPage": 1},
        auth=("test-name", "test-token"),
        timeout=(5, 15),
        allow_redirects=False,
    )
    (source,) = result["Attribute"]
    assert source["uuid"] == UUID and source["value"] == value
    (location,) = result["Object"]
    assert location["name"] == "geolocation"
    assert location["first_seen"] == "2025-01-01T10:00:00+00:00"
    assert location["last_seen"] == "2025-02-01T10:00:00+00:00"
    (reference,) = location["ObjectReference"]
    assert reference["referenced_uuid"] == UUID and reference["relationship_type"] == "locates"
    assert {a["object_relation"]: a["value"] for a in location["Attribute"]} == {
        "latitude": 0.0,
        "longitude": -12.34,
        "city": "Example City",
        "region": "Example Region",
        "countrycode": "LU",
    }
    assert all(a["to_ids"] is False for a in location["Attribute"])
    assert "private-network-name" not in json.dumps(result)


@pytest.mark.parametrize("lat,lon", [(None, 1), (12, None), (91, 1), (1, -181), (False, 1), ("bad", 1)])
def test_incomplete_or_invalid_coordinates_preserve_country(get, lat, lon):
    network = {"netid": BSSID, "trilat": lat, "trilong": lon, "country": "Luxembourg", "lasttime": "bad"}
    get.return_value.json.return_value = {"success": True, "results": [network]}
    (location,) = wigle.handler(query())["results"]["Object"]
    assert "last_seen" not in location
    assert {a["object_relation"]: a["value"] for a in location["Attribute"]} == {"country": "Luxembourg"}


@pytest.mark.parametrize("results", [[], [{"netid": BSSID, "firsttime": "2025-01-01", "city": " "}]])
def test_no_location_returns_linked_annotation(get, results):
    get.return_value.json.return_value = {"success": True, "results": results}
    result = wigle.handler(query())["results"]
    (obj,) = result["Object"]
    assert obj["name"] == "annotation"
    assert obj["ObjectReference"][0]["referenced_uuid"] == result["Attribute"][0]["uuid"] == UUID
    assert obj["ObjectReference"][0]["relationship_type"] == "describes"
    assert obj["Attribute"][0]["to_ids"] is False
    assert "last_seen" not in obj
    if results:
        assert obj["first_seen"] == "2025-01-01T00:00:00+00:00"
    else:
        assert "first_seen" not in obj


@pytest.mark.parametrize("results", [[], [{"netid": BSSID, "city": "Example", "firsttime": "invalid"}]])
def test_inherit_source_window_if_neither_provider_date_is_available(get, results):
    get.return_value.json.return_value = {"success": True, "results": results}
    request = query(first_seen="2023-02-01T16:30:00+02:00", last_seen="2023-02-02T00:00:00Z")
    (obj,) = wigle.handler(request)["results"]["Object"]
    assert obj["first_seen"] == "2023-02-01T14:30:00+00:00"
    assert obj["last_seen"] == "2023-02-02T00:00:00+00:00"


def test_keep_partial_provider_window(get):
    network = {"netid": BSSID, "city": "Example", "lasttime": "2025-03-01T00:00:00Z"}
    get.return_value.json.return_value = {"success": True, "results": [network]}
    request = query(first_seen="2023-02-01T00:00:00Z", last_seen="2023-02-02T00:00:00Z")
    (obj,) = wigle.handler(request)["results"]["Object"]
    assert "first_seen" not in obj
    assert obj["last_seen"] == "2025-03-01T00:00:00+00:00"


@pytest.mark.parametrize(
    "request_body",
    [
        "invalid JSON",
        "{}",
        query(type="text"),
        query(uuid=""),
        query(uuid="invalid"),
        query(value=None),
        query(value="02:00:00"),
        query(value="02:00:00:00:00:*"),
        query(value="02-00:00:00:00:ab"),
        query(config=None),
        query(config={"api_token": "test-token"}),
        query(config={"api_name": "test-name", "api_token": " "}),
    ],
)
def test_invalid_input_never_queries_wigle(get, request_body):
    assert "error" in wigle.handler(request_body)
    get.assert_not_called()


@pytest.mark.parametrize(
    "body",
    [
        [],
        {"success": False, "message": "test-token", "results": []},
        {"success": True, "results": None},
        {"success": True, "results": [{"netid": "02:00:00:00:00:CD", "city": "Wrong city"}]},
        {"success": True, "results": [{"city": "Unknown access point"}]},
    ],
)
def test_invalid_or_unrelated_response_is_an_error(get, body):
    get.return_value.json.return_value = body
    assert "test-token" not in wigle.handler(query())["error"]


@pytest.mark.parametrize(
    "status,message", [(401, "denied"), (402, "balance"), (403, "denied"), (429, "limit"), (502, "HTTP 502")]
)
def test_http_errors(get, status, message):
    get.return_value.status_code = status
    assert message in wigle.handler(query())["error"]
    get.return_value.json.assert_not_called()


def test_transport_and_decode_errors_do_not_echo_sensitive_details(get):
    get.return_value.json.side_effect = requests.JSONDecodeError("test-token", "", 0)
    assert "test-token" not in wigle.handler(query())["error"]
    get.side_effect = requests.Timeout("test-token")
    assert "test-token" not in wigle.handler(query())["error"]
