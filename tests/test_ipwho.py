import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import ipwho as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"

# The shape of a real api.ipwho.org response, with the wire keys exactly as the API sends them.
RESPONSE = {
    "success": True,
    "data": {
        "ip": "8.8.8.8",
        "geoLocation": {
            "continent": "North America",
            "continentCode": "NA",
            "country": "United States",
            "countryCode": "US",
            "region": "California",
            "regionCode": "CA",
            "city": "Mountain View",
            "postal_Code": "94043",
            "latitude": 37.4056,
            "longitude": -122.0775,
            "accuracy_radius": 1000,
        },
        "connection": {
            "asn_number": 15169,
            "asn_org": "Google LLC",
            "isp": "Google",
            "org": "Google LLC",
            "domain": "google.com",
            "connection_type": "Corporate",
        },
        "security": {"isVpn": False, "isTor": False, "isThreat": "low"},
    },
}


def query(value="8.8.8.8", kind="ip-src", config=None):
    return json.dumps({
        "attribute": {"type": kind, "value": value, "uuid": UUID},
        "config": {"apikey": "test-secret"} if config is None else config,
    })


def response(**changes):
    body = json.loads(json.dumps(RESPONSE))
    body["data"].update(changes)
    return body


def fields(obj):
    return {a["object_relation"]: a["value"] for a in obj["Attribute"]}


@pytest.fixture
def call():
    with patch.object(module.requests, "get") as call:
        call.return_value.status_code = 200
        call.return_value.json.return_value = RESPONSE
        yield call


@pytest.mark.parametrize("dated", [False, True])
def test_expansion(call, dated):
    request = json.loads(query())
    if dated:
        request["attribute"].update(first_seen="2023-01-01T04:00:00+02:00", last_seen="2023-01-05T05:30:00+01:00")
    results = module.handler(json.dumps(request))["results"]
    call.assert_called_once()
    params = call.call_args.kwargs
    assert call.call_args.args[0] == "https://api.ipwho.org/ip/8.8.8.8"
    assert params["timeout"] and params["allow_redirects"] is False
    # The key travels in a header, never in the URL or the query string.
    assert params["headers"]["X-API-Key"] == "test-secret"
    assert "params" not in params and "test-secret" not in call.call_args.args[0]
    assert results["Attribute"][0]["uuid"] == UUID
    geolocation, asn = results["Object"]
    assert (geolocation["name"], asn["name"]) == ("geolocation", "asn")
    for obj in (geolocation, asn):
        assert obj["ObjectReference"][0]["referenced_uuid"] == UUID
        assert all(a["to_ids"] is False for a in obj["Attribute"])
        if dated:
            assert obj["first_seen"] == "2023-01-01T02:00:00+00:00"
            assert obj["last_seen"] == "2023-01-05T04:30:00+00:00"
        else:
            assert "first_seen" not in obj and "last_seen" not in obj
    assert geolocation["ObjectReference"][0]["relationship_type"] == "locates"
    assert asn["ObjectReference"][0]["relationship_type"] == "describes"
    assert fields(geolocation) == {
        "countrycode": "US",
        "country": "United States",
        "region": "California",
        "city": "Mountain View",
        "latitude": 37.4056,
        "longitude": -122.0775,
        "zipcode": "94043",
        "accuracy-radius": 1000.0,
    }
    assert fields(asn) == {"asn": "AS15169", "description": "Google LLC", "organization": "Google LLC"}


def test_returns_location_and_network_data_only(call):
    results = module.handler(query())["results"]
    relations = {a["object_relation"] for obj in results["Object"] for a in obj["Attribute"]}
    assert relations <= {
        "countrycode",
        "country",
        "region",
        "city",
        "latitude",
        "longitude",
        "zipcode",
        "accuracy-radius",
        "asn",
        "description",
        "organization",
    }
    # Nothing from the response's security or connection-type fields is passed on, as a value or in any comment.
    dump = json.dumps(results).lower()
    for word in ("threat", "isvpn", "istor", "corporate", "datacenter", "fraud", "security"):
        assert word not in dump


def test_null_and_missing_fields_are_left_out(call):
    call.return_value.json.return_value = response(
        geoLocation={"country": "Australia", "countryCode": "AU", "region": None, "city": None, "postal_Code": None},
        connection={"asn_number": None, "asn_org": None, "isp": "Example ISP", "org": None},
    )
    results = module.handler(query())["results"]
    (geolocation,) = results["Object"]
    assert fields(geolocation) == {"countrycode": "AU", "country": "Australia"}


def test_org_falls_back_to_isp(call):
    call.return_value.json.return_value = response(
        geoLocation={}, connection={"asn_number": 64500, "asn_org": None, "isp": "Example ISP", "org": None}
    )
    (asn,) = module.handler(query())["results"]["Object"]
    assert fields(asn) == {"asn": "AS64500", "organization": "Example ISP"}


def test_rejects_bad_input_locally(call):
    assert module.handler() is False
    assert "error" in module.handler("{}")
    assert "error" in module.handler(query(kind="md5"))
    for private in ("192.168.2.1", "127.0.0.1", "169.254.1.1", "224.0.0.1", "fe80::1", "10.0.0.1"):
        assert "error" in module.handler(query(value=private))
    assert "error" in module.handler(query(value="not-an-ip"))
    call.assert_not_called()


@pytest.mark.parametrize("config", [{}, {"apikey": ""}, {"apikey": "   "}, {"apikey": "caf\u00e9"}, {"apikey": 1}])
def test_credentials_required_before_lookup(call, config):
    assert "error" in module.handler(query(config=config))
    call.assert_not_called()


def test_handles_invalid_response_http_errors_and_timeouts(call):
    call.return_value.json.return_value = response(ip="1.1.1.1")
    assert "error" in module.handler(query())
    call.return_value.json.return_value = {"success": False, "message": "Invalid API key"}
    assert "error" in module.handler(query())
    call.return_value.json.return_value = {"data": RESPONSE["data"]}
    assert "error" in module.handler(query())
    call.return_value.json.return_value = ["not", "an", "object"]
    assert "error" in module.handler(query())
    call.return_value.status_code = 429
    assert "429" in module.handler(query())["error"]
    call.return_value.status_code = 401
    assert "401" in module.handler(query())["error"]
    call.side_effect = requests.Timeout("test-secret")
    assert "test-secret" not in module.handler(query())["error"]
    call.side_effect = None
    call.return_value.status_code = 200
    call.return_value.json.side_effect = ValueError("not json, test-secret")
    assert "test-secret" not in module.handler(query())["error"]


def test_no_usable_data_returns_linked_annotation(call):
    call.return_value.json.return_value = response(
        geoLocation={"latitude": 100, "longitude": 0, "city": None}, connection={"asn_number": 0}
    )
    result = module.handler(query())["results"]
    (obj,) = result["Object"]
    assert obj["name"] == "annotation"
    assert obj["ObjectReference"][0]["referenced_uuid"] == result["Attribute"][0]["uuid"] == UUID
    assert obj["Attribute"][0]["value"] == "IPWho.org returned no usable location or AS number for this address."
    assert obj["Attribute"][0]["to_ids"] is False


def test_ipv6(call):
    call.return_value.json.return_value = response(ip="2606:4700:4700::1111")
    results = module.handler(query("2606:4700:4700::1111", kind="ip-dst"))["results"]
    assert [o["name"] for o in results["Object"]] == ["geolocation", "asn"]
    assert call.call_args.args[0] == "https://api.ipwho.org/ip/2606:4700:4700::1111"


def test_metadata():
    info = module.introspection()
    assert info["input"] == ["ip-src", "ip-dst"] and info["analyst_data"] is False
    assert info["objects"] == ["annotation", "asn", "geolocation"]
    meta = module.version()
    assert meta["config"] == module.moduleconfig and "apikey" in meta["config"]
    assert meta["name"] == "IPWho.org Lookup" and meta["module-type"] == ["expansion"]


def test_coordinates_and_radius_are_floats_and_bounded(call):
    call.return_value.json.return_value = response(
        geoLocation={"city": "X", "latitude": 38, "longitude": -97, "accuracy_radius": 5}, connection={}
    )
    (geolocation,) = module.handler(query())["results"]["Object"]
    attributes = {a["object_relation"]: a for a in geolocation["Attribute"]}
    assert attributes["latitude"]["value"] == 38.0 and attributes["longitude"]["value"] == -97.0
    assert attributes["accuracy-radius"]["value"] == 5.0
    for radius in (10**400, float("inf"), float("nan"), -1, True, "10", 20039):
        call.return_value.json.return_value = response(
            geoLocation={"city": "X", "latitude": 1.5, "longitude": 2.5, "accuracy_radius": radius}, connection={}
        )
        result = module.handler(query())
        (geolocation,) = result["results"]["Object"]
        assert "accuracy-radius" not in fields(geolocation)


@pytest.mark.parametrize("value", [True, "37.4", None, 91, float("inf")])
def test_bad_coordinates_are_left_out(call, value):
    call.return_value.json.return_value = response(
        geoLocation={"city": "X", "latitude": value, "longitude": 0, "postal_Code": 94043}, connection={}
    )
    (geolocation,) = module.handler(query())["results"]["Object"]
    assert fields(geolocation) == {"city": "X"}


@pytest.mark.parametrize("number", [True, "15169", 0, -5, 2**32, 15169.0, None, "\u00b2"])
def test_bad_asn_is_left_out(call, number):
    call.return_value.json.return_value = response(
        geoLocation={"city": "X"}, connection={"asn_number": number, "asn_org": "Org", "isp": "Isp"}
    )
    (geolocation,) = module.handler(query())["results"]["Object"]
    assert fields(geolocation) == {"city": "X"}


def test_isp_without_asn_is_not_returned(call):
    call.return_value.json.return_value = response(geoLocation={}, connection={"isp": "I", "org": "O"})
    (obj,) = module.handler(query())["results"]["Object"]
    assert obj["name"] == "annotation" and "AS number" in obj["Attribute"][0]["value"]


def test_scoped_and_site_local_addresses_are_not_submitted(call):
    for value in ("2001:4860:4860::8888%1", "fec0::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1"):
        assert "error" in module.handler(query(value=value))
    call.assert_not_called()


def test_ipv4_mapped_public_address_is_sent_as_ipv4(call):
    assert module.handler(query("::ffff:8.8.8.8"))["results"]
    assert call.call_args.args[0] == "https://api.ipwho.org/ip/8.8.8.8"


def test_api_key_is_trimmed(call):
    module.handler(query(config={"apikey": "  test-secret  "}))
    assert call.call_args.kwargs["headers"]["X-API-Key"] == "test-secret"


@pytest.mark.parametrize("success", [1, "true", None, False])
def test_success_must_be_true(call, success):
    call.return_value.json.return_value = dict(RESPONSE, success=success)
    assert module.handler(query())["error"] == "IPWho.org reported a failed lookup."
