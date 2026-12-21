import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import ip2locationio

# 8.8.8.8 looked up without a key, from the live API.
FREE = json.loads(
    r"""{"ip":"8.8.8.8","country_code":"US","country_name":"United States of America","region_name":"California","city_name":"Mountain View","latitude":37.38605,"longitude":-122.08385,"zip_code":"94043","time_zone":"-08:00","asn":"15169","as":"Google LLC","is_proxy":false,"message":"Limit to 1,000 queries per day. Sign up for a Free plan at https://www.ip2location.io to get 50K queries per month."}"""  # noqa: E501
)
# A private address: the geolocation and ASN fields are null.
PRIVATE = json.loads(
    r"""{"ip":"10.0.0.1","country_code":null,"country_name":null,"region_name":null,"city_name":null,"latitude":null,"longitude":null,"zip_code":null,"time_zone":null,"asn":null,"as":null,"is_proxy":false}"""  # noqa: E501
)
# The Security plan response example from the IP2Location.io documentation.
SECURITY = json.loads(
    r"""{"ip":"8.8.8.8","country_code":"US","country_name":"United States of America","region_name":"California","district":"Santa Clara County","city_name":"Mountain View","latitude":37.38605,"longitude":-122.08385,"zip_code":"94035","time_zone":"-07:00","asn":"15169","as":"Google LLC","as_info":{"as_number":"15169","as_name":"Google LLC","as_domain":"google.com","as_usage_type":"DCH","as_cidr":"8.8.8.0/24"},"isp":"Google LLC","domain":"google.com","net_speed":"T1","idd_code":"1","area_code":"650","weather_station_code":"USCA0746","weather_station_name":"Mountain View","mcc":"-","mnc":"-","mobile_brand":"-","elevation":32,"usage_type":"DCH","address_type":"Anycast","ads_category":"622","ads_category_name":"Web Hosting","continent":{"name":"North America","code":"NA","hemisphere":["north","west"]},"country":{"name":"United States of America","alpha3_code":"USA","numeric_code":840},"region":{"name":"California","code":"US-CA"},"city":{"name":"Mountain View"},"time_zone_info":{"olson":"America/Los_Angeles","gmt_offset":-28800,"is_dst":false,"abbreviation":"PST"},"geotargeting":{"metro":"807"},"is_proxy":false,"fraud_score":0,"proxy":{"last_seen":13,"proxy_type":"DCH","threat":"-","provider":"-","is_vpn":false,"is_tor":false,"is_data_center":true,"is_public_proxy":false,"is_web_proxy":false,"is_web_crawler":false,"is_ai_crawler":false,"is_residential_proxy":false,"is_consumer_privacy_network":false,"is_enterprise_private_network":false,"is_spammer":false,"is_scanner":false,"is_botnet":false,"is_bogon":false}}"""  # noqa: E501
)
UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


class MockResponse:
    def __init__(self, payload, status_code=200, reason="OK"):
        self.payload = payload
        self.status_code = status_code
        self.reason = reason

    def json(self):
        if self.payload is None:
            raise requests.JSONDecodeError("Expecting value", "", 0)
        return self.payload


def _query(value="8.8.8.8", type_="ip-src", config=None):
    attribute = {"type": type_, "value": value, "uuid": UUID}
    config = {"key": "k"} if config is None else config
    return json.dumps({"module": "ip2locationio", "attribute": attribute, "config": config})


def _run(response, query=None, **kwargs):
    with patch.object(ip2locationio.requests, "get", side_effect=[response]) as get:
        result = ip2locationio.handler(query or _query(**kwargs))
    return result, get


def _objects(result):
    return {obj["name"]: obj for obj in result["results"].get("Object", [])}


def _attributes(misp_object):
    attributes = {}
    for attribute in misp_object["Attribute"]:
        attributes.setdefault(attribute["object_relation"], []).append(attribute["value"])
    return attributes


def _references(misp_object):
    return [(ref["referenced_uuid"], ref["relationship_type"]) for ref in misp_object.get("ObjectReference", [])]


def test_key_is_sent_as_bearer_header():
    _, get = _run(MockResponse(FREE))
    _, kwargs = get.call_args
    assert kwargs["headers"]["Authorization"] == "Bearer k"
    assert kwargs["params"] == {"ip": "8.8.8.8"}
    assert "key" not in kwargs["params"]


def test_free_plan_response():
    result, _ = _run(MockResponse(FREE))
    objects = _objects(result)
    assert set(objects) == {"geolocation", "asn", "ip2location-io-ip"}

    geolocation = _attributes(objects["geolocation"])
    assert geolocation == {
        "countrycode": ["US"],
        "country": ["United States of America"],
        "region": ["California"],
        "city": ["Mountain View"],
        "zipcode": ["94043"],
        "latitude": [37.38605],
        "longitude": [-122.08385],
    }
    assert _references(objects["geolocation"]) == [(UUID, "locates")]

    assert _attributes(objects["asn"]) == {"asn": ["AS15169"], "description": ["Google LLC"]}
    assert _references(objects["asn"]) == [(UUID, "includes")]

    intelligence = objects["ip2location-io-ip"]
    attributes = _attributes(intelligence)
    assert attributes["ip"] == ["8.8.8.8"]
    assert attributes["asn"] == ["AS15169"]
    assert attributes["as-name"] == ["Google LLC"]
    assert attributes["time-zone"] == ["-08:00"]
    assert attributes["is-proxy"] == [False]
    assert not {"isp", "domain", "usage-type", "proxy-type", "fraud-score"} & set(attributes)
    assert intelligence["template_uuid"] == ip2locationio.IP2LOCATION_IO_IP_TEMPLATE["uuid"]
    assert intelligence["meta-category"] == "network"
    assert _references(intelligence) == [(UUID, "describes")]
    correlating = {a["object_relation"] for a in intelligence["Attribute"] if not a["disable_correlation"]}
    assert correlating == {"ip"}


def test_ip_dst_input():
    result, _ = _run(MockResponse(FREE), type_="ip-dst")
    assert "ip2location-io-ip" in _objects(result)


def test_security_plan_response():
    result, _ = _run(MockResponse(SECURITY))
    attributes = _attributes(_objects(result)["ip2location-io-ip"])
    assert attributes["isp"] == ["Google LLC"]
    assert attributes["domain"] == ["google.com"]
    assert attributes["usage-type"] == ["DCH"]
    assert attributes["address-type"] == ["Anycast"]
    assert attributes["fraud-score"] == ["0"]
    assert attributes["proxy-type"] == ["DCH"]
    assert attributes["proxy-last-seen"] == ["13"]
    assert attributes["is-data-center"] == [True]
    assert attributes["is-vpn"] == [False]
    assert attributes["is-tor"] == [False]
    # `-` values are left out
    assert "proxy-provider" not in attributes
    assert "proxy-threat" not in attributes


def test_private_address_has_no_empty_geolocation():
    result, _ = _run(MockResponse(PRIVATE), value="10.0.0.1")
    objects = _objects(result)
    assert set(objects) == {"ip2location-io-ip"}
    assert _attributes(objects["ip2location-io-ip"]) == {"ip": ["10.0.0.1"], "is-proxy": [False]}


def test_bogon_on_security_plan():
    bogon = {**PRIVATE, "proxy": {"is_bogon": True}}
    result, _ = _run(MockResponse(bogon), value="10.0.0.1")
    assert result == {"error": "The IP address is reserved for special use"}


def test_missing_key():
    with patch.object(ip2locationio.requests, "get") as get:
        result = ip2locationio.handler(_query(config={"key": ""}))
    assert result == {"error": "Missing ip2locationio API key."}
    get.assert_not_called()


def test_wrong_input_type():
    result, get = _run(MockResponse(FREE), type_="domain")
    assert result == {"error": "Wrong input attribute type."}
    get.assert_not_called()


@pytest.mark.parametrize(
    "payload,status,reason,expected",
    [
        (
            {"error": {"error_code": 10000, "error_message": "Invalid API key."}},
            401,
            "Unauthorized",
            "Error while querying ip2location.io - 401: Invalid API key.",
        ),
        (
            {"error": {"error_code": 10001, "error_message": "Invalid IP address."}},
            400,
            "Bad Request",
            "Error while querying ip2location.io - 400: Invalid IP address.",
        ),
        (None, 502, "Bad Gateway", "Error while querying ip2location.io - 502: Bad Gateway"),
    ],
)
def test_api_errors(payload, status, reason, expected):
    result, _ = _run(MockResponse(payload, status, reason))
    assert result == {"error": expected}
