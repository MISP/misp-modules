import json

import pytest

from misp_modules.modules.expansion import extract_url_components


def components(url):
    attribute = {"type": "url", "value": url, "uuid": "5b1a5c8e-3a2c-4b8e-9d2f-000000000001"}
    result = extract_url_components.handler(json.dumps({"attribute": attribute}))
    (url_object,) = result["results"]["Object"]
    return {entry["object_relation"]: (entry["type"], entry["value"]) for entry in url_object["Attribute"]}


@pytest.mark.parametrize(
    "url, address",
    [
        ("http://192.0.2.10/x", "192.0.2.10"),
        ("http://192.0.2.10:8080/x", "192.0.2.10"),
        ("http://[2001:db8::1]/x", "2001:db8::1"),
        ("http://[2001:db8::1]:8443/x", "2001:db8::1"),
    ],
)
def test_ip_address_as_host(url, address):
    found = components(url)
    assert found["ip"] == ("ip-dst", address)
    assert "host" not in found


@pytest.mark.parametrize("host", ["www.example.co.uk", "192.0.2.10.example.com", "localhost"])
def test_hostname_as_host(host):
    found = components(f"https://{host}/x")
    assert found["host"] == ("hostname", host)
    assert "ip" not in found
