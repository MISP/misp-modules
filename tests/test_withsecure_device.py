import pytest

from misp_modules.modules.expansion import withsecure_device as module
from tests.withsecure_helpers import DEVICE, END, ORG, START, api, check, fields, query

ROW = {
    "id": DEVICE,
    "name": "PC1",
    "alias": "test",
    "state": "active",
    "type": "computer",
    "os": {"name": "Example", "version": "11"},
    "registrationTimestamp": "2023-12-31T23:00:00-01:00",
    "statusUpdateTimestamp": END,
    "publicIpAddress": "192.0.2.1",
    "ipAddresses": "192.0.2.1, invalid, 192.0.2.2",
    "ipv6Addresses": "2001:0db8::1",
    "lastUser": "private",
    "subscription": {"key": "private"},
}


@pytest.mark.parametrize(
    "kind,value,key",
    [
        ("hostname", "pc1", "name"),
        ("ip-src", "192.0.2.1", "publicIpAddress"),
        ("ip-dst", "192.0.2.1", "publicIpAddress"),
        ("uuid", DEVICE, "deviceId"),
        ("text", DEVICE, "deviceId"),
    ],
)
def test_device(kind, value, key):
    with api({"items": [ROW]}) as http:
        (obj,) = module.handler(query(kind, value))["results"]["Object"]
    call = http.call_args
    assert call.args[1] == "GET" and call.args[2].endswith("/devices/v1/devices")
    assert call.kwargs["params"] == {key: value, "limit": 100, "organizationId": ORG}
    assert obj["name"] == "device" and fields(obj)["OS"] == "Example 11"
    assert [a["value"] for a in obj["Attribute"] if a["object_relation"] == "ip-address"] == [
        "192.0.2.1",
        "192.0.2.2",
        "2001:db8::1",
    ]
    assert "private" not in str(obj)
    assert obj.pop("first_seen") == START and obj.pop("last_seen") == END
    check(obj)


def test_device_id_only():
    with api({"items": [{"id": DEVICE, "statusUpdateTimestamp": END}]}):
        (obj,) = module.handler(query("text", DEVICE))["results"]["Object"]
    assert fields(obj) == {"alias": DEVICE}
    assert obj.pop("last_seen") == END
    check(obj)


def test_mismatched_address():
    with api({"items": [ROW]}):
        (obj,) = module.handler(query("ip-dst", "192.0.2.2"))["results"]["Object"]
    assert obj["name"] == "annotation"


@pytest.mark.parametrize("kind,value", [("text", "pc1"), ("ip-src", "192.0.2.1/24"), ("hostname", "*")])
def test_invalid(kind, value):
    with api() as http:
        assert "error" in module.handler(query(kind, value))
        http.assert_not_called()
