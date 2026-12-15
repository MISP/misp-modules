import pytest

from misp_modules.modules.expansion import sophos_endpoint as module
from tests.sophos_helpers import REGION, SOURCE, TIME, api, check_window, fields, query


@pytest.mark.parametrize(
    "kind,value,key",
    [
        ("hostname", "pc", "hostnameContains"),
        ("ip-src", "192.0.2.1", "ipAddresses"),
        ("ip-dst", "2001:db8::1", "ipAddresses"),
        ("mac-address", "aa:bb:cc:dd:ee:ff", "macAddresses"),
        ("uuid", SOURCE, "ids"),
    ],
)
def test_device(kind, value, key):
    row = {
        "id": SOURCE,
        "hostname": "PC",
        "os": {"name": "Linux"},
        "ipv4Addresses": ["192.0.2.1"],
        "ipv6Addresses": ["2001:db8::1"],
        "macAddresses": ["00:11:22:33:44:55", "AA-BB-CC-DD-EE-FF"],
        "lastSeenAt": TIME,
    }
    with api({"items": [row], "pages": {}}) as send:
        result = module.handler(query(kind, value))["results"]
    call = send.call_args
    assert call.args == ("GET", REGION + "/endpoint/v1/endpoints")
    assert call.kwargs["params"][key] == value
    (obj,) = result["Object"]
    assert obj["name"] == "device" and fields(obj)["OS"] == "Linux"
    assert obj["ObjectReference"][0]["referenced_uuid"] == SOURCE
    if kind == "mac-address":
        assert fields(obj)["MAC-address"] == value
    assert {a["value"] for a in obj["Attribute"] if a["object_relation"] == "ip-address"} == {
        "192.0.2.1",
        "2001:db8::1",
    }
    check_window(obj, first=None)


def test_contains_is_not_exact():
    with api({"items": [{"hostname": "PC2"}], "pages": {}}):
        assert module.handler(query("hostname", "PC"))["results"]["Object"][0]["name"] == "annotation"
