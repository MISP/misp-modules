import pytest

from misp_modules.modules.expansion import trellix_epo_device as module
from tests.trellix_helpers import END, ID, TIME, api, check, fields, query


@pytest.mark.parametrize(
    "kind,value,key",
    [
        ("uuid", ID, "agentGuid"),
        ("hostname", "pc", "computerName"),
        ("counter", "42", "id"),
        ("ip-dst", "2001:db8::1", "ipAddress"),
    ],
)
def test_device(kind, value, key):
    row = {
        "computerName": "PC",
        "agentGuid": ID.upper(),
        "ipAddress": "2001:db8::1",
        "osType": "Linux",
        "managed": "false",
        "macAddress": "001122AABBCC",
        "nodeCreatedDate": TIME,
        "lastUpdate": END,
    }
    with api({"data": [{"id": 42, "attributes": row}]}) as send:
        (device,) = module.handler(query(kind, value))["results"]["Object"]
    assert send.call_args.args[1].endswith("/epo/v2/devices")
    assert send.call_args.kwargs["params"][f"filter[{key}]"] == value
    assert fields(device)["MAC-address"] == "00:11:22:aa:bb:cc"
    assert fields(device)["ip-address"] == "2001:db8::1" and fields(device)["status"] == "Unmanaged"
    check(device)


def test_partial_match():
    with api({"data": [{"id": 42, "attributes": {"computerName": "PC2"}}]}):
        assert module.handler(query("hostname", "PC"))["results"]["Object"][0]["name"] == "annotation"
