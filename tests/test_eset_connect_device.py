import pytest

from misp_modules.modules.expansion import eset_connect_device as module
from tests.eset_connect_helpers import END, ID, SOURCE, api, check, fields, query


def test_device():
    row = dict(
        uuid=ID,
        displayName="Office",
        systemHostname="work.example",
        primaryLocalIpAddress="10.0.0.2",
        operatingSystem={"displayName": "Linux"},
        lastSyncTime=END,
        deviceToken="sensitive",
    )
    with api({"device": row}) as send:
        (device,) = module.handler(query())["results"]["Object"]
    assert send.call_args.args[1].endswith("/v1/devices/" + ID)
    assert fields(device)["OS"] == "Linux" and fields(device)["alias"] == ID
    assert "sensitive" not in str(device)
    check(device, None, END)


@pytest.mark.parametrize(
    "kind,value,key,param",
    [
        ("hostname", "pc", "systemHostname", "systemHostnames"),
        ("ip-src", "192.0.2.1", "primaryLocalIpAddress", "primaryLocalIpAddresses"),
        ("ip-dst", "2001:db8::1", "primaryLocalIpAddress", "primaryLocalIpAddresses"),
    ],
)
def test_filtered(kind, value, key, param):
    with api({"devices": [{"uuid": ID, key: value}, {"uuid": SOURCE}]}) as send:
        (device,) = module.handler(query(kind, value))["results"]["Object"]
    assert send.call_args.kwargs["params"][param] == value
    assert fields(device)["alias"] == ID
    check(device)


def test_invalid_ip():
    with api() as send:
        assert "error" in module.handler(query("ip-src", "bad"))
        send.assert_not_called()
