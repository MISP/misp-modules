from unittest.mock import Mock

import pytest

from misp_modules.lib import gravityzone as gz
from misp_modules.modules.expansion import bitdefender_endpoint as module
from tests.gravityzone_helpers import BASE, END, ID, OTHER, START, api, check, fields, page, query


def test_endpoint_id():
    data = dict(
        id=ID,
        name="Host",
        operatingSystem="Linux",
        ip="192.0.2.1",
        publicIp="198.51.100.10",
        firstSeen="2026-03-15T14:00:00+01:00",
        lastSeen=END,
        macs=["00AABB112233"],
    )
    with api(data) as post:
        (device,) = module.handler(query())["results"]["Object"]
    assert post.call_args.args[0] == BASE + "/v1.0/jsonrpc/network"
    request = post.call_args.kwargs["json"]
    assert request["method"] == "getManagedEndpointDetails" and request["params"] == {"endpointId": ID}
    assert fields(device)["OS"] == "Linux" and fields(device)["alias"] == ID
    assert fields(device)["MAC-address"] == "00:aa:bb:11:22:33"
    assert [a["value"] for a in device["Attribute"] if a["object_relation"] == "ip-address"] == [
        "192.0.2.1",
        "198.51.100.10",
    ]
    check(device, START, END)


def test_exact_name():
    with api(page(dict(id=OTHER, name="host2"), dict(id=ID, name="Host", firstSeen=START))) as post:
        (device,) = module.handler(query("hostname", "host"))["results"]["Object"]
    assert post.call_args.args[0] == BASE + "/v1.1/jsonrpc/network"
    payload = post.call_args.kwargs["json"]
    assert payload["method"] == "getEndpointsList"
    assert payload["params"]["filters"] == {"depth": {"allItemsRecursively": True}, "details": {"name": "host"}}
    assert fields(device)["name"] == "Host"
    check(device, START)


@pytest.mark.parametrize("kind,value", [("hostname", "Host"), ("mac-address", "00:aa:bb:11:22:33")])
def test_endpoint_list_with_null_error(monkeypatch, kind, value):
    monkeypatch.setattr(gz, "uuid4", lambda: "request")
    row = dict(id=ID, name="Host", macs=["00:aa:bb:11:22:33"], firstSeen=START, lastSeen=END)
    body = {"id": "request", "jsonrpc": "2.0", "result": page(row), "error": None}
    with api(Mock(status_code=200, json=Mock(return_value=body))):
        (device,) = module.handler(query(kind, value))["results"]["Object"]
    assert device["name"] == "device" and fields(device)["alias"] == ID
    check(device, START, END)


def test_multiple_macs():
    with api(page(dict(id=ID, name="Host", macs=["112233445566", "00:aa:bb:11:22:33"]))) as post:
        (device,) = module.handler(query("mac-address", "00-AA-BB-11-22-33"))["results"]["Object"]
    assert post.call_args.kwargs["json"]["params"]["filters"]["details"] == {"macs": ["00:aa:bb:11:22:33"]}
    assert fields(device)["MAC-address"] == "00:aa:bb:11:22:33"
    assert "11:22:33:44:55:66" in fields(device)["description"]


@pytest.mark.parametrize(
    "kind,value", [("text", "invalid"), ("mac-address", "abc"), ("hostname", "ab"), ("hostname", "*host")]
)
def test_bad_input(kind, value):
    with api() as post:
        assert "error" in module.handler(query(kind, value))
        post.assert_not_called()


def test_wrong_endpoint():
    with api({"id": OTHER}):
        assert "error" in module.handler(query())
