import pytest

from misp_modules.modules.expansion import bitdefender_quarantine as module
from tests.gravityzone_helpers import BASE, END, ID, OTHER, SHA256, START, api, check, fields, page, query

ITEM = {
    "id": ID,
    "endpointName": "pc",
    "endpointIP": "192.0.2.1",
    "endpointId": OTHER,
    "quarantinedOn": START,
    "threatName": "Example",
    "details": {"filePath": r"C:\Test\file.exe", "fileSha256": SHA256.upper()},
}


@pytest.mark.parametrize(
    "kind,value,filters",
    [
        ("sha256", SHA256, {"fileSha256": SHA256}),
        ("filename", "file.exe", {"filePath": "*file.exe"}),
        ("ip-src", "192.0.2.1", {"ip": "192.0.2.1"}),
        ("text", "Example", {"threatName": "Example"}),
    ],
)
def test_matches(kind, value, filters):
    with api(page(ITEM)) as post:
        device, signature, file = module.handler(query(kind, value))["results"]["Object"]
    assert post.call_args.args[0] == BASE + "/v1.0/jsonrpc/quarantine/computers"
    payload = post.call_args.kwargs["json"]
    assert payload["method"] == "getQuarantineItemsList" and payload["params"]["filters"] == filters
    assert fields(file)["sha256"] == SHA256 and fields(file)["filename"] == "file.exe"
    assert fields(signature)["signature"] == "Example" and fields(device)["ip-address"] == "192.0.2.1"
    assert file["ObjectReference"][0]["referenced_uuid"] == device["uuid"]
    assert signature["ObjectReference"][0]["referenced_uuid"] == file["uuid"]
    for obj in (device, signature, file):
        check(obj, START, START)


@pytest.mark.parametrize(
    "kind,value", [("sha256", "b" * 64), ("filename", "ile.exe"), ("ip-dst", "192.0.2.10"), ("text", "Ex")]
)
def test_partial_results_excluded(kind, value):
    with api(page(ITEM)):
        (note,) = module.handler(query(kind, value))["results"]["Object"]
    assert note["name"] == "annotation"


def test_invalid_hash_does_not_get_retyped():
    row = dict(ITEM, lastSeen=END, details={"fileSha256": "a" * 32, "filePath": "/tmp/test"})
    with api(page(row)):
        file = module.handler(query("text", "Example"))["results"]["Object"][-1]
    assert fields(file) == {"fullpath": "/tmp/test", "filename": "test"}
    check(file, last=END)


def test_no_wildcard_queries():
    with api() as post:
        assert "error" in module.handler(query("filename", "*.exe"))
        post.assert_not_called()
