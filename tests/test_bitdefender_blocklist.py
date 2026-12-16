import pytest

from misp_modules.modules.expansion import bitdefender_blocklist as module
from tests.gravityzone_helpers import BASE, ID, OTHER, SHA256, START, api, check, fields, page, query


@pytest.mark.parametrize("kind,digest", [("md5", "a" * 32), ("sha256", SHA256)])
def test_exact_hash(kind, digest):
    rule = dict(
        id=ID,
        type="hash",
        source={"type": "manual"},
        created=START,
        owner={"userName": "private"},
        details={"algorithm": kind, "hash": digest.upper(), "file": {"name": "app.exe"}},
    )
    with api(page(rule, dict(rule, id=OTHER, type="connection"))) as post:
        file, note = module.handler(query(kind, digest))["results"]["Object"]
    assert post.call_args.args[0] == BASE + "/v1.2/jsonrpc/incidents"
    request = post.call_args.kwargs["json"]
    assert request["method"] == "getBlocklistItems" and request["params"] == {"page": 1, "perPage": 100}
    assert fields(file) == {kind: digest, "filename": "app.exe"}
    assert "manual" in fields(note)["text"] and "private" not in str(note)
    assert fields(note)["creation-date"] == START
    assert note["ObjectReference"][0]["referenced_uuid"] == file["uuid"]
    check(file)
    check(note)


def test_exact_path():
    rule = dict(id=ID, type="path", details={"path": "/opt/app"}, firstSeen=START)
    with api(page(rule), page(rule)):
        file, note = module.handler(query("filename", "/opt/app"))["results"]["Object"]
        (empty,) = module.handler(query("filename", "app"))["results"]["Object"]
    assert fields(file) == {"fullpath": "/opt/app"}
    check(file, START)
    check(note, START)
    assert empty["name"] == "annotation"


def test_invalid_digest():
    with api() as post:
        assert "error" in module.handler(query("md5", "bad"))
        post.assert_not_called()
