import pytest

from misp_modules.modules.expansion import trellix_insights_file as module
from tests.trellix_helpers import UTC, api, check, fields, query


@pytest.mark.parametrize("kind,size", [("md5", 32), ("sha256", 64)])
def test_file(kind, size):
    row = {
        kind: "A" * size,
        "sha1": "b" * 40,
        "file-size": 0,
        "classification-name": "test",
        "first-seen": 1704067200000,
    }
    with api({"data": {"attributes": row}}) as send:
        (obj,) = module.handler(query(kind, "a" * size))["results"]["Object"]
    assert send.call_args.args[1].endswith("/insights/v2/artefacts/files")
    assert send.call_args.kwargs["params"] == {"hashtype": kind, "hashvalue": "a" * size}
    assert fields(obj)[kind] == "a" * size and fields(obj)["sha1"] == "b" * 40
    assert str(fields(obj)["size-in-bytes"]) == "0"
    assert fields(obj)["text"] == "classification-name: test"
    check(obj, UTC)


def test_wrong_hash():
    with api({"data": {"attributes": {"md5": "b" * 32}}}):
        assert "error" in module.handler(query("md5", "a" * 32))
    with api() as send:
        assert "error" in module.handler(query("md5", "z" * 32))
        send.assert_not_called()


def test_no_file():
    with api({"data": None}):
        assert module.handler(query("md5", "a" * 32))["results"]["Object"][0]["name"] == "annotation"
