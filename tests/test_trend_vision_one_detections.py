import pytest

from misp_modules.modules.expansion import trend_vision_one_detections as module
from tests.trend_vision_one_helpers import BASE, END, ID, SHA1, SHA256, START, api, check, fields, query


@pytest.mark.parametrize(
    "kind,value,field",
    [
        ("hostname", "pc", "hostName"),
        ("uuid", ID, "uuid"),
        ("sha1", SHA1, "fileHash"),
        ("sha256", SHA256, "fileHashSha256"),
    ],
)
def test_detection(kind, value, field):
    row = {
        "hostName": "PC",
        "uuid": ID,
        "fileHash": SHA1.upper(),
        "fileHashSha256": SHA256,
        "fileName": ["file.exe"],
        "malName": "Example.A",
        "firstSeen": "1704067200000",
        "lastSeen": 1704153600000,
        "severity": 0,
        "eventTimeDT": END,
    }
    with api({"items": [row, {}]}) as get:
        report, file, signature = module.handler(query(kind, value))["results"]["Object"]
    assert get.call_args.args == (BASE + "/v3.0/search/detections",)
    assert get.call_args.kwargs["headers"]["TMV1-Query"] == f'{field}:"{value}"'
    assert fields(file) == {"sha1": SHA1, "sha256": SHA256, "filename": "file.exe"}
    assert fields(signature)["signature"] == "Example.A" and fields(report)["comment"].endswith("0")
    assert file["ObjectReference"][0]["referenced_uuid"] == report["uuid"]
    for obj in (report, file, signature):
        check(obj, START, END)


def test_missing_detection_uuid():
    with api({"items": [{"hostName": "pc", "eventTimeDT": START, "fileHash": "redacted"}]}):
        (note,) = module.handler(query("hostname", "pc"))["results"]["Object"]
    assert note["name"] == "annotation"
    check(note, START, START)


def test_invalid_hash():
    with api() as get:
        assert "error" in module.handler(query("sha1", "invalid"))
        get.assert_not_called()
