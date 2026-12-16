import pytest

from misp_modules.modules.expansion import eset_connect_detection_group as module
from tests.eset_connect_helpers import END, ID, SOURCE, TIME, UTC, api, check, fields, query


def test_report():
    row = dict(
        uuid=ID,
        displayName="Example",
        severityScore=0,
        device={"uuid": SOURCE, "displayName": "pc"},
        occurTime=TIME,
        objectTypeName="File",
        objectHashSha1="1" * 40,
        objectUrl="https://example.org",
        file={"path": "/tmp/example", "hashSha2256": "C" * 64},
    )
    row.update(groupSize=2, resolvedCount=0, detectionOccurenceUuids=[SOURCE])
    with api({"detectionGroup": row}) as send:
        report, file, url = module.handler(query())["results"]["Object"]
    assert send.call_args.args[1].endswith("/v2/detection-groups/" + ID)
    assert fields(report)["endpoint-id"] == SOURCE
    assert "severityScore = 0" in fields(report)["comment"]
    assert SOURCE in report["comment"] and "resolvedCount = 0" in fields(report)["comment"]
    assert fields(file)["sha256"] == "c" * 64 and "sha1" not in fields(file)
    assert fields(url)["url"] == "https://example.org"
    for obj in (report, file, url):
        check(obj, UTC, UTC)


@pytest.mark.parametrize("kind,count", [("File", 2), ("Memory", 1)])
def test_scanned_object(kind, count):
    row = dict(uuid=ID, objectTypeName=kind, objectHashSha1="a" * 40, occurTime=TIME, last_seen=END)
    with api({"detectionGroup": row}):
        objects = module.handler(query())["results"]["Object"]
    assert len(objects) == count
    for obj in objects:
        check(obj, None, END)
