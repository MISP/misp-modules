from misp_modules.modules.expansion import trellix_epo_event as module
from tests.trellix_helpers import END, ID, TIME, UTC, api, check, fields, query


def test_event():
    row = {
        "detectedutc": TIME,
        "receivedutc": END,
        "targetfilename": "demo.exe",
        "targethash": "A" * 64,
        "threatname": "Example",
        "threatactiontaken": "Blocked",
        "analyzerhostname": "pc",
    }
    with api({"data": {"id": ID, "attributes": row}}) as send:
        file, report = module.handler(query())["results"]["Object"]
    assert send.call_args.args[1].endswith("/epo/v2/events/" + ID)
    assert "targethash" in send.call_args.kwargs["params"]["fields"]
    assert fields(report)["hostname"] == "pc" and "Blocked" in fields(report)["comment"]
    assert fields(file)["sha256"] == "a" * 64 and fields(file)["filename"] == "demo.exe"
    assert report["ObjectReference"][0]["referenced_uuid"] == file["uuid"]
    check(file, UTC, UTC)
    check(report, UTC, UTC)


def test_no_target():
    row = {"timestamp": "1704067200000", "targethash": "unknown"}
    with api({"data": {"id": ID, "attributes": row}}):
        (report,) = module.handler(query())["results"]["Object"]
    check(report, UTC, UTC)
