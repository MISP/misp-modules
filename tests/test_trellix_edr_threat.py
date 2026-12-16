from misp_modules.modules.expansion import trellix_edr_threat as module
from tests.trellix_helpers import END, TIME, UTC, api, check, fields, query


def test_threat():
    row = {
        "name": "example.exe",
        "severity": "s4",
        "score": 0,
        "firstDetected": TIME,
        "lastDetected": END,
        "hashes": {"sha256": "A" * 64},
    }
    with api({"data": {"id": "182612", "attributes": row}}) as send:
        file, report = module.handler(query("counter", "182612"))["results"]["Object"]
    assert send.call_args.args[1].endswith("/edr/v2/threats/182612")
    assert fields(file)["sha256"] == "a" * 64
    assert fields(report)["id"] == "182612" and "score=0" in fields(report)["comment"]
    assert report["ObjectReference"][0]["referenced_uuid"] == file["uuid"]
    check(file, UTC, END)
    check(report, UTC, END)


def test_threat_without_hashes():
    with api({"data": {"id": "1", "attributes": {"name": "Example", "lastDetected": END}}}):
        (report,) = module.handler(query("counter", "1"))["results"]["Object"]
    check(report, last=END)
    with api() as send:
        assert "error" in module.handler(query("counter", "1/2"))
        send.assert_not_called()
