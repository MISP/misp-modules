import pytest

from misp_modules.modules.expansion import withsecure_detections as module
from tests.withsecure_helpers import DEVICE, END, INCIDENT, ORG, START, api, check, fields, query

ROW = {
    "detectionId": "cc04e914-dbea-4785-83cc-60492f03b97d",
    "incidentId": INCIDENT,
    "deviceId": DEVICE,
    "name": "Example",
    "detectionClass": "PROCESS",
    "severity": "medium",
    "riskLevel": "high",
    "exePath": r"C:\Example.exe",
    "exeName": "Example.exe",
    "pid": 0,
    "createdTimestamp": START,
    "initialReceivedTimestamp": END,
    "cmdl": "private",
    "username": "private",
}


@pytest.mark.parametrize("algorithm,length", [("md5", 32), ("sha1", 40), ("sha256", 64), ("sha512", 128)])
def test_detections(algorithm, length):
    with api({"items": [dict(ROW, exeHash="A" * length)]}) as http:
        file, process, report = module.handler(query("uuid", INCIDENT))["results"]["Object"]
    call = http.call_args
    assert call.args[1] == "GET" and call.args[2].endswith("/incidents/v1/detections")
    assert call.kwargs["params"] == {"incidentId": INCIDENT, "organizationId": ORG, "limit": 100}
    assert file["name"] == "file" and fields(file)[algorithm] == "a" * length
    assert fields(file)["fullpath"] == ROW["exePath"]
    assert process["name"] == "process" and fields(process)["pid"] == "0"
    assert process["ObjectReference"][0]["referenced_uuid"] == file["uuid"]
    assert report["name"] == "edr-report" and fields(report)["endpoint-id"] == DEVICE
    assert {file["uuid"], process["uuid"]} <= {r["referenced_uuid"] for r in report["ObjectReference"]}
    for obj in (file, process, report):
        assert "private" not in str(obj)
        check(obj, START)


def test_only_matching_detections_and_no_empty_file():
    minimal = {"incidentId": INCIDENT, "detectionId": ROW["detectionId"], "exeHash": "Z" * 40}
    with api({"items": [dict(ROW, incidentId=ORG)], "nextAnchor": "two"}, {"items": [minimal]}):
        (report,) = module.handler(query("text", INCIDENT))["results"]["Object"]
    assert report["name"] == "edr-report"
    check(report)


def test_invalid_incident():
    with api() as http:
        assert "error" in module.handler(query("text", "invalid"))
        http.assert_not_called()
