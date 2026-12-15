from misp_modules.modules.expansion import sophos_case as module
from tests.sophos_helpers import SOURCE, TIME, api, check_window, fields, query


def test_case_and_evidence():
    case = {
        "id": SOURCE,
        "shortId": "C-9",
        "title": "Review",
        "severity": 6,
        "type": {"name": "Threat"},
        "primaryStatus": {"name": "Open"},
        "createdAt": TIME,
        "closedAt": None,
    }
    evidence = {
        "id": SOURCE,
        "eventsEvidence": [{"eventId": "rn:example", "createdAt": TIME}],
        "detectionsEvidence": [{"detectionId": "det-1", "createdAt": TIME}],
    }
    with api({"data": {"case": case, "caseEvidence": evidence}}) as send:
        detection, event, incident = module.handler(query())["results"]["Object"]
    assert send.call_args.kwargs["json"]["variables"] == {"case": {"id": SOURCE}, "evidence": {"id": SOURCE}}
    assert fields(incident)["investigation_status"] == "Open" and fields(incident)["score"] == "6"
    assert fields(event)["id"] == "rn:example" and fields(detection)["id"] == "det-1"
    assert {r["referenced_uuid"] for r in incident["ObjectReference"]} == {event["uuid"], detection["uuid"], SOURCE}
    check_window(incident, last=None)
    check_window(event)
    check_window(detection)


def test_absent_case():
    with api({"data": {"case": None, "caseEvidence": None}}):
        assert module.handler(query())["results"]["Object"][0]["name"] == "annotation"


def test_closed_case_and_reference_limit():
    case = {
        "id": SOURCE,
        "shortId": "C-9",
        "title": "Review",
        "severity": 6,
        "type": {"name": "Threat"},
        "primaryStatus": {"name": "Closed"},
        "createdAt": "2026-01-01T00:00:00Z",
        "closedAt": TIME,
    }
    evidence = {"id": SOURCE, "eventsEvidence": [{"eventId": f"rn:{i}", "createdAt": TIME} for i in range(51)]}
    with api({"data": {"case": case, "caseEvidence": evidence}}):
        objects = module.handler(query())["results"]["Object"]
    assert len(objects) == 51 and "first 50" in objects[-1]["comment"]
    check_window(objects[-1], first="2026-01-01T00:00:00+00:00")
