from misp_modules.modules.expansion import microsoft_graph_incident as module
from tests.graph_helpers import END, SOURCE, TIME, UTC, api, check_window, fields, query

INCIDENT = {
    "id": "29",
    "displayName": "Investigation",
    "description": "Example",
    "priorityScore": 0,
    "severity": "low",
    "classification": "truePositive",
    "status": "active",
    "determination": "other",
    "createdDateTime": TIME,
    "lastUpdateDateTime": END,
}


def test_expanded_alerts():
    alerts = [
        {
            "id": "da1",
            "incidentId": "29",
            "firstActivityDateTime": TIME,
            "lastActivityDateTime": END,
            "productName": "Defender",
        },
        {"id": "da2", "lastActivityDateTime": END, "createdDateTime": TIME},
    ]
    with api(dict(INCIDENT, alerts=alerts)) as send:
        incident, first, second = module.handler(query("29"))["results"]["Object"]
    assert send.call_count == 1 and send.call_args.args[1].endswith("/security/incidents/29")
    assert send.call_args.kwargs["params"] == {"$expand": "alerts"}
    assert incident["name"] == "incident" and fields(incident) == {
        "name": "Investigation",
        "description": "Example",
        "criticality": "low",
        "investigation_status": "active",
        "determination": "other",
        "score": "0",
    }
    assert "truePositive" in incident["comment"]
    assert {r["referenced_uuid"] for r in incident["ObjectReference"]} == {SOURCE, first["uuid"], second["uuid"]}
    assert first["name"] == "edr-report" and fields(first)["id"] == "da1"
    assert fields(first)["product"] == "Defender"
    check_window(incident)
    check_window(first, UTC, END)
    check_window(second, None, END)


def test_partial_incident_and_no_alerts():
    with api(dict(INCIDENT, firstSeenDateTime=TIME)):
        (incident,) = module.handler(query("29"))["results"]["Object"]
    check_window(incident, UTC)


def test_truncated_alerts():
    row = dict(INCIDENT, alerts=[{"id": str(i)} for i in range(101)])
    with api(row) as send:
        objects = module.handler(query("29"))["results"]["Object"]
    assert send.call_count == 1 and len(objects) == 101
    assert "first 100 alerts" in objects[0]["comment"]


def test_alert_from_unrelated_incident():
    with api(dict(INCIDENT, alerts=[{"id": "a", "incidentId": "30"}])):
        assert "different incident" in module.handler(query("29"))["error"]
