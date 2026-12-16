from datetime import datetime, timedelta

import pytest

from misp_modules.modules.expansion import withsecure_security_event as module
from tests.withsecure_helpers import DEVICE, END, INCIDENT, ORG, START, api, check, fields, query

EVENT = "07a286cc-99ba-3538-8997-557076ff95ab_0"
ROW = {
    "id": EVENT,
    "action": "reported",
    "engine": "fileScanning",
    "severity": "warning",
    "clientTimestamp": START,
    "serverTimestamp": END,
    "persistenceTimestamp": END,
    "userName": "private",
    "message": "private",
}


def test_single_event_with_observables():
    details = {"sha1": "A" * 40, "path": "/test", "url": "hxxps://example.org/", "userName": "private"}
    with api(dict(ROW, device={"id": DEVICE}, details=details)) as http:
        objects = module.handler(query("text", EVENT))["results"]["Object"]
    call = http.call_args
    assert call.args[1] == "GET" and call.args[2].endswith("/security-events/v1/security-events/" + EVENT)
    assert call.kwargs["params"] == {"organizationId": ORG}
    assert [o["name"] for o in objects] == ["device", "file", "url", "event"]
    assert fields(objects[1])["sha1"] == "a" * 40
    assert fields(objects[2])["url"] == "https://example.org/"
    assert {o["uuid"] for o in objects[:-1]} <= {r["referenced_uuid"] for r in objects[-1]["ObjectReference"]}
    for obj in objects:
        assert "private" not in str(obj)
        check(obj, START, START)


@pytest.mark.parametrize(
    "kind,value,groups",
    [
        ("uuid", DEVICE, ["epp", "edr"]),
        ("email-src", "someone@example.org", ["ecp"]),
        ("email-dst", "someone@example.org", ["ecp"]),
        ("target-email", "someone@example.org", ["ecp"]),
        ("email", "someone@example.org", ["ecp"]),
    ],
)
def test_target_filter(kind, value, groups):
    with api(
        {"items": [dict(ROW, target={"id": ORG})], "nextAnchor": "two"},
        {"items": [dict(ROW, target={"id": value.upper()})]},
    ) as http:
        (event,) = module.handler(query(kind, value))["results"]["Object"]
    call = http.call_args
    assert call.args[1] == "POST" and call.args[2].endswith("/security-events/v1/security-events")
    form = call.kwargs["data"]
    assert form["organizationId"] == ORG and form["engineGroup"] == groups
    assert form["targetId"] == value and form["anchor"] == "two"
    assert datetime.fromisoformat(form["persistenceTimestampEnd"]) - datetime.fromisoformat(
        form["persistenceTimestampStart"]
    ) == timedelta(days=1)
    assert event["name"] == "event"
    check(event, START, START)


@pytest.mark.parametrize(
    "start,end,first,last",
    [
        ("1704067200000", "1704153600000", START, END),
        ("bad", "1704153600000", None, END),
        (1704153600000, 1704067200000, END, None),
        (None, None, None, None),
    ],
)
def test_case_window_is_independent_of_notification(start, end, first, last):
    details = {
        "activityFirst": start,
        "activityLast": end,
        "incidentId": "EXMPL-1-42",
        "title": "Example case",
        "status": "open",
        "caseSeverity": "HIGH",
    }
    with api(dict(ROW, engine="cases", details=details, clientTimestamp=None)):
        incident, event = module.handler(query("text", EVENT))["results"]["Object"]
    assert fields(incident)["name"] == "Example case"
    assert event["ObjectReference"][0]["referenced_uuid"] == incident["uuid"]
    check(incident, first, last)
    check(event)


def test_edr_initial_detection_and_event():
    details = {"incidentId": INCIDENT, "initialDetectionTimestamp": "1704067200000", "clientTimestamp": "1704153600000"}
    with api(dict(ROW, engine="edr", details=details, clientTimestamp=None)):
        incident, event = module.handler(query("text", EVENT))["results"]["Object"]
    assert fields(incident)["name"] == INCIDENT
    check(incident, START)
    check(event, END, END)


def test_integrity_checker_legacy_payload():
    data = {
        "clientDate": 1704067200000,
        "alertType": "integrity_protection.file_modified",
        "alertData": {"action": "allow", "path": "/test"},
    }
    with api({"id": EVENT, "type": "ALERT", "source": {"content": {"data": data}}}):
        file, event = module.handler(query("text", EVENT))["results"]["Object"]
    assert fields(file)["fullpath"] == "/test"
    assert fields(event)["event_type"] == "integrityChecker"
    check(event, START, START)


def test_wrong_event():
    with api(ROW):
        (obj,) = module.handler(query("text", "different"))["results"]["Object"]
    assert obj["name"] == "annotation"


@pytest.mark.parametrize("kind,value", [("text", "../other"), ("text", "a?b"), ("uuid", "a"), ("email", "invalid")])
def test_invalid(kind, value):
    with api() as http:
        assert "error" in module.handler(query(kind, value))
        http.assert_not_called()
