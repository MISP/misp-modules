from misp_modules.modules.expansion import bitdefender_endpoint_incidents as module
from tests.gravityzone_helpers import BASE, END, ID, OTHER, START, api, check, fields, page, query


def test_endpoint_incidents():
    first = dict(
        incidentId=ID,
        created=START,
        lastUpdated=END,
        priority="high",
        status="closed",
        incidentNumber=3,
        details={"detectionName": "Test"},
        attackTypes=["One", "Two"],
        severityScore=90,
        mainAction="blocked",
    )
    second = dict(
        incidentId=OTHER, created=END, lastIncidentChange=END, lastClosed=END, lastProcessed=END, incidentNumber=4
    )
    with api(page(first, total=2), page(second, total=2, number=2)) as post:
        one, two = module.handler(query())["results"]["Object"]
    for call in post.call_args_list:
        assert call.args[0] == BASE + "/v1.2/jsonrpc/incidents"
        data = call.kwargs["json"]
        assert data["method"] == "getIncidentsList" and data["params"]["filters"] == {"endpointId": ID}
    assert fields(one)["name"] == "Test" and fields(two)["name"].endswith("#4")
    assert fields(one)["investigation_status"] == "closed" and "blocked" in fields(one)["description"]
    assert [a["value"] for a in one["Attribute"] if a["object_relation"] == "incident_type"] == ["One", "Two"]
    check(one, START, END)
    check(two, END)


def test_explicit_bounds_override_detection_dates():
    with api(page(dict(incidentId=ID, created=START, lastSeen=END))):
        (obj,) = module.handler(query())["results"]["Object"]
    check(obj, last=END)


def test_invalid_and_empty():
    with api(page()) as post:
        assert "error" in module.handler(query("text", "bad"))
        (note,) = module.handler(query())["results"]["Object"]
    assert post.call_count == 1 and note["name"] == "annotation"
