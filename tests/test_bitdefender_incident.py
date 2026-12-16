import pytest

from misp_modules.modules.expansion import bitdefender_incident as module
from tests.gravityzone_helpers import BASE, END, ID, OTHER, SHA256, START, api, check, fields, query


def test_incident_link_and_nodes():
    data = dict(
        incidentId=ID,
        incidentNumber=23,
        created=START,
        lastUpdated=END,
        status="open",
        priority="high",
        severityScore=71,
        attackTypes=["Example"],
        details={
            "detectionName": "Detection",
            "nodes": [
                {"type": "endpoint", "details": {"name": "pc", "ip": "192.0.2.1", "id": OTHER}},
                {
                    "type": "process_execution",
                    "details": {
                        "file": {"name": "test.exe", "sha256": SHA256},
                        "process": {"name": "test.exe", "pid": 88, "date": START, "commandLine": "private"},
                    },
                },
                {"type": "domain", "details": {"domain": {"requestedURL": "https://example.org/"}}},
            ],
        },
    )
    with api(data) as post:
        result = module.handler(query("link", f"https://console.example.org/#!/incidents/view/{ID}"))
    incident, device, file, process, url = result["results"]["Object"]
    assert "private" not in str(result)
    assert post.call_args.args[0] == BASE + "/v1.2/jsonrpc/incidents"
    request = post.call_args.kwargs["json"]
    assert request["params"] == {"id": ID} and request["method"] == "getIncident"
    assert fields(incident)["name"] == "Detection" and "71/100" in fields(incident)["score"]
    assert fields(device)["alias"] == OTHER and fields(file)["sha256"] == SHA256
    assert fields(url)["url"] == "https://example.org/"
    assert file["uuid"] in {r["referenced_uuid"] for r in process["ObjectReference"]}
    assert incident["uuid"] in {r["referenced_uuid"] for r in device["ObjectReference"]}
    check(incident, START, END)
    check(process, START, START)
    check(file)
    check(device)


def test_extended_incident():
    row = dict(
        incidentId=ID,
        incidentNumber=32,
        firstSeen=START,
        lastUpdated=END,
        details={
            "nodes": [
                {"type": "ip", "details": {"ip": "192.0.2.1", "domains": ["example.org"]}},
                {"type": "user_generic", "details": {"emails": ["private"]}},
            ]
        },
    )
    with api(row):
        incident, network = module.handler(query())["results"]["Object"]
    assert fields(incident)["name"].endswith("#32")
    assert fields(network) == {"ip": "192.0.2.1", "domain": "example.org"}
    check(incident, START)


@pytest.mark.parametrize(
    "kind,value",
    [("text", "not-an-id"), ("link", "https://example.org"), ("url", "http://example.org/#!/incidents/view/" + ID)],
)
def test_bad_input(kind, value):
    with api() as post:
        assert "error" in module.handler(query(kind, value))
        post.assert_not_called()


def test_unrelated_response():
    with api(dict(incidentId=OTHER)):
        assert "error" in module.handler(query())
