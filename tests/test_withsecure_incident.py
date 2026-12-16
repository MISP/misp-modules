import pytest

from misp_modules.modules.expansion import withsecure_incident as module
from tests.withsecure_helpers import END, INCIDENT, ORG, START, api, check, fields, query

ROW = {
    "organizationId": ORG,
    "incidentId": INCIDENT,
    "incidentPublicId": "3599-4F9929A4",
    "name": "Example",
    "createdTimestamp": "2024-01-01T00:00:00Z",
    "updatedTimestamp": END,
    "status": "closed",
    "severity": "medium",
    "riskScore": 0,
    "resolution": "incident",
    "categories": ["MALWARE", "PERSISTENCE"],
    "sources": ["endpoint"],
    "description": "private",
}


@pytest.mark.parametrize("kind", ["uuid", "text"])
def test_incident(kind):
    with api({"items": [ROW]}) as http:
        (obj,) = module.handler(query(kind, INCIDENT))["results"]["Object"]
    call = http.call_args
    assert call.args[1] == "GET" and call.args[2].endswith("/incidents/v1/incidents")
    assert call.kwargs["params"] == {"incidentId": INCIDENT, "organizationId": ORG}
    assert obj["name"] == "incident" and ROW["incidentPublicId"] in obj["comment"]
    assert fields(obj)["score"] == "WithSecure risk score: 0"
    assert fields(obj)["investigation_status"] == "closed"
    assert fields(obj)["criticality"] == "medium"
    assert [a["value"] for a in obj["Attribute"] if a["object_relation"] == "incident_type"] == ROW["categories"]
    assert "private" not in str(obj)
    check(obj, START)


def test_wrong_incident_or_organization():
    with api({"items": [dict(ROW, incidentId=ORG), dict(ROW, organizationId=INCIDENT)]}):
        (obj,) = module.handler(query("text", INCIDENT))["results"]["Object"]
    assert obj["name"] == "annotation"


def test_invalid_time_and_optional_fields():
    with api({"items": [{"incidentId": INCIDENT, "organizationId": ORG, "createdTimestamp": "bad"}]}):
        (obj,) = module.handler(query("text", INCIDENT))["results"]["Object"]
    assert fields(obj) == {"name": INCIDENT}
    check(obj)


def test_public_id_is_not_a_uuid():
    with api() as http:
        assert "error" in module.handler(query("text", ROW["incidentPublicId"]))
        http.assert_not_called()
