from misp_modules.modules.expansion import ksc_incident as module
from tests.ksc_helpers import TIME, check, fields, group, query, typed


def test_incident():
    row = {
        "KLINCDT_ID": 42,
        "KLINCDT_TYPE_DISPLAY_NAME": "Example",
        "KLINCDT_SEVERITY": 3,
        "KLINCDT_IS_HANDLED": False,
        "KLHST_WKS_DN": "Endpoint",
        "KLINCDT_ADDED": typed("datetime", TIME),
        "KLINCDT_BODY": "private",
    }
    with group(row) as post:
        device, incident = module.handler(query("counter", "42"))["results"]["Object"]
    call = post.call_args_list[1]
    assert call.args[0].endswith("HostGroup.FindIncidents") and call.kwargs["json"]["strFilter"] == "(KLINCDT_ID=42)"
    assert "KLINCDT_BODY" not in call.kwargs["json"]["pFieldsToReturn"]
    assert fields(incident)["investigation_status"] == "Unhandled" and fields(incident)["criticality"] == "Critical"
    assert incident["ObjectReference"][0]["referenced_uuid"] == device["uuid"]
    assert "private" not in str(incident)
    check(incident)
    check(device)


def test_wrong_incident():
    with group({"KLINCDT_ID": 5}):
        assert module.handler(query("counter", "6"))["results"]["Object"][0]["name"] == "annotation"
