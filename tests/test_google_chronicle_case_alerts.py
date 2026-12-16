from misp_modules.modules.expansion import google_chronicle_case_alerts as module
from tests.chronicle_helpers import BASE, PARENT, api, check, fields, query


def test_alerts():
    data = {
        "name": PARENT + "/cases/123/caseAlerts/abc",
        "displayName": "Alert",
        "eventCount": 3,
        "startTime": "1735689600000",
        "additionalProperties": "private",
    }
    with api({"nextPageToken": "a"}, {"caseAlerts": [data]}, data) as get:
        (alert,) = module.handler(query())["results"]["Object"]
        assert get.call_args.args == (BASE + "/cases/123/caseAlerts",)
        assert get.call_args.kwargs["params"]["pageToken"] == "a"
        assert "results" in module.handler(query("text", "123/abc"))
        assert get.call_args.args == (BASE + "/cases/123/caseAlerts/abc",)
    assert fields(alert)["name"] == "Alert" and "private" not in str(alert)
    check(alert)


def test_cross_case():
    with api({"caseAlerts": [{"name": PARENT + "/cases/456/caseAlerts/abc"}]}):
        assert "error" in module.handler(query())
