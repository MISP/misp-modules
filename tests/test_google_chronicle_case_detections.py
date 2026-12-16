from misp_modules.modules.expansion import google_chronicle_case_detections as module
from tests.chronicle_helpers import ALPHA, END, PARENT, START, api, check, fields, query


def test_detection():
    collection = {
        "detection": [{"ruleName": "Example", "ruleId": "abc", "severity": "HIGH", "variables": {"other": "private"}}],
        "detectionTime": START,
        "createdTime": END,
    }
    row = {"name": PARENT + "/cases/123/detections/id", "collection": collection}
    with api({"caseDetections": [row]}) as get:
        (incident,) = module.handler(query())["results"]["Object"]
    assert get.call_args.args == (ALPHA + "/cases/123/detections",)
    assert fields(incident)["name"] == "Example" and "private" not in str(incident)
    check(incident, START, START)


def test_wrong_case():
    with api({"caseDetections": [{"name": PARENT + "/cases/111/detections/id"}]}):
        assert "error" in module.handler(query())
