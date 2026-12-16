from misp_modules.modules.expansion import google_chronicle_investigation as module
from tests.chronicle_helpers import ALPHA, END, PARENT, START, api, check, fields, query


def test_investigation():
    row = {
        "name": PARENT + "/investigations/123",
        "verdict": "UNKNOWN",
        "confidenceScore": 0,
        "publishTime": END,
        "findings": [{"eventTime": START, "narrative": "private"}],
    }
    with api(row) as get:
        report, finding = module.handler(query())["results"]["Object"]
    assert get.call_args.args == (ALPHA + "/investigations/123",)
    assert "confidenceScore: 0" in fields(report)["summary"]
    assert "private" not in str(finding) and finding["ObjectReference"][0]["referenced_uuid"] == report["uuid"]
    check(report)
    check(finding, START)
