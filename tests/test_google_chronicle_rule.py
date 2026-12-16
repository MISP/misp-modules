from misp_modules.modules.expansion import google_chronicle_rule as module
from tests.chronicle_helpers import ALPHA, BASE, PARENT, START, api, check, fields, query


def test_rule():
    row = {
        "name": PARENT + "/rules/123",
        "displayName": "Test",
        "text": "private",
        "revisionCreateTime": START,
        "severity": {"displayName": "High"},
    }
    with api(row) as get:
        (report,) = module.handler(query())["results"]["Object"]
    assert get.call_args.args == (BASE + "/rules/123",) and get.call_args.kwargs["params"]["view"] == "BASIC"
    assert "private" not in str(report) and "High" in fields(report)["summary"]
    check(report)


def test_curated():
    with api({"name": PARENT + "/curatedrules/id", "precision": "HIGH"}) as get:
        (report,) = module.handler(query("text", "curatedRules/id"))["results"]["Object"]
    assert get.call_args.args == (ALPHA + "/curatedRules/id",)
    assert fields(report)["case-number"] == "id"
