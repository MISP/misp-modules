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
    with api(row, {"name": row["name"], "revisionId": "v_1234567890_123456789"}) as get:
        (report,) = module.handler(query())["results"]["Object"]
    assert all(c.args == (BASE + "/rules/123",) for c in get.call_args_list)
    assert [c.kwargs["params"]["view"] for c in get.call_args_list] == ["BASIC", "REVISION_METADATA_ONLY"]
    assert "v_1234567890_123456789" in fields(report)["summary"]
    assert "private" not in str(report) and "High" in fields(report)["summary"]
    check(report)


def test_curated():
    with api({"name": PARENT + "/curatedrules/id", "precision": "HIGH"}) as get:
        (report,) = module.handler(query("text", "curatedRules/id"))["results"]["Object"]
    assert get.call_args.args == (ALPHA + "/curatedRules/id",)
    assert fields(report)["case-number"] == "id"


def test_revision_already_present():
    with api({"name": PARENT + "/rules/123", "revisionId": "v_1234567890_123456789"}) as get:
        assert "results" in module.handler(query())
    get.assert_called_once()
