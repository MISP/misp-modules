from misp_modules.modules.expansion import google_chronicle_case as module
from tests.chronicle_helpers import BASE, PARENT, START, api, check, fields, query


def test_case():
    row = {
        "name": PARENT + "/cases/123",
        "displayName": "Example",
        "createTime": START,
        "priority": "HIGH",
        "score": 0,
        "alertCount": 2,
        "assignee": "private",
    }
    with api(row) as get:
        (case,) = module.handler(query())["results"]["Object"]
    assert get.call_args.args == (BASE + "/cases/123",)
    assert fields(case)["score"].endswith("0") and "private" not in str(case)
    assert "alertCount: 2" in fields(case)["description"]
    check(case)


def test_other_case():
    with api({"name": PARENT + "/cases/999"}):
        assert "error" in module.handler(query())
