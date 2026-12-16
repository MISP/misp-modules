from misp_modules.modules.expansion import trellix_edr_investigation as module
from tests.trellix_helpers import END, ID, TIME, api, check, fields, query


def test_investigation():
    row = {
        "name": "Test",
        "summary": "Case summary",
        "priority": "High",
        "status": "In progress",
        "created": TIME,
        "lastModified": END,
        "owner": "private",
    }
    with api({"data": {"id": ID, "attributes": row}}) as send:
        (case,) = module.handler(query())["results"]["Object"]
    assert send.call_args.args[1].endswith("/edr/v2/investigations/" + ID)
    assert fields(case)["case-number"] == ID and fields(case)["additional-comments"] == "Case summary"
    assert "High" in case["comment"] and "private" not in str(case)
    check(case)


def test_unexpected_id():
    with api({"data": {"id": "other", "attributes": {"name": "Test"}}}):
        assert "error" in module.handler(query())
