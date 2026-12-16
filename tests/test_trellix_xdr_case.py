from misp_modules.modules.expansion import trellix_xdr_case as module
from tests.trellix_helpers import END, TIME, UTC, api, check, fields, query


def test_bare_case():
    row = {
        "name": "Example",
        "description": "Example case",
        "status": "Open",
        "alerts_count": 0,
        "created_at": TIME,
        "updated_at": END,
        "notes": ["private"],
    }
    with api({"id": "5", "type": "cases", "attributes": row}) as send:
        (case,) = module.handler(query("counter", "5"))["results"]["Object"]
    assert send.call_args.args[1].endswith("/xdr/v2/cases/5")
    assert fields(case)["case-number"] == "5" and fields(case)["case-name"] == "Example"
    assert "alerts_count=0" in case["comment"] and "private" not in str(case)
    check(case)


def test_explicit_bounds():
    with api({"id": 5, "attributes": {"name": "Example", "first_seen": TIME, "last_seen": END}}):
        (case,) = module.handler(query("counter", "5"))["results"]["Object"]
    check(case, UTC, END)
