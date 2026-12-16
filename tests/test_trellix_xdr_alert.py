from misp_modules.modules.expansion import trellix_xdr_alert as module
from tests.trellix_helpers import END, ID, TIME, UTC, api, check, fields, query


def test_alert():
    row = {
        "name": "Demo",
        "risk": "Medium",
        "status": {"value": "NEW", "note": "private"},
        "attacks": ["TA0004/T1078"],
        "time": TIME,
        "createdAt": END,
    }
    with api({"data": {"id": ID, "attributes": row}}) as send:
        (alert,) = module.handler(query())["results"]["Object"]
    assert send.call_args.args[1].endswith("/xdr/v2/alerts/" + ID)
    assert fields(alert)["id"] == ID and "T1078" in fields(alert)["comment"]
    assert "NEW" in fields(alert)["comment"] and "private" not in str(alert)
    check(alert, UTC, UTC)


def test_missing_time():
    with api({"data": {"id": ID, "attributes": {"name": "Demo", "createdAt": TIME}}}):
        (alert,) = module.handler(query())["results"]["Object"]
    check(alert)
