from misp_modules.modules.expansion import sophos_alert as module
from tests.sophos_helpers import REGION, SOURCE, TIME, api, check_window, fields, query


def test_alert():
    row = {
        "id": SOURCE,
        "raisedAt": TIME,
        "description": "Alert",
        "severity": "high",
        "product": "endpoint",
        "managedAgent": {"name": "pc", "type": "computer", "id": "device-1"},
        "person": {"id": "user-1", "name": "Alex"},
    }
    with api(row) as send:
        account, report = module.handler(query())["results"]["Object"]
    assert send.call_args.args == ("GET", REGION + "/common/v1/alerts/" + SOURCE)
    assert fields(report)["hostname"] == "pc" and "high" in report["comment"]
    assert account["name"] == "user-account" and fields(account)["user-id"] == "user-1"
    assert {ref["referenced_uuid"] for ref in report["ObjectReference"]} == {account["uuid"], SOURCE}
    check_window(account)
    check_window(report)


def test_alert_without_person_or_time():
    with api({"id": SOURCE, "managedAgent": {"name": "mail", "type": "mailbox"}}):
        (obj,) = module.handler(query())["results"]["Object"]
    assert "hostname" not in fields(obj)
    check_window(obj, None, None)
    with api({"id": "different"}):
        assert "error" in module.handler(query())
