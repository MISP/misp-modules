import pytest

from misp_modules.modules.expansion import sophos_audit as module
from tests.sophos_helpers import TIME, api, check_window, fields, query


@pytest.mark.parametrize(
    "kind,value,key", [("ip-src", "192.0.2.2", "originIpAddress"), ("email", "admin@example.org", "modifiedBy")]
)
def test_audit(kind, value, key):
    row = {
        "id": "abc",
        "occurredAt": TIME,
        "originIpAddress": "192.0.2.2",
        "modifiedBy": "admin@example.org",
        "description": "SUCCESSFUL_AUTHENTICATION",
        "itemModified": "example",
    }
    with api({"items": [row], "pages": {}}) as send:
        account, network, action = module.handler(query(kind, value))["results"]["Object"]
    assert send.call_args.args == ("GET", "https://api.central.sophos.com/audit/v1/audit-events")
    params = send.call_args.kwargs["params"]
    assert params[key] == value and params["startDate"].endswith("Z")
    assert fields(action)["action"] == "SUCCESSFUL_AUTHENTICATION"
    assert fields(account)["email"] == "admin@example.org"
    assert account["ObjectReference"][0]["referenced_uuid"] == action["uuid"]
    assert action["ObjectReference"][0]["referenced_uuid"] == network["uuid"]
    for obj in (account, network, action):
        check_window(obj)


def test_no_actor():
    with api({"items": [{"id": "abc", "occurredAt": TIME, "originIpAddress": "192.0.2.2"}], "pages": {}}):
        objects = module.handler(query("ip-dst", "192.0.2.2"))["results"]["Object"]
    assert [obj["name"] for obj in objects] == ["ip-port", "user-action"]
