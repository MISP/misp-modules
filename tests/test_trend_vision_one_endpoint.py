import pytest

from misp_modules.modules.expansion import trend_vision_one_endpoint as module
from tests.trend_vision_one_helpers import BASE, END, ID, START, api, check, fields, query

ROW = {
    "agentGuid": ID.upper(),
    "endpointName": {"value": "Workstation", "updatedDateTime": END},
    "ip": {"value": ["192.0.2.1", "2001:db8::1"]},
    "macAddress": {"value": ["00:11:22:33:44:55", "00:11:22:33:44:66"]},
    "loginAccount": {"value": ["private"]},
    "osDescription": "Linux",
}


@pytest.mark.parametrize(
    "kind,value,field",
    [
        ("uuid", ID, "agentGuid"),
        ("hostname", "workstation", "endpointName"),
        ("ip-src", "192.0.2.1", "ip"),
        ("ip-dst", "2001:db8::1", "ip"),
    ],
)
def test_inventory(kind, value, field):
    with api({"items": [ROW]}) as get:
        (device,) = module.handler(query(kind, value))["results"]["Object"]
    assert get.call_args.args == (BASE + "/v3.0/eiqs/endpoints",)
    assert get.call_args.kwargs["headers"]["TMV1-Query"] == f"{field} eq '{value}'"
    assert fields(device)["name"] == "Workstation" and "private" not in str(device)
    assert fields(device)["OS"] == "Linux" and "44:66" in fields(device)["description"]
    assert fields(device)["ip-address"] == "2001:db8::1"
    check(device)


def test_exact_name_and_explicit_dates():
    rows = [dict(ROW, endpointName="workstation2"), dict(ROW, firstSeen=START, lastSeen=END)]
    with api({"items": rows}):
        (obj,) = module.handler(query("hostname", "Workstation"))["results"]["Object"]
    check(obj, START, END)


def test_invalid_filter():
    with api() as get:
        assert "error" in module.handler(query("hostname", "host'*"))
        get.assert_not_called()


INVENTORY_PATH = "/public/eiqs/v3/query/endpoints"


@pytest.mark.parametrize("origin", ["", BASE])
def test_inventory_continuation(origin):
    first = {"items": [dict(ROW, firstSeen=START)], "nextLink": origin + INVENTORY_PATH + "?skipToken=one"}
    second = {"items": [], "nextLink": "?skipToken=two"}
    with api(first, second, {"items": [dict(ROW, firstSeen=END)]}) as get:
        a, b = module.handler(query("hostname", "workstation"))["results"]["Object"]
    check(a, first=START)
    check(b, first=END)
    assert [call.args[0] for call in get.call_args_list] == [
        BASE + "/v3.0/eiqs/endpoints",
        BASE + INVENTORY_PATH + "?skipToken=one",
        BASE + INVENTORY_PATH + "?skipToken=two",
    ]
    for call in get.call_args_list:
        assert call.kwargs["headers"]["TMV1-Query"] == "endpointName eq 'workstation'"


@pytest.mark.parametrize(
    "link",
    [
        "https://example.org" + INVENTORY_PATH + "?skipToken=one",
        INVENTORY_PATH + "/other?skipToken=one",
        INVENTORY_PATH + "?skipToken=one#fragment",
    ],
)
def test_inventory_rejects_unexpected_continuations(link):
    with api({"items": [ROW], "nextLink": link}) as get:
        assert "error" in module.handler(query("uuid", ID))
        get.assert_called_once()


def test_repeated_inventory_continuation():
    page = {"items": [ROW], "nextLink": INVENTORY_PATH + "?skipToken=one"}
    with api(page, page) as get:
        assert "error" in module.handler(query("uuid", ID))
        assert get.call_count == 2
