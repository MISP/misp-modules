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
