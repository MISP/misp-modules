from misp_modules.modules.expansion import google_chronicle_entity as module
from tests.chronicle_helpers import BASE, END, PARENT, SHA, START, api, check, fields, query


def test_snapshot():
    row = {
        "metadata": {"entityType": "ASSET", "creationTimestamp": END},
        "entity": {
            "hostname": "pc",
            "ip": ["192.0.2.1"],
            "file": {"sha256": SHA, "firstSeenTime": START},
            "user": {"userid": "alice", "phoneNumbers": ["private"]},
        },
        "metric": {"firstSeen": START, "lastSeen": END, "totalEvents": "3"},
    }
    with api({"entities": [row]}) as get:
        device, ip, file, user = module.handler(query("hostname", "PC"))["results"]["Object"]
    assert get.call_args.args == (BASE + ":summarizeEntity",)
    params = get.call_args.kwargs["params"]
    assert params["fieldAndValue.valueType"] == "HOSTNAME" and params["fieldAndValue.value"] == "pc"
    assert params["timeRange.startTime"] < params["timeRange.endTime"]
    assert fields(device)["name"] == "pc" and fields(ip)["ip"] == "192.0.2.1"
    assert fields(user)["username"] == "alice" and "private" not in str(user)
    assert fields(file)["sha256"] == SHA
    check(device, START, END)
    check(file, START)


def test_by_id():
    with api(
        {"name": PARENT + "/entities/123", "entity": {"domain": {"name": "example.org", "lastSeenTime": END}}}
    ) as get:
        (domain,) = module.handler(query())["results"]["Object"]
    assert get.call_args.args == (BASE + "/entities/123",)
    check(domain, last=END)


def test_invalid_or_mismatched_id():
    with api({"name": "other"}) as get:
        assert "error" in module.handler(query("text", "../other"))
        get.assert_not_called()
        assert "error" in module.handler(query())


def test_asset_ip_dates_and_duplicates():
    row = {
        "entity": {
            "ip": ["192.0.2.1", "192.0.2.2"],
            "asset": {"ip": ["192.0.2.2", "192.0.2.3"], "firstSeenTime": START},
        }
    }
    with api({"entities": [row]}) as get:
        direct, shared, asset = module.handler(query("ip-src", "192.0.2.2"))["results"]["Object"]
    get.assert_called_once()
    check(direct)
    check(shared, START)
    check(asset, START)
