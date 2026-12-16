from misp_modules.modules.expansion import trend_vision_one_workbench as module
from tests.trend_vision_one_helpers import BASE, END, ID, SHA1, START, api, check, fields, query

ALERT = "WB-9002-20220906-00025"


def test_alert():
    host = {"entityType": "host", "entityValue": {"guid": ID, "name": "pc", "ips": ["192.0.2.1"]}}
    row = {
        "id": ALERT,
        "model": "Example",
        "score": 0,
        "severity": "low",
        "investigationStatus": "New",
        "impactScope": {"entities": [host, {"entityType": "account", "entityValue": "private"}]},
        "matchedRules": [{"matchedFilters": [{"matchedDateTime": START, "matchedEvents": [{"matchedDateTime": END}]}]}],
        "indicators": [
            {"type": "file_sha1", "value": SHA1, "lastSeenDateTimes": [START, END]},
            {"type": "ip", "value": "192.0.2.1"},
            {"type": "command_line", "value": "private"},
        ],
    }
    with api(row) as get:
        result = module.handler(query("text", ALERT))
    assert get.call_args.args == (BASE + "/v3.0/workbench/alerts/" + ALERT,)
    assert "private" not in str(result)
    incident, device, file, ip = result["results"]["Object"]
    assert fields(incident)["score"].endswith("0") and fields(device)["alias"] == ID
    assert fields(file) == {"sha1": SHA1} and fields(ip) == {"ip-src": "192.0.2.1"}
    assert file["ObjectReference"][0]["referenced_uuid"] == incident["uuid"]
    check(incident, START, END)
    check(device)
    check(file, last=END)
    check(ip)


def test_alert_updates_are_not_observations():
    row = {
        "id": ALERT,
        "createdDateTime": START,
        "updatedDateTime": END,
        "indicators": [{"type": "url", "value": "https://example.org/", "firstSeenDateTimes": [END, START]}],
    }
    with api(row):
        incident, url = module.handler(query("text", ALERT))["results"]["Object"]
    check(incident)
    check(url, START)


def test_reject_other_id_or_path():
    with api({"id": "unrelated"}) as get:
        assert "error" in module.handler(query("text", "../other"))
        assert "error" in module.handler(query("text", ALERT))
        get.assert_called_once()
