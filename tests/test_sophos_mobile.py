from misp_modules.modules.expansion import sophos_mobile as module
from tests.sophos_helpers import REGION, SOURCE, TIME, api, check_window, fields, query


def test_mobile_detection():
    device = {
        "id": SOURCE,
        "name": "phone",
        "createdAt": "2026-01-01T00:00:00Z",
        "lastSeenAt": TIME,
        "os": {"name": "Android"},
    }
    scans = {
        "pages": {"total": 2},
        "items": [{"threatName": "Example", "detectedAt": TIME, "identifier": "org.example"}],
    }
    with api(device, scans) as send:
        signature, obj = module.handler(query())["results"]["Object"]
    assert send.call_args.args == ("GET", REGION + "/mobile/v1/devices/" + SOURCE + "/scan-results")
    assert fields(obj)["OS"] == "Android" and "first page" in obj["comment"]
    assert obj["ObjectReference"][0]["referenced_uuid"] == signature["uuid"]
    assert fields(signature)["signature"] == "Example"
    check_window(signature)
    check_window(obj, first="2026-01-01T00:00:00+00:00")


def test_no_scan_results():
    with api({"id": SOURCE}, {"items": [], "pages": {}}):
        (obj,) = module.handler(query())["results"]["Object"]
    assert obj["name"] == "device" and fields(obj)["alias"] == SOURCE
    check_window(obj, None, None)
