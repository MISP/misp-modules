from misp_modules.modules.expansion import crowdstrike_alert as module
from tests.crowdstrike_helpers import SOURCE, UTC, api, check_window, fields, query

ALERT = "example:ind:abc:123"


def test_alert_and_device_times():
    row = {
        "composite_id": ALERT,
        "id": "123",
        "agent_id": "abc",
        "display_name": "Example alert",
        "description": "Description",
        "timestamp": UTC,
        "updated_timestamp": "2024-02-01T04:05:06Z",
        "filename": "example.exe",
        "filepath": "C:/example.exe",
        "cmdline": "example.exe --version",
        "parent_details": {"cmdline": "parent.exe"},
        "sha256": "a" * 64,
        "device": {
            "hostname": "test.example.org",
            "local_ip": "192.0.2.1",
            "first_seen": "2023-12-01T01:00:00+01:00",
            "last_seen": "2024-01-03T00:00:00Z",
            "os_version": "Windows",
        },
    }
    with api(row) as send:
        alert, detection, device = module.handler(query(ALERT))["results"]["Object"]
    request = send.call_args.kwargs
    assert request["url"].endswith("/alerts/entities/alerts/v2")
    assert request["method"].upper() == "POST"
    assert request["json"] == {"composite_ids": [ALERT]}
    assert alert["name"] == "edr-report" and fields(alert)["id"] == ALERT
    assert fields(alert)["comment"] == "Example alert\nDescription"
    assert fields(alert)["endpoint-id"] == "abc"
    assert {ref["referenced_uuid"] for ref in alert["ObjectReference"]} == {SOURCE, detection["uuid"], device["uuid"]}
    assert detection["name"] == "crowdstrike-report"
    assert fields(detection) == {
        "file-hash": "a" * 64,
        "filename": "example.exe",
        "fullpath": "C:/example.exe",
        "command": "example.exe --version",
        "parent-command": "parent.exe",
    }
    assert device["name"] == "device"
    assert fields(device) == {"name": "test.example.org", "ip-address": "192.0.2.1", "OS": "Windows"}
    check_window(alert, UTC, UTC)
    check_window(detection, UTC, UTC)
    check_window(device, "2023-12-01T00:00:00+00:00", "2024-01-03T00:00:00+00:00")


def test_no_detection_or_device():
    with api({"composite_id": ALERT, "sha256": "0" * 64, "created_timestamp": UTC, "device": {}}):
        (alert,) = module.handler(query(ALERT))["results"]["Object"]
    check_window(alert)


def test_partial_window_and_invalid_optional_data():
    row = {
        "composite_id": ALERT,
        "timestamp": "2024-02-01T00:00:00Z",
        "first_seen": UTC,
        "sha256": "invalid",
        "device": {"device_id": "a", "local_ip": "invalid", "last_seen": UTC},
    }
    with api(row):
        alert, device = module.handler(query(ALERT))["results"]["Object"]
    assert fields(device) == {"name": "a"}
    check_window(alert, UTC, None)
    check_window(device, None, UTC)


def test_mismatched_response():
    with api({"composite_id": "other"}):
        assert "did not match" in module.handler(query(ALERT))["error"]
