import json
from unittest.mock import patch

import pytest

from misp_modules.modules.import_mod import sophos_siem_import as module
from tests.sophos_helpers import CONFIG, REGION, TIME, api, check_window, fields


def query(**options):
    return json.dumps({"config": {**CONFIG, **options}})


def test_alert_defaults_and_cursor():
    row = {"id": "alert1", "description": "Example", "created_at": TIME, "severity": "HIGH", "threat": "Example"}
    with api(
        {"items": [row], "has_more": True, "next_cursor": "page2"},
        {"items": [row, {"id": "alert2"}], "has_more": False},
    ) as send:
        signature, report, second = module.handler(query())["results"]["Object"]
    first, last = send.call_args_list[-2:]
    assert first.args == ("GET", REGION + "/siem/v1/alerts")
    assert "from_date" in first.kwargs["params"]
    assert last.kwargs["params"] == {"cursor": "page2", "limit": 200}
    assert fields(signature)["signature"] == "Example"
    assert report["ObjectReference"][0]["referenced_uuid"] == signature["uuid"]
    check_window(signature)
    check_window(report)
    check_window(second, None, None)


def test_events():
    row = {
        "id": "1",
        "when": TIME,
        "created_at": "2026-02-01T04:05:07Z",
        "appSha256": "a" * 64,
        "ips_threat_data": {"remoteIp": "192.0.2.1"},
    }
    with api({"items": [row], "has_more": False}) as send:
        file_obj, network, report = module.handler(query(stream="events", minutes="1440"))["results"]["Object"]
    assert send.call_args.args == ("GET", REGION + "/siem/v1/events")
    assert send.call_args.kwargs["params"] == {"limit": 200}
    assert fields(file_obj)["sha256"] == "a" * 64 and fields(network)["ip"] == "192.0.2.1"
    for obj in (file_obj, network, report):
        check_window(obj)


@pytest.mark.parametrize("options", [{"stream": "bad"}, {"minutes": "0"}, {"minutes": 0}, {"minutes": 1441}])
def test_bad_options(options):
    with patch.object(module.sophos.requests, "request") as send:
        assert "error" in module.handler(query(**options))
        send.assert_not_called()


def test_page_limit_and_missing_cursor():
    with api(*[{"items": [], "has_more": True, "next_cursor": "next"}] * 3):
        assert "shorter" in module.handler(query())["error"]
    with api({"items": [{"id": "one"}], "has_more": True}):
        assert "error" in module.handler(query())
