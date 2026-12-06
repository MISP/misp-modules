import json
from unittest.mock import Mock, patch

from misp_modules.modules.expansion import stopforumspam

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(kind="ip-src", value="192.0.2.1"):
    return json.dumps({"attribute": {"type": kind, "uuid": UUID, "value": value, "to_ids": False}})


def response(field="ip", value="192.0.2.1", **fields):
    return Mock(status_code=200, json=Mock(return_value={"success": 1, field: {"value": value, **fields}}))


def test_ip_hit_returns_provider_dates_and_confidence():
    reply = response(appears=1, frequency=6, confidence=87.8, torexit=False, firstseen=1700000000, lastseen=1700000020)
    with patch.object(stopforumspam.requests, "get", return_value=reply) as get:
        result = stopforumspam.handler(query())["results"]
    get.assert_called_once_with(
        stopforumspam.API_URL,
        params={"ip": "192.0.2.1", "json": 1, "confidence": 1, "unix": 1},
        timeout=(5, 15),
        allow_redirects=False,
    )
    obj = result["Object"][0]
    assert obj["name"] == "annotation" and obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert obj["first_seen"] == "2023-11-14T22:13:20+00:00" and obj["last_seen"] == "2023-11-14T22:13:40+00:00"
    assert not result["Attribute"][0]["to_ids"]


def test_email_last_only_and_no_hit():
    address = "example@example.org"
    with patch.object(stopforumspam.requests, "get") as get:
        get.return_value = response("email", address, appears=1, frequency=1, lastseen=1700000020)
        obj = stopforumspam.handler(query("email-src", address))["results"]["Object"][0]
        assert "first_seen" not in obj and obj["last_seen"] == "2023-11-14T22:13:40+00:00"
        get.return_value = response("email", address, appears=0, frequency=0)
        obj = stopforumspam.handler(query("email-dst", address))["results"]["Object"][0]
        assert "first_seen" not in obj and "last_seen" not in obj
        assert '"appears": false' in next(a["value"] for a in obj["Attribute"] if a["object_relation"] == "text")


def test_blocklist_date_is_not_treated_as_an_observation():
    reply = response(appears=1, frequency=255, lastseen=1700000020)
    with patch.object(stopforumspam.requests, "get", return_value=reply):
        obj = stopforumspam.handler(query())["results"]["Object"][0]
    assert "first_seen" not in obj and "last_seen" not in obj
    assert '"blacklisted": true' in next(a["value"] for a in obj["Attribute"] if a["object_relation"] == "text")


def test_checks_target_and_reports_http_failure():
    with patch.object(stopforumspam.requests, "get") as get:
        assert "error" in stopforumspam.handler(query("email", "a b@example.org"))
        get.assert_not_called()
        get.return_value = response(value="192.0.2.2", appears=0)
        assert "different observable" in stopforumspam.handler(query())["error"]
        get.return_value = Mock(status_code=429)
        assert "HTTP 429" in stopforumspam.handler(query())["error"]
