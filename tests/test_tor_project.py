import json
from unittest.mock import MagicMock, patch

import requests

from misp_modules.modules.expansion import tor_project

FINGERPRINT = "A" * 40
OTHER_FINGERPRINT = "B" * 40
UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
FEED = f"""ExitNode {FINGERPRINT}
Published 2026-10-24 01:00:00
LastStatus 2026-10-24 02:00:00
ExitAddress 192.0.2.1 2026-10-24 04:00:00
ExitAddress 192.0.2.2 2026-10-24 06:00:00
ExitAddress 192.0.2.1 2026-10-24 03:00:00
ExitAddress 192.0.2.1 invalid
ExitNode {OTHER_FINGERPRINT}
ExitAddress 192.0.2.1 2026-10-24 05:00:00
""".encode("ascii")


def query(value="192.0.2.1"):
    return json.dumps({"attribute": {"type": "ip-src", "value": value, "uuid": UUID, "to_ids": True}})


def run(content=FEED, status=200, value="192.0.2.1"):
    response = MagicMock(status_code=status)
    response.__enter__.return_value = response
    response.iter_content.return_value = [content]
    with patch.object(tor_project.requests, "get", return_value=response) as get:
        result = tor_project.handler(query(value))
    return result, get


def test_outputs_each_relay_with_only_its_matching_observation_window():
    result, get = run()
    get.assert_called_once_with(tor_project.FEED_URL, timeout=(5, 15), allow_redirects=False, stream=True)
    first, second = result["results"]["Object"]
    assert first["name"] == second["name"] == "tor-node"
    assert first["first_seen"] == "2026-10-24T03:00:00+00:00"
    assert first["last_seen"] == "2026-10-24T04:00:00+00:00"
    assert second["first_seen"] == second["last_seen"] == "2026-10-24T05:00:00+00:00"
    for obj, fingerprint in ((first, FINGERPRINT), (second, OTHER_FINGERPRINT)):
        values = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
        assert values["address"] == "192.0.2.1"
        assert values["fingerprint"] == fingerprint
        assert obj["ObjectReference"][0]["referenced_uuid"] == UUID
        assert all(not a["to_ids"] for a in obj["Attribute"])
    assert values.get("published") is None
    assert result["results"]["Attribute"][0]["to_ids"] is True


def test_feed_miss_preserves_original_attribute():
    result, _ = run(value="192.0.2.42")
    assert result["results"]["Object"] == []
    assert result["results"]["Attribute"][0]["uuid"] == UUID


def test_bad_input_never_fetches_feed():
    result, get = run(value="example.com")
    assert "error" in result
    get.assert_not_called()


def test_invalid_and_oversize_feeds_are_reported():
    assert "invalid" in run(content=b"html page")[0]["error"]
    with patch.object(tor_project, "MAX_BYTES", 10):
        assert "size limit" in run()[0]["error"]


def test_network_and_http_errors():
    assert run(status=302)[0] == {"error": "Tor Project feed returned HTTP 302."}
    with patch.object(tor_project.requests, "get", side_effect=requests.Timeout("secret details")):
        assert tor_project.handler(query()) == {"error": "Tor Project exit-address feed request failed."}
