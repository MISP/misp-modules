import base64
import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.expansion import metadefender

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
SHA = "a" * 64
REPORT = {
    "data_id": "some-id",
    "file_info": {"display_name": "sample.txt", "sha256": SHA},
    "scan_results": {
        "start_time": "2026-03-04T10:00:00Z",
        "scan_all_result_a": "No Threat Detected",
        "total_detected_avs": 0,
    },
}


def query(kind, value, config=None, **extra):
    return json.dumps(
        {
            "attribute": {"type": kind, "value": value, "uuid": UUID, **extra},
            "config": {"apikey": "sample-key", **(config or {})},
        }
    )


def run(kind, value, data, status=200, **extra):
    reply = Mock(status_code=status)
    reply.json.return_value = data
    with patch.object(metadefender.requests, "request", return_value=reply) as send:
        result = metadefender.handler(query(kind, value, **extra))
    return result, send


def test_hash_report_and_provider_scan_timestamp_are_preserved():
    result, send = run("sha256", SHA.upper(), REPORT)
    send.assert_called_once_with(
        "GET",
        f"{metadefender.CLOUD}/hash/{SHA}",
        headers={"apikey": "sample-key", "Accept": "application/json"},
        timeout=(5, 25),
        allow_redirects=False,
    )
    report, file = result["results"]["Object"]
    assert report["name"] == "sandbox-report" and file["name"] == "file"
    assert report["first_seen"] == report["last_seen"] == "2026-03-04T10:00:00+00:00"
    assert report["ObjectReference"][0]["referenced_uuid"] == UUID
    raw = json.loads(next(a["value"] for a in report["Attribute"] if a["object_relation"] == "raw-report"))
    assert raw["scan_results"]["total_detected_avs"] == 0


def test_core_uses_only_the_server_endpoint(monkeypatch):
    monkeypatch.setenv("MISP_METADEFENDER_CORE_URL", "https://core.example.org/api/")
    result, send = run("text", "some-id", REPORT, config={"backend": "core", "url": "https://elsewhere.test/"})
    assert send.call_args.args == ("GET", "https://core.example.org/api/file/some-id")
    obj = result["results"]["Object"][0]
    assert any(a["object_relation"] == "on-premise-sandbox" for a in obj["Attribute"])


def test_cloud_v4_ip_reputation_retains_provider_sources():
    lookups = {
        "start_time": "2019-03-11T09:30:37.094Z",
        "detected_by": 1,
        "sources": [
            {
                "provider": "example.org",
                "assessment": "Example documented verdict",
                "detect_time": "2019-03-08T09:33:58.303966Z",
                "update_time": "2019-03-08T09:33:58.560775",
                "status": 3,
            }
        ],
    }
    result, send = run("ip-dst", "192.0.2.1", {"address": "192.0.2.1", "lookup_results": lookups})
    assert send.call_args.args[1] == f"{metadefender.CLOUD}/ip/192.0.2.1"
    (obj,) = result["results"]["Object"]
    assert obj["name"] == "annotation"
    assert obj["ObjectReference"][0]["referenced_uuid"] == UUID
    attributes = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert json.loads(attributes["text"]) == lookups


def test_cloud_v4_url_reputation_encodes_the_url():
    data = {"lookup_results": {"detected_by": 0, "sources": []}}
    result, send = run("url", "https://example.org/a?b=c", data)
    assert send.call_args.args[1] == f"{metadefender.CLOUD}/url/https%3A%2F%2Fexample.org%2Fa%3Fb%3Dc"
    (obj,) = result["results"]["Object"]
    assert obj["name"] == "annotation" and "first_seen" not in obj


@pytest.mark.parametrize("data", [{}, {"lookup_results": []}])
def test_cloud_reputation_rejects_missing_or_malformed_lookup_results(data):
    result, _ = run("ip-dst", "192.0.2.1", data)
    assert result["error"] == "MetaDefender returned an invalid reputation report."


def test_attachment_submission_is_explicit_and_returns_only_a_receipt():
    encoded = base64.b64encode(b"benign example").decode()
    with patch.object(metadefender.requests, "request") as send:
        assert "submit=true" in metadefender.handler(query("attachment", "file.txt", data=encoded))["error"]
    send.assert_not_called()
    reply = Mock(status_code=200)
    reply.json.return_value = {"data_id": "example-receipt"}
    with patch.object(metadefender.requests, "request", return_value=reply) as send:
        result = metadefender.handler(query("attachment", "file.txt", config={"submit": "true"}, data=encoded))
    assert send.call_args.args == ("POST", f"{metadefender.CLOUD}/file")
    assert send.call_count == 1 and send.call_args.kwargs["data"] == b"benign example"
    assert send.call_args.kwargs["headers"]["samplesharing"] == "0"
    assert result["results"]["Object"][0]["comment"] == "MetaDefender submission receipt"
    assert result["results"]["Attribute"][0]["data"] == encoded


def test_mismatched_hash_and_no_match():
    result, _ = run("sha256", "b" * 64, REPORT)
    assert "different file hash" in result["error"]
    result, _ = run("sha256", SHA, {SHA.upper(): "Not Found"})
    assert result["results"]["Object"] == []


def test_errors_and_invalid_inputs_do_not_leak_secrets():
    result, send = run("text", "../../apikey", {})
    assert "data ID" in result["error"]
    send.assert_not_called()
    assert run("sha256", SHA, {"error": "sample-key"}, status=401)[0]["error"] == "MetaDefender returned HTTP 401."
    with patch.object(metadefender.requests, "request", side_effect=requests.Timeout("sample-key")):
        assert "sample-key" not in metadefender.handler(query("sha256", SHA))["error"]
