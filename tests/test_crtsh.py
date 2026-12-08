import json
from unittest.mock import MagicMock, patch

import requests

from misp_modules.modules.expansion import crtsh

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
ROW = {
    "id": 71,
    "name_value": "example.org\nportal.example.org\nexample.org.evil.test",
    "serial_number": "1238e",
    "issuer_name": "CN=Example CA",
    "common_name": "example.org",
    "entry_timestamp": "2026-08-03T12:15:00",
    "not_before": "2026-08-02T00:00:00",
    "not_after": "2026-11-02T00:00:00",
}


def query(value="example.org", config=None):
    return json.dumps({"attribute": {"type": "domain", "value": value, "uuid": UUID}, "config": config})


def reply(rows, status=200):
    response = MagicMock(status_code=status)
    response.__enter__.return_value = response
    response.iter_content.return_value = [json.dumps(rows).encode()]
    return response


def test_ct_results_merge_log_entries_without_using_validity_as_observation():
    rows = [
        ROW,
        dict(ROW, entry_timestamp="2026-08-05T00:10:00+02:00"),
        dict(ROW, id=72, name_value="example.org.evil.test"),
    ]
    with patch.object(crtsh.requests, "get", return_value=reply(rows)) as get:
        result = crtsh.handler(query("EXAMPLE.ORG."))
    get.assert_called_once_with(
        crtsh.API_URL,
        params={"q": "example.org", "output": "json"},
        timeout=(5, 25),
        allow_redirects=False,
        stream=True,
    )
    (obj,) = result["results"]["Object"]
    assert obj["name"] == "x509" and obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert obj["first_seen"] == "2026-08-03T12:15:00+00:00" and obj["last_seen"] == "2026-08-04T22:10:00+00:00"
    relations = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert relations["dns_names"] == "example.org" and relations["uri"] == "https://crt.sh/?id=71"
    assert relations["validity-not-before"].startswith("2026-08-02T00:00")


def test_subdomains_are_explicit_and_min_entry_does_not_assert_latest_sighting():
    row = {
        "min_cert_id": 83,
        "name_value": "*.example.org\nstage.example.org\nstage.example.org",
        "issuer_name": "Example CA",
        "min_entry_timestamp": "2026-01-07T12:00:00Z",
    }
    with patch.object(crtsh.requests, "get", side_effect=[reply([]), reply([row])]) as get:
        result = crtsh.handler(query(config={"include_subdomains": "true", "max_results": 1}))
    assert [c.kwargs["params"]["q"] for c in get.call_args_list] == ["example.org", "%.example.org"]
    (obj,) = result["results"]["Object"]
    dns_names = [attr for attr in obj["Attribute"] if attr["object_relation"] == "dns_names"]
    assert [attr["value"] for attr in dns_names] == ["*.example.org", "stage.example.org"]
    assert all(attr["type"] == "hostname" and not attr["to_ids"] for attr in dns_names)
    assert obj["first_seen"] == "2026-01-07T12:00:00+00:00" and "last_seen" not in obj


def test_invalid_input_never_queries_provider():
    with patch.object(crtsh.requests, "get") as get:
        assert "DNS name" in crtsh.handler(query("%.example.org"))["error"]
    get.assert_not_called()


def test_empty_response_preserves_attribute_and_http_errors_are_reported():
    with patch.object(crtsh.requests, "get", return_value=reply([])):
        result = crtsh.handler(query())
    assert result["results"]["Object"] == [] and result["results"]["Attribute"][0]["uuid"] == UUID
    with patch.object(crtsh.requests, "get", return_value=reply({}, 429)):
        assert crtsh.handler(query()) == {"error": "crt.sh returned HTTP 429."}


def test_response_budget_and_network_error():
    with patch.object(crtsh, "MAX_BYTES", 2), patch.object(crtsh.requests, "get", return_value=reply([ROW])):
        assert "size limit" in crtsh.handler(query())["error"]
    with patch.object(crtsh.requests, "get", side_effect=requests.Timeout("sensitive response")):
        assert crtsh.handler(query()) == {"error": "crt.sh request failed or timed out."}
