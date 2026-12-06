import base64
import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.expansion import ipqs_fraud_and_risk_scoring as ipqs


def _query(type_, value):
    return json.dumps({
        "module": "ipqs_fraud_and_risk_scoring",
        "attribute": {"type": type_, "value": value, "uuid": "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"},
        "config": {"apikey": "key", "base_url": "https://ipqualityscore.com/api/json"},
    })


@pytest.mark.parametrize(
    "type_, value",
    [("ip-src", "8.8.8.8"), ("url", "https://example.com"), ("email", "a@example.com"), ("github-username", "a")],
)
def test_ipqs_reports_the_message_of_a_failed_lookup(type_, value):
    message = "Invalid or unauthorized key. Please check the API key and try again."
    response = Mock(json=Mock(return_value={"success": False, "message": message}))
    with patch.object(requests.Session, "get", return_value=response):
        assert ipqs.handler(_query(type_, value)) == {"error": message}


def test_ipqs_reports_a_failed_connection():
    with patch.object(requests.Session, "get", side_effect=requests.exceptions.ConnectTimeout):
        assert ipqs.handler(_query("ip-src", "8.8.8.8")) == {"error": "Error connecting with the IPQualityScore."}


def test_ipqs_returns_the_object_of_a_lookup():
    payload = {"success": True, "message": "Success", "fraud_score": 10, "country_code": "US"}
    with patch.object(requests.Session, "get", return_value=Mock(json=Mock(return_value=payload))):
        result = ipqs.handler(_query("ip-src", "8.8.8.8"))
    assert result["results"]["Object"][0]["Attribute"]


def test_ipqs_submits_an_attachment_under_its_filename():
    content = b"sample bytes"
    sha256 = "a" * 64
    query = json.loads(_query("attachment", "sample.bin"))
    query["attribute"]["data"] = base64.b64encode(content).decode()
    response = Mock(json=Mock(return_value={"success": True, "status": "cached", "file_hash": sha256}))
    with patch.object(ipqs.requests, "post", return_value=response) as post:
        result = ipqs.handler(json.dumps(query))
    assert result == {"results": [{"types": "sha256", "values": sha256}]}
    filename, stream = post.call_args.kwargs["files"]["file"]
    assert (filename, stream.read()) == ("sample.bin", content)
