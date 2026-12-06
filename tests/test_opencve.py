import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.expansion import opencve

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
CVE = "CVE-2026-1234"
RECORD = {
    "cve_id": CVE,
    "title": "Example advisory",
    "description": "Example catalog description",
    "created_at": "2026-01-03T11:25:00Z",
    "updated_at": "2026-03-04T05:30:00Z",
    "metrics": {
        "cvssV3_1": {"data": {"score": 0, "vector": "CVSS:3.1/AV:L"}, "provider": "example"},
        "epss": {"data": {"score": 0.1}},
        "kev": {"data": {"dateAdded": "2026-02-01"}},
    },
    "weaknesses": ["CWE-123", "CWE-123", "unknown"],
    "vendors": ["example$PRODUCT$test"],
}


def run(value=CVE, config=None, data=RECORD, status=200):
    request = json.dumps(
        {
            "attribute": {"type": "vulnerability", "value": value, "uuid": UUID},
            "config": {"apikey": "example-key"} if config is None else config,
        }
    )
    reply = Mock(status_code=status)
    reply.json.return_value = data
    with patch.object(opencve.requests, "get", return_value=reply) as get:
        result = opencve.handler(request)
    return result, get


def test_v2_cve_returns_structured_advisory_weakness_and_provenance(monkeypatch):
    monkeypatch.delenv("OPENCVE_API_URL", raising=False)
    result, get = run(value=CVE.lower())
    get.assert_called_once_with(
        f"{opencve.API_URL}/cves/{CVE}",
        params={"include": "references"},
        headers={"Authorization": "Bearer example-key", "Accept": "application/json"},
        timeout=(5, 25),
        allow_redirects=False,
    )
    vulnerability, weakness, annotation = result["results"]["Object"]
    assert [o["name"] for o in (vulnerability, weakness, annotation)] == ["vulnerability", "weakness", "annotation"]
    assert "first_seen" not in vulnerability and "last_seen" not in vulnerability
    fields = {a["object_relation"]: a["value"] for a in vulnerability["Attribute"]}
    assert fields["id"] == CVE and float(fields["cvss-score"]) == 0
    assert str(fields["created"]).startswith("2026-01-03T11:25")
    assert str(fields["modified"]).startswith("2026-03-04T05:30")
    assert weakness["ObjectReference"][0]["referenced_uuid"] == vulnerability["uuid"]
    context = json.loads(next(a["value"] for a in annotation["Attribute"] if a["object_relation"] == "text"))
    assert context["metrics"] == RECORD["metrics"] and context["vendors"] == RECORD["vendors"]


def test_missing_record_preserves_input():
    result, _ = run(status=404)
    assert result["results"]["Object"] == []
    assert result["results"]["Attribute"][0]["uuid"] == UUID


def test_mismatched_cve_and_api_error_are_rejected():
    assert "unexpected" in run(data=dict(RECORD, cve_id="CVE-2026-9999"))[0]["error"]
    assert run(status=403)[0] == {"error": "OpenCVE returned HTTP 403."}


@pytest.mark.parametrize(
    "options", [{"value": "CVE-2026-1234/changes"}, {"config": {}}, {"config": {"apikey": "not valid"}}]
)
def test_rejects_bad_inputs_before_request(options):
    result, get = run(**options)
    assert "error" in result
    get.assert_not_called()


def test_instance_override_is_server_controlled_and_https(monkeypatch):
    monkeypatch.setenv("OPENCVE_API_URL", "http://opencve.example/api/v2")
    result, get = run()
    assert "HTTPS" in result["error"]
    get.assert_not_called()
    monkeypatch.setenv("OPENCVE_API_URL", "https://opencve.example/api/v2/")
    _, get = run(config={"apikey": "test", "api_url": "https://other.example"})
    assert get.call_args.args[0] == f"https://opencve.example/api/v2/cves/{CVE}"


def test_transport_errors_omit_credentials():
    request = json.dumps(
        {"attribute": {"type": "vulnerability", "value": CVE, "uuid": UUID}, "config": {"apikey": "sample-token"}}
    )
    with patch.object(opencve.requests, "get", side_effect=requests.Timeout("sample-token")):
        assert opencve.handler(request) == {"error": "OpenCVE request failed or returned invalid JSON."}
