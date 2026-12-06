import json
from unittest.mock import Mock, patch

import requests

from misp_modules.modules.expansion import domaintools_reverse as reverse
from misp_modules.modules.expansion import domaintools_reverse_whois_report as report

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="analyst@example.org", uuid=UUID, **config):
    return json.dumps(
        {
            "attribute": {"type": "whois-registrant-email", "value": value, "uuid": uuid},
            "config": {"api_key": "test-key", **config},
        }
    )


def response(body, code=200):
    return Mock(status_code=code, iter_content=Mock(return_value=[json.dumps(body).encode()]))


def test_purchase_requires_server_and_module_opt_in(monkeypatch):
    monkeypatch.delenv("MISP_DOMAINTOOLS_ALLOW_REVERSE_WHOIS_PURCHASES", raising=False)
    with patch.object(reverse.requests, "get") as get:
        assert "MISP_DOMAINTOOLS_ALLOW_REVERSE_WHOIS_PURCHASES" in report.handler(query(purchase=True))["error"]
        monkeypatch.setenv("MISP_DOMAINTOOLS_ALLOW_REVERSE_WHOIS_PURCHASES", "1")
        assert "purchase=true" in report.handler(query())["error"]
        assert "Invalid DomainTools" in report.handler(query(uuid="invalid", purchase=True))["error"]
    get.assert_not_called()
    assert report.version()["module-type"] == ["expansion"]


def test_reports_domain_rows_and_summary_without_fabricating_dates(monkeypatch):
    monkeypatch.setenv("MISP_DOMAINTOOLS_ALLOW_REVERSE_WHOIS_PURCHASES", "1")
    body = {
        "response": {"domains": ["First.Example", "first.example", "another.example"], "domain_count": {"historic": 2}}
    }
    reply = response(body)
    with patch.object(reverse.requests, "get", return_value=reply) as get:
        result = report.handler(query(purchase=True, scope="historic", max_results=1))["results"]
    get.assert_called_once_with(
        f"{reverse.API_ORIGIN}/v1/reverse-whois/",
        params={"format": "json", "mode": "purchase", "terms": "analyst@example.org", "scope": "historic"},
        headers={"Accept": "application/json", "X-Api-Key": "test-key"},
        timeout=(5, 20),
        allow_redirects=False,
        stream=True,
    )
    reply.close.assert_called_once()
    domain, annotation = result["Object"]
    assert domain["name"] == "domain-ip" and annotation["name"] == "annotation"
    assert domain["ObjectReference"][0]["referenced_uuid"] == UUID
    assert domain["Attribute"][0]["value"] == "first.example"
    assert "first_seen" not in domain and "last_seen" not in domain
    context = json.loads(next(a["value"] for a in annotation["Attribute"] if a["object_relation"] == "text"))
    assert context["returned_domains"] == 1 and context["report_rows"] == 3


def test_report_response_limit_closes_stream_without_retry(monkeypatch):
    monkeypatch.setenv("MISP_DOMAINTOOLS_ALLOW_REVERSE_WHOIS_PURCHASES", "1")
    monkeypatch.setattr(report, "MAX_RESPONSE_BYTES", 10)
    reply = response({"response": {"domains": ["example.org"]}})
    with patch.object(reverse.requests, "get", return_value=reply) as get:
        assert "size limit" in report.handler(query(purchase=True))["error"]
    get.assert_called_once()
    reply.close.assert_called_once()


def test_timeout_does_not_retry_or_expose_token(monkeypatch):
    monkeypatch.setenv("MISP_DOMAINTOOLS_ALLOW_REVERSE_WHOIS_PURCHASES", "1")
    with patch.object(reverse.requests, "get", side_effect=requests.Timeout("test-key")) as get:
        error = report.handler(query(purchase=True))["error"]
    get.assert_called_once()
    assert "before retrying" in error and "test-key" not in error
