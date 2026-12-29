"""Unit tests for the BulkSearch MISP expansion module. The API is mocked, so they run offline without a key."""

import json
from unittest.mock import MagicMock, patch

import pytest
from requests.exceptions import ConnectionError as RequestsConnectionError

from misp_modules.modules.expansion import bulksearch

ATTRIBUTE = {"type": "hostname", "value": "www.example.com", "uuid": "4f1d2b6e-2a51-4c3d-9a2f-6a7d3c9e1b20"}
RESPONSE = {
    "input": "www.example.com",
    "domain": "example.com",
    "status": "registered",
    "state": "pending_delete",
    "release_estimate": "2027-01-04",
    "lookup_queued": False,
    "registry": {
        "found": True,
        "fresh": True,
        "checked_at": "2026-12-20T10:00:00Z",
        "registrar": {"name": "Example Registrar", "iana_id": 376},
        "created": "1995-08-14T04:00:00Z",
        "updated": None,
        "expires": "2030-08-13T04:00:00Z",
        "statuses": ["client transfer prohibited", "pending delete"],
        "nameservers": ["NS1.EXAMPLE.NET.", "ns2.example.net"],
        "contacts": {"registrant": [{"organization": "Example Org", "phone": "tel:+1.5555550100"}]},
    },
}


def _query(attribute=ATTRIBUTE, config=None):
    return json.dumps({"attribute": attribute, "config": {"apikey": "test-key"} if config is None else config})


def _run(payload=RESPONSE, status_code=200, **kwargs):
    response = MagicMock(status_code=status_code)
    response.json.return_value = payload
    with patch.object(bulksearch.requests, "get", return_value=response) as get:
        return bulksearch.handler(_query(**kwargs)), get


def _values(result):
    values = {}
    for attribute in result["results"]["Object"][0]["Attribute"]:
        values.setdefault(attribute["object_relation"], []).append(attribute["value"])
    return values


def test_whois_object():
    result, get = _run()
    assert get.call_args.kwargs["params"] == {"domain": "www.example.com"}
    assert get.call_args.kwargs["headers"]["Authorization"] == "Bearer test-key"

    whois = result["results"]["Object"][0]
    assert whois["name"] == "whois"
    assert whois["ObjectReference"][0]["referenced_uuid"] == ATTRIBUTE["uuid"]
    values = _values(result)
    assert values["domain"] == ["example.com"]
    assert values["registrar"] == ["Example Registrar"]
    assert values["creation-date"][0].startswith("1995-08-14T04:00:00")
    assert values["expiration-date"][0].startswith("2030-08-13T04:00:00")
    assert "modification-date" not in values
    assert values["registrant-org"] == ["Example Org"]
    assert values["registrant-phone"] == ["+1.5555550100"]
    assert values["nameserver"] == ["ns1.example.net", "ns2.example.net"]
    assert values["text"] == [
        "State: pending delete\n"
        "Can be registered again from: 2027-01-04 (estimate)\n"
        "Registry status: client transfer prohibited, pending delete\n"
        "Registry asked: 2026-12-20T10:00:00Z"
    ]


def test_outdated_answer_is_marked():
    result, _ = _run({**RESPONSE, "registry": {**RESPONSE["registry"], "fresh": False}})
    assert "outdated" in _values(result)["text"][0]


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"registry": None, "lookup_queued": True}, "query again in a few minutes"),
        ({"registry": None}, "no registration data"),
        ({"registry": {"found": False}, "status": "available"}, "example.com is not registered"),
    ],
)
def test_no_registration(changes, message):
    result, _ = _run({**RESPONSE, **changes})
    assert message in result["error"]


@pytest.mark.parametrize(
    "status_code, message", [(400, "not a domain name"), (401, "rejected the key"), (429, "quota"), (503, "HTTP 503")]
)
def test_http_errors(status_code, message):
    result, _ = _run(status_code=status_code)
    assert message in result["error"]


def test_network_error():
    with patch.object(bulksearch.requests, "get", side_effect=RequestsConnectionError("down")):
        assert "Error while querying" in bulksearch.handler(_query())["error"]


def test_rejects_bad_requests_without_calling_the_api():
    for kwargs, message in (
        ({"config": {}}, "API key is required"),
        ({"attribute": {**ATTRIBUTE, "type": "ip-src"}}, "Unsupported attribute type"),
    ):
        result, get = _run(**kwargs)
        assert message in result["error"]
        get.assert_not_called()
