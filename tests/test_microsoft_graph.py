from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.lib import microsoft_graph as graph
from tests.graph_helpers import SOURCE, TIME, UTC, api, check_window, query


def lookup(client, kind, value, source):
    record = client.entity("incidents", value)
    obj = graph.make_object("incident", record, [("name", "Example")], "incident")
    obj.add_reference(source, "related-to")
    yield obj


@pytest.mark.parametrize(
    "payload",
    [
        "null",
        "{",
        "{}",
        query("../abc"),
        query(".."),
        query("a?expand=b"),
        query("%2f"),
        query("a/b"),
        query("a#test"),
        query(" "),
        query("a" * 513),
        query(kind="hostname"),
        query().replace(SOURCE, "bad"),
        query(token="header\ninjection"),
        query(token=None),
        query(token=None, tenant_id="bad", client_id=SOURCE, client_secret="private"),
    ],
)
def test_bad_request_never_authenticates(payload):
    with api() as send:
        assert "error" in graph.expand(payload, ["text"], lookup)
    send.assert_not_called()


def test_oauth_and_observation_fields():
    with api(
        {"access_token": "token"}, {"id": "abc", "firstSeenDateTime": TIME, "lastSeenDateTime": "2023-01-01"}
    ) as send:
        payload = query(token=None, tenant_id=SOURCE, client_id=SOURCE, client_secret="private")
        result = graph.expand(payload, ["text"], lookup)["results"]
    auth, get = send.call_args_list
    assert auth.args == ("POST", f"https://login.microsoftonline.com/{SOURCE}/oauth2/v2.0/token")
    assert auth.kwargs["data"]["scope"] == "https://graph.microsoft.com/.default"
    assert get.args == ("GET", "https://graph.microsoft.com/v1.0/security/incidents/abc")
    assert get.kwargs["headers"]["Authorization"] == "Bearer token"
    assert all(not call.kwargs["allow_redirects"] and call.kwargs["timeout"] == (5, 20) for call in (auth, get))
    assert result["Attribute"][0]["comment"] == "original"
    check_window(result["Object"][0], UTC)


@pytest.mark.parametrize("status", [302, 401, 403, 404, 429, 500])
def test_errors_are_redacted(status):
    with patch.object(graph.requests, "request", return_value=Mock(status_code=status, text="test-key")):
        assert "test-key" not in graph.expand(query(), ["text"], lookup)["error"]
    with patch.object(graph.requests, "request", side_effect=requests.Timeout("test-key")):
        assert "test-key" not in graph.expand(query(), ["text"], lookup)["error"]


@pytest.mark.parametrize("row", [None, [], {"id": "wrong"}, {"error": {"message": "test-key"}}])
def test_invalid_responses(row):
    with api(row):
        assert "test-key" not in graph.expand(query(), ["text"], lookup)["error"]


def test_graph_fractional_seconds():
    assert graph.date("2024-01-01T00:00:00.1234567Z").microsecond == 123456
    assert graph.date("2024-01-01T00:00:00.1Z").microsecond == 100000
