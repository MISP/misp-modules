from unittest.mock import Mock

import pytest
import requests

from misp_modules.lib import gravityzone as gz
from tests.gravityzone_helpers import BASE, END, ID, OTHER, START, api, check, page, query


def lookup(client, kind, value):
    for row in client.pages("v1.1/jsonrpc/network", "getEndpointsList"):
        yield gz.make_object("device", [("name", row["id"])], gz.window(row))


def expand(q):
    return gz.expand(q, ["text"], lookup)


@pytest.mark.parametrize("config", [{"apikey": "private"}, {"service_key": "private"}])
def test_auth_and_pagination(config):
    with api(
        page({"id": ID, "firstSeen": START}, total=2, hasMoreRecords=True),
        {"items": [{"id": OTHER, "last_seen": END}], "page": 2, "hasMoreRecords": False},
    ) as post:
        first, last = expand(query(**config))["results"]["Object"]
    check(first, START)
    check(last, last=END)
    calls = post.call_args_list
    assert len({c.kwargs["json"]["id"] for c in calls}) == 2
    for i, call in enumerate(calls, 1):
        assert call.args == (BASE + "/v1.1/jsonrpc/network",)
        kwargs = call.kwargs
        assert kwargs["timeout"] and not kwargs["allow_redirects"]
        assert kwargs["json"]["jsonrpc"] == "2.0"
        assert kwargs["json"]["params"] == {"page": i, "perPage": 100}
        if "apikey" in config:
            assert kwargs["auth"] == ("private", "") and "headers" not in kwargs
        else:
            assert kwargs["headers"] == {"X-API-Key": "private"} and "auth" not in kwargs


@pytest.mark.parametrize(
    "q",
    [
        "{}",
        "bad",
        query("url", "invalid"),
        query(value=""),
        query(apikey=""),
        query(apikey="a", service_key="b"),
        query(service_key="a\nb"),
    ],
)
def test_bad_input(q):
    with api() as post:
        assert "error" in expand(q)
        post.assert_not_called()


@pytest.mark.parametrize("base", ["", "http://example.org", "https://user@example.org", "https://example.org/api?x=1"])
def test_bad_url(base):
    with api(base=base) as post:
        assert "error" in expand(query())
        post.assert_not_called()


@pytest.mark.parametrize(
    "reply",
    [
        requests.Timeout("private"),
        Mock(status_code=302),
        Mock(status_code=403),
        Mock(status_code=429),
        Mock(status_code=200, json=Mock(return_value={"id": "other", "jsonrpc": "2.0", "result": page()})),
        Mock(status_code=200, json=Mock(side_effect=ValueError("private"))),
        page(total=1001),
        page(total=1),
        page({"id": ID}, hasMoreRecords=True),
        page({"id": ID}, number=2),
    ],
)
def test_invalid_response(reply):
    with api(reply):
        result = expand(query())
    assert "error" in result and "private" not in str(result)


def test_rpc_error_and_repeated_pages(monkeypatch):
    monkeypatch.setattr(gz, "uuid4", lambda: "request")
    reply = Mock(
        status_code=200, json=Mock(return_value={"id": "request", "jsonrpc": "2.0", "error": {"message": "private"}})
    )
    with api(reply):
        result = expand(query())
    assert "error" in result and "private" not in str(result)
    with api(page({"id": ID}, total=2), page({"id": ID}, number=2, total=2)):
        assert "error" in expand(query())


@pytest.mark.parametrize("error,result", [({}, page()), (False, page()), (None, None), (None, [])])
def test_reject_non_null_errors_and_invalid_results(monkeypatch, error, result):
    monkeypatch.setattr(gz, "uuid4", lambda: "request")
    body = {"id": "request", "jsonrpc": "2.0", "result": result, "error": error}
    with api(Mock(status_code=200, json=Mock(return_value=body))):
        assert "error" in expand(query())


def test_empty_result():
    with api(page()):
        (note,) = expand(query())["results"]["Object"]
    assert note["name"] == "annotation"
    check(note)
