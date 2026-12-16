from unittest.mock import Mock

import pytest
import requests

from misp_modules.lib import withsecure as ws
from tests.withsecure_helpers import ORG, SOURCE, api, check, query


def lookup(client, kind, value):
    for row in client.items("/example", name=value):
        yield ws.make_object("device", [("name", row["name"])])


def run(q=query("hostname", "example")):
    return ws.expand(q, ["hostname"], lookup)


def test_oauth_and_pagination():
    with api({"items": [], "nextAnchor": "next"}, {"items": [{"name": "example"}]}) as http:
        result = run()["results"]
    auth, first, second = http.call_args_list
    assert auth.args[1:] == ("POST", "https://api.connect.withsecure.com/as/token.oauth2")
    assert auth.kwargs["auth"] == ("client", "private")
    assert auth.kwargs["data"] == {"grant_type": "client_credentials", "scope": "connect.api.read"}
    assert first.args[1:] == ("GET", "https://api.connect.withsecure.com/example")
    assert first.kwargs["params"] == {"organizationId": ORG, "name": "example"}
    assert second.kwargs["params"] == dict(first.kwargs["params"], anchor="next")
    assert first.args[0].headers["Authorization"] == "Bearer test-token"
    assert first.args[0].headers["User-Agent"]
    for call in http.call_args_list:
        assert call.kwargs["timeout"] > 0 and not call.kwargs["allow_redirects"]
    assert result["Attribute"][0]["uuid"] == SOURCE
    check(result["Object"][0])


def test_default_organization_and_empty_result():
    with api({"items": []}) as http:
        obj = run(query("hostname", "example", organization_id=""))["results"]["Object"][0]
    assert http.call_args.kwargs["params"] == {"name": "example"}
    assert obj["name"] == "annotation"
    check(obj)


@pytest.mark.parametrize(
    "data",
    [
        "{}",
        "bad",
        query("hostname", ""),
        query("text", "a"),
        query("hostname", "example", client_secret=""),
        query("hostname", "example", organization_id="bad"),
    ],
)
def test_bad_request(data):
    with api() as http:
        assert "error" in run(data)
        http.assert_not_called()


@pytest.mark.parametrize(
    "pages",
    [
        [Mock(status_code=302)],
        [Mock(status_code=429)],
        [requests.Timeout("private")],
        [Mock(status_code=200, json=Mock(side_effect=ValueError("private")))],
        [{}],
        [{"items": {}}],
        [{"items": [None]}],
        [{"items": [{"name": "example"}] * 101}],
        [{"items": [{"name": "example"}], "nextAnchor": "a"}, {"items": [], "nextAnchor": "a"}],
        [{"items": [], "nextAnchor": str(i)} for i in range(ws.MAX_PAGES)],
    ],
)
def test_errors_never_return_partial_results_or_credentials(pages):
    with api(*pages):
        result = run()
    assert list(result) == ["error"]
    assert "private" not in result["error"] and "test-token" not in result["error"]


@pytest.mark.parametrize("token", [{}, {"access_token": "bad\ntoken"}, Mock(status_code=401)])
def test_bad_token(token):
    with api(token=token) as http:
        assert "error" in run()
        assert http.call_count == 1
