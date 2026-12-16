import pytest
import requests

from misp_modules.lib import symantec
from tests.symantec_helpers import SHA256, api, check, query, response


def expand(q):
    return symantec.expand(q, ["sha256", "ip-src", "url", "domain"], "insight", lambda data, source: [])


@pytest.mark.parametrize(
    "region,host,path",
    [
        ("us", "api.sep.securitycloud.symantec.com", "/v1"),
        ("eu", "api.sep.eu.securitycloud.symantec.com", "/v1"),
        ("in", "api.sep.in.securitycloud.symantec.com", "/v1"),
        ("cbx-us", "api.us.security.com", "/common/v1"),
        ("cbx-eu", "api.eu.security.com", "/common/v1"),
    ],
)
def test_oauth(region, host, path):
    with api({"access_token": "temporary"}, {"file": SHA256}) as request:
        (note,) = expand(query(region=region, token="", oauth_credentials="Basic YTpi"))["results"]["Object"]
    post, get = request.call_args_list
    assert post.args == ("POST", f"https://{host}{path}/oauth2/tokens")
    assert post.kwargs["headers"]["Authorization"] == "Basic YTpi"
    assert post.kwargs["data"] == {"grant_type": "client_credentials"}
    assert get.args[0] == "GET" and get.args[1].startswith(f"https://{host}/")
    assert get.kwargs["headers"]["Authorization"] == "Bearer temporary"
    assert all(c.kwargs["timeout"] and not c.kwargs["allow_redirects"] for c in (post, get))
    check(note)


@pytest.mark.parametrize(
    "q",
    [
        "invalid",
        "{}",
        query("md5", "a" * 32),
        query("sha256", "../invalid"),
        query("ip-src", "invalid"),
        query("url", "https://user@example.org"),
        query("domain", ".."),
        query(region="https://example.org"),
        query(token=""),
        query(token="secret\nheader"),
    ],
)
def test_reject_invalid_queries_before_network(q):
    with api() as request:
        assert "error" in expand(q)
        request.assert_not_called()


@pytest.mark.parametrize(
    "reply",
    [
        requests.Timeout("private"),
        response({}, 302),
        response({}, 401),
        response({}, 403),
        response({}, 429),
        response({}, 500),
        response([]),
        response({}),
        response({"error_message": "private"}),
        response({"file": "b" * 64}),
        requests.Response(),
    ],
)
def test_failures_do_not_disclose_data(reply):
    if isinstance(reply, requests.Response) and reply.status_code is None:
        reply.status_code = 200
        reply._content = b"private"
    with api(reply):
        result = expand(query())
    assert "error" in result and "private" not in str(result)
