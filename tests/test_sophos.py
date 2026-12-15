import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.lib import sophos
from tests.sophos_helpers import CONFIG, REGION, SOURCE, TENANT, TIME, UTC, WHO, api, check_window, query, response


def test_tenant_flow_and_paging():
    with api({"items": [{"a": 1}], "pages": {"nextKey": "two"}}, {"items": [], "pages": {}}) as send:
        tenant = sophos.Tenant(CONFIG)
        assert list(tenant.pages("/endpoint/v1/endpoints", hostnameContains="foo")) == [{"a": 1}]
    token, who, first, second = send.call_args_list
    assert token.args == ("POST", "https://id.sophos.com/api/v2/oauth2/token")
    assert token.kwargs["data"] == dict(CONFIG, grant_type="client_credentials", scope="token")
    assert who.args == ("GET", "https://api.central.sophos.com/whoami/v1")
    assert who.kwargs["headers"] == {"Authorization": "Bearer token"}
    assert first.kwargs["headers"] == {"Authorization": "Bearer token", "X-Tenant-ID": TENANT}
    assert first.args == ("GET", REGION + "/endpoint/v1/endpoints")
    assert second.kwargs["params"] == {"pageSize": 25, "hostnameContains": "foo", "pageFromKey": "two"}
    for call in send.call_args_list:
        assert call.kwargs["timeout"] and call.kwargs["allow_redirects"] is False


@pytest.mark.parametrize("who", [dict(WHO, idType="partner"), dict(WHO, apiHosts={"dataRegion": REGION + ".example"})])
def test_reject_untrusted_tenant(who):
    with patch.object(sophos.requests, "request", side_effect=[response({"access_token": "token"}), response(who)]):
        with pytest.raises(sophos.SophosError):
            sophos.Tenant(CONFIG)


@pytest.mark.parametrize("failure", [response({}, 302), response({}, 429), requests.Timeout("private"), response([])])
def test_safe_failures(failure):
    with patch.object(sophos.requests, "request", side_effect=[failure]):
        result = sophos.expand(query(), ["uuid"], None)
        assert "error" in result and "private" not in result["error"]


def test_invalid_input_and_empty_results():
    with patch.object(sophos.requests, "request") as send:
        assert sophos.expand(False, [], None) is False
        for invalid in ("{}", "null", query("text"), query(value="bad"), query().replace("private", "")):
            assert "error" in sophos.expand(invalid, ["uuid"], None)
        send.assert_not_called()
    with api():
        result = sophos.expand(query(first_seen=TIME), ["uuid"], lambda *_: [])["results"]
    assert result["Attribute"][0]["uuid"] == SOURCE
    (note,) = result["Object"]
    assert note["name"] == "annotation"
    assert note["ObjectReference"][0]["referenced_uuid"] == SOURCE
    check_window(note, UTC, None)


def test_partial_graphql_error_and_unbounded_pages():
    with api({"errors": [{"message": "private"}], "data": {}}):
        with pytest.raises(sophos.SophosError, match="GraphQL query failed"):
            sophos.Tenant(CONFIG).graphql("query")
    with api(*[{"pages": {"nextKey": "more"}, "items": []}] * 3):
        with pytest.raises(sophos.SophosError, match="exceeded"):
            list(sophos.Tenant(CONFIG).pages("/test"))


def test_no_inverted_window_or_fabricated_date():
    for first, last, expected in ((TIME, "2024-01-01", (UTC, None)), ("bad", TIME, (None, UTC))):
        obj = sophos.make_object("device", [("name", "pc")], first, last)
        check_window(json.loads(obj.to_json()), *expected)


@pytest.mark.parametrize("page", [{"items": {}, "pages": {}}, {"items": [{}] * 26, "pages": {}}])
def test_bad_pages(page):
    with api(page), pytest.raises(sophos.SophosError):
        list(sophos.Tenant(CONFIG).pages("/test"))
