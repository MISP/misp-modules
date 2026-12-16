import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.lib import trellix
from tests.trellix_helpers import CONFIG, END, ID, TIME, UTC, api, check, query, response


def expand(q):
    return trellix.expand(q, ["uuid"], "epo.device.r", lambda client, kind, value: [])


def test_oauth_and_pagination():
    page = {"data": [1], "links": {"next": "https://example.org/?page%5Boffset%5D=a%2Bb&filter=other"}}
    with api(page, {"data": [2]}) as send:
        assert list(trellix.Client(CONFIG, "epo.device.r").pages("/epo/v2/devices", filter=ID)) == [1, 2]
    auth, first, last = send.call_args_list
    assert auth.args == ("POST", "https://iam.cloud.trellix.com/iam/v1.0/token")
    assert auth.kwargs["auth"] == ("client", "private")
    assert auth.kwargs["data"] == {"grant_type": "client_credentials", "scope": "epo.device.r"}
    assert "headers" not in auth.kwargs
    for call in (first, last):
        assert call.args == ("GET", "https://api.manage.trellix.com/epo/v2/devices")
        assert call.kwargs["headers"] == {"Authorization": "Bearer token", "x-api-key": "key"}
        assert call.kwargs["params"]["filter"] == ID
    assert "page[offset]" not in first.kwargs["params"]
    assert last.kwargs["params"]["page[offset]"] == "a+b"
    for call in send.call_args_list:
        assert call.kwargs["timeout"] and call.kwargs["allow_redirects"] is False


def test_repeated_offset():
    page = {"data": [], "links": {"next": "?page[offset]=1"}}
    with api(page, page), pytest.raises(trellix.TrellixError):
        list(trellix.Client(CONFIG, "epo.device.r").pages("/epo/v2/devices"))


def test_insights_scope():
    with api() as send:
        trellix.Client(dict(CONFIG, insights_scope="ins.ms.r"), trellix.INSIGHTS)
        assert send.call_args.kwargs["data"]["scope"] == "ins.ms.r"
        with pytest.raises(trellix.TrellixError):
            trellix.Client(dict(CONFIG, insights_scope="invalid"), trellix.INSIGHTS)


def test_no_results():
    with api():
        (note,) = expand(query(first_seen=TIME, last_seen=END))["results"]["Object"]
    assert note["name"] == "annotation"
    check(note, UTC, END)


@pytest.mark.parametrize(
    "value", ["not json", "{}", query("text"), query(value="../"), query().replace("client_id", "missing")]
)
def test_bad_request(value):
    with api() as send:
        assert expand(False) is False
        assert "error" in expand(value)
        send.assert_not_called()


@pytest.mark.parametrize(
    "bad",
    [response({}, 302), response({"message": "private"}, 403), response([]), response({}), requests.Timeout("private")],
)
def test_safe_failure(bad):
    with patch.object(trellix.requests, "request", side_effect=[bad]):
        error = expand(query())["error"]
    assert "private" not in error


def test_observation_bounds():
    times = trellix.window({"firstSeen": "1704067200000", "last_seen": 1704153600})
    obj = trellix.make_object("file", [("md5", "a" * 32)], times)
    assert obj.first_seen.isoformat() == UTC and obj.last_seen.isoformat() == END
    for first, last in ((TIME, "invalid"), (END, TIME)):
        obj = trellix.make_object("file", [("md5", "a" * 32)], (first, last))
        assert not json.loads(obj.to_json()).get("last_seen")


def test_page_limit():
    pages = [{"data": [], "links": {"next": f"?page[offset]={i}"}} for i in range(1, 5)]
    with api(*pages), pytest.raises(trellix.TrellixError, match="four pages"):
        list(trellix.Client(CONFIG, "epo.device.r").pages("/epo/v2/devices"))


def test_invalid_resource():
    with api({"data": {"id": ID, "attributes": []}}), pytest.raises(trellix.TrellixError):
        trellix.Client(CONFIG, "xdr.alr.r").detail("/xdr/v2/alerts", ID)
