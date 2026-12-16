import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.lib import eset_connect as eset
from tests.eset_connect_helpers import CONFIG, END, ID, SOURCE, TIME, UTC, api, check, query, response

SERVICE = "device-management"


def expand(q):
    return eset.expand(q, ["uuid"], SERVICE, lambda client, kind, value: [])


def test_oauth_and_pagination():
    with api({"devices": [1], "nextPageToken": "a+b/="}, {"devices": [2]}) as send:
        assert list(eset.Client(CONFIG, SERVICE).pages("/v1/devices", "devices", systemHostnames="pc")) == [1, 2]
    auth, first, last = send.call_args_list
    assert auth.args == ("POST", "https://eu.business-account.iam.eset.systems/oauth/token")
    assert auth.kwargs["data"] == {"grant_type": "password", "username": "user", "password": "private"}
    for call in (first, last):
        assert call.args == ("GET", "https://eu.device-management.eset.systems/v1/devices")
        assert call.kwargs["headers"] == {"Authorization": "Bearer token"}
        assert call.kwargs["params"]["systemHostnames"] == "pc"
        assert call.kwargs["params"]["pageSize"] == 100
    assert "pageToken" not in first.kwargs["params"]
    assert last.kwargs["params"]["pageToken"] == "a+b/="
    for call in send.call_args_list:
        assert call.kwargs["timeout"] and call.kwargs["allow_redirects"] is False


def test_access_token():
    with patch.object(eset.requests, "request", return_value=response({"device": {"uuid": ID}})) as send:
        client = eset.Client({"region": "ca", "access_token": "provided"}, SERVICE)
        assert client.detail("/v1/devices", "device", ID)["uuid"] == ID
    send.assert_called_once()
    assert send.call_args.kwargs["headers"] == {"Authorization": "Bearer provided"}
    assert send.call_args.args[1].startswith("https://ca.device-management.")


@pytest.mark.parametrize("tokens", [["x", "x"], [" "], list("0123456789")])
def test_bad_pagination(tokens):
    with api(*[{"nextPageToken": token} for token in tokens]), pytest.raises(eset.ESETError):
        list(eset.Client(CONFIG, SERVICE).pages("/v1/devices", "devices"))


def test_invalid_resource():
    with api({"device": {"uuid": SOURCE}}), pytest.raises(eset.ESETError):
        eset.Client(CONFIG, SERVICE).detail("/v1/devices", "device", ID)


def test_no_results():
    with api():
        (note,) = expand(query(first_seen=TIME, last_seen=END))["results"]["Object"]
    assert note["name"] == "annotation"
    check(note, UTC, END)


@pytest.mark.parametrize(
    "q",
    [
        "not json",
        "{}",
        query("text"),
        query(value="../"),
        query().replace("EU", "test.example/"),
        query().replace("username", "missing"),
    ],
)
def test_bad_request(q):
    with api() as send:
        assert expand(False) is False
        assert "error" in expand(q)
        send.assert_not_called()


@pytest.mark.parametrize(
    "bad",
    [response({}, 302), response({"message": "private"}, 403), response([]), response({}), requests.Timeout("private")],
)
def test_safe_failure(bad):
    with patch.object(eset.requests, "request", side_effect=[bad]):
        assert "private" not in expand(query())["error"]


def test_observation_bounds():
    times = eset.window({"last_seen": END}, TIME, TIME)
    obj = eset.make_object("file", [("md5", "a" * 32)], times)
    assert obj.last_seen.isoformat() == END and not json.loads(obj.to_json()).get("first_seen")
    for first, last in ((TIME, "bad"), (END, TIME)):
        obj = eset.make_object("file", [("md5", "a" * 32)], (first, last))
        assert not json.loads(obj.to_json()).get("last_seen")


def test_unexpected_collection():
    with api({"other": []}), pytest.raises(eset.ESETError):
        list(eset.Client(CONFIG, SERVICE).pages("/v1/devices", "devices"))


@pytest.mark.parametrize("value", ["https://user:password@example.org", "https://[", "/example"])
def test_exclude_unusable_urls(value):
    assert not eset.observable_url(value)
