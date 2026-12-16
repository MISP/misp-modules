import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.lib import ksc
from tests.ksc_helpers import END, ORIGIN, TIME, UTC, api, check, query, records, typed, view


def lookup(client, kind, value):
    for row in client.view("InvSrvViewName", f"(wstrDisplayName={ksc.quoted(value)})", ["wstrDisplayName"]):
        yield ksc.make_object("software", [("name", row["wstrDisplayName"])])


def expand(q):
    return ksc.expand(q, ["text", "md5", "counter"], lookup)


def methods(post):
    return [c.args[0].split("/")[-1] for c in post.call_args_list]


def test_protocol_and_filter():
    name = 'Example "Edition"'
    with view({"wstrDisplayName": name}) as post:
        (obj,) = expand(query("text", name))["results"]["Object"]
    assert methods(post) == [
        "Session.StartSession",
        "SrvView.ResetIterator",
        "SrvView.GetRecordCount",
        "SrvView.GetRecordRange",
        "SrvView.ReleaseIterator",
        "Session.EndSession",
    ]
    auth, reset, count, page, release, end = post.call_args_list
    assert auth.kwargs["headers"] == {"Authorization": "KSCT private"}
    assert auth.kwargs["json"] == end.kwargs["json"] == {}
    for call in post.call_args_list:
        assert call.args[0].startswith(ORIGIN + "/api/v1.0/")
        assert call.kwargs["timeout"] and call.kwargs["allow_redirects"] is False
    for call in post.call_args_list[1:]:
        assert call.kwargs["headers"] == {"X-KSC-Session": "session"}
    assert reset.kwargs["json"]["wstrFilter"] == '(wstrDisplayName="Example ""Edition""")'
    assert reset.kwargs["json"]["pParams"] == {"TOP_N": 101}
    assert count.kwargs["json"] == release.kwargs["json"] == {"wstrIteratorId": "iterator"}
    assert page.kwargs["json"] == {"wstrIteratorId": "iterator", "nStart": 0, "nEnd": 0}
    assert "private" not in str(obj)
    check(obj)


def test_internal_account():
    assert (
        ksc._authorization({"username": "user", "password": "pass"})
        == 'KSCBasic user="dXNlcg==", pass="cGFzcw==", internal="1"'
    )


def test_empty():
    with view() as post:
        (obj,) = expand(query("text", "Example", first_seen=TIME, last_seen=END))["results"]["Object"]
    assert obj["name"] == "annotation"
    check(obj, UTC, END)
    assert "SrvView.GetRecordRange" not in methods(post)


def test_chunks():
    pages = [{"PxgRetVal": 1, "pChunk": records([{"id": typed("long", i)}])} for i in [3, 4]]
    with api({"strAccessor": "a", "PxgRetVal": 2}, *pages, {}) as post, requests.Session() as http:
        with ksc.Client(http).session({"token": "private"}) as client:
            assert client.host_group("FindIncidents", strFilter="(KLINCDT_ID=3)") == [{"id": 3}, {"id": 4}]
    assert post.call_args_list[3].kwargs["json"] == {"strAccessor": "a", "nStart": 1, "nCount": 1}
    assert methods(post)[-2:] == ["ChunkAccessor.Release", "Session.EndSession"]


def test_invalid_chunk():
    with api({"strAccessor": "a", "PxgRetVal": 1}, {"PxgRetVal": 0}, {}) as post, requests.Session() as http:
        with pytest.raises(ksc.KSCError), ksc.Client(http).session({"token": "private"}) as client:
            client.host_group("FindHosts", wstrFilter='(KLHST_WKS_DN="example")')
    assert methods(post)[-2:] == ["ChunkAccessor.Release", "Session.EndSession"]


@pytest.mark.parametrize(
    "reply",
    [
        {"PxgError": {"message": "private"}},
        {"PxgRetVal": 101},
        {"PxgRetVal": -1},
        Mock(status_code=302),
        requests.Timeout("private"),
        {"unexpected": "private"},
    ],
)
def test_failure_releases_results(reply):
    with api({"wstrIteratorId": "iterator"}, reply, {}) as post:
        assert "private" not in expand(query("text", "Example"))["error"]
    assert methods(post)[-2:] == ["SrvView.ReleaseIterator", "Session.EndSession"]


@pytest.mark.parametrize("url", ["", "http://example.org", "https://user@example.org", "https://example.org/path"])
def test_origin(url):
    with api() as post, patch.dict("os.environ", MISP_KSC_URL=url):
        assert "error" in expand(query("text", "Example"))
        post.assert_not_called()


@pytest.mark.parametrize(
    "q",
    [
        "{}",
        query("text", "*"),
        query("text", "a?"),
        query("text", "a[b]"),
        query("md5", "bad"),
        query("counter", "1)"),
        query("domain", "example.org"),
        query("text", "a").replace("token", "other"),
    ],
)
def test_invalid_input(q):
    with api() as post:
        assert expand(False) is False
        assert "error" in expand(q)
        post.assert_not_called()


def test_empty_or_malformed_records():
    with pytest.raises(ksc.KSCError):
        ksc._records(records([]), 1)
    with pytest.raises(ksc.KSCError):
        ksc._records(records([{"name": typed("unknown", 1)}]), 1)


def test_multiple_records_and_bounds():
    with view({"wstrDisplayName": "Example"}, {"wstrDisplayName": "Example"}) as post:
        assert len(expand(query("text", "Example"))["results"]["Object"]) == 2
    assert post.call_args_list[3].kwargs["json"]["nEnd"] == 1
    obj = ksc.make_object("file", [("filename", "sample")], END, TIME)
    assert obj.first_seen.isoformat() == END and not hasattr(obj, "last_seen")
    obj = ksc.make_object("file", [("filename", "sample")], "unknown", TIME)
    assert not hasattr(obj, "first_seen") and obj.last_seen.isoformat() == UTC


def test_server_cannot_be_overridden_by_lookup():
    request = json.loads(query("text", "Example"))
    request["config"]["url"] = "https://other.example.org"
    with view() as post:
        assert "results" in expand(json.dumps(request))
    assert all(call.args[0].startswith(ORIGIN + "/api/v1.0/") for call in post.call_args_list)
