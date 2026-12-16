from unittest.mock import Mock

import pytest
import requests

from misp_modules.lib import trend_vision_one as v1
from tests.trend_vision_one_helpers import BASE, END, START, api, check, fields, query


def lookup(client, kind, value):
    for row in client.items("search/detections", query='hostName:"test"', top=100):
        yield v1.make_object("device", [("name", row["name"])], v1.window(row, row.get("eventTime")))


def run(q):
    return v1.expand(q, ["uuid"], lookup)


@pytest.mark.parametrize("prefix", [BASE, ""])
def test_paging_and_dates(prefix):
    path = "/v3.0/search/detections"
    first = {"name": "a", "firstSeen": "1704067200000", "lastSeen": 1704153600000}
    last = {"name": "b", "last_seen": END, "eventTime": 1704067200000}
    with api({"items": [first], "nextLink": prefix + path + "?skipToken=x"}, {"items": [last]}) as get:
        a, b = run(query())["results"]["Object"]
    check(a, START, END)
    check(b, last=END)
    assert get.call_args_list[0].kwargs["params"] == {"top": 100}
    assert get.call_args.args == (BASE + path + "?skipToken=x",) and get.call_args.kwargs["params"] is None
    for call in get.call_args_list:
        assert call.kwargs["headers"]["Authorization"] == "Bearer private"
        assert call.kwargs["headers"]["TMV1-Query"] == 'hostName:"test"'
        assert not call.kwargs["allow_redirects"] and call.kwargs["timeout"]


def test_partial_results_and_empty():
    with api({"items": [], "progressRate": 30}, {"items": []}):
        partial, empty = [run(query())["results"]["Object"][0] for _ in range(2)]
    assert "incomplete" in fields(partial)["text"]
    assert "No matching" in fields(empty)["text"]
    check(partial)


@pytest.mark.parametrize(
    "link",
    [
        "https://example.org/v3.0/search/detections",
        "//example.org/page",
        "/v3.0/other",
        "/public/eiqs/v3/query/endpoints?skipToken=one",
        "/v3.0/search/detections",
        BASE + "@example.org/path",
    ],
)
def test_no_unsafe_or_repeated_continuation(link):
    with api({"items": [{"name": "a"}], "nextLink": link}) as get:
        assert "error" in run(query())
        get.assert_called_once()


@pytest.mark.parametrize(
    "reply",
    [
        requests.Timeout("private"),
        Mock(status_code=302),
        Mock(status_code=401),
        Mock(status_code=403),
        Mock(status_code=429),
        Mock(status_code=500),
        Mock(status_code=200, json=Mock(side_effect=ValueError("private"))),
        {"error": {"message": "private"}},
        {"items": {}},
        {"items": [{}] * 1001},
    ],
)
def test_failure(reply):
    with api(reply):
        result = run(query())
    assert "error" in result and "private" not in str(result)


@pytest.mark.parametrize(
    "q", ["{}", "invalid", query("uuid", "bad"), query("text", "x"), query(token=""), query(token="bad\ntoken")]
)
def test_reject_invalid(q):
    with api() as get:
        assert "error" in run(q)
        get.assert_not_called()


@pytest.mark.parametrize(
    "base", ["http://example.org", "https://u@example.org", "https://example.org/path", "https://example.org?x=3"]
)
def test_bad_origin(base):
    with api(base=base) as get:
        assert "error" in run(query())
        get.assert_not_called()


def test_explicit_arrays_and_inverted_interval():
    row = {"name": "a", "firstSeenDateTimes": [END, START], "lastSeenDateTimes": [START, END]}
    with api({"items": [row, {"name": "b", "firstSeen": END, "lastSeen": START}]}):
        a, b = run(query())["results"]["Object"]
    check(a, START, END)
    check(b, END)
