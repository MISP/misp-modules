from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.lib import google_chronicle as gc
from tests.chronicle_helpers import BASE, END, PARENT, START, api, check, fields, query


def run(q):
    def lookup(client, kind, value):
        for row in client.pages("/cases", "cases", filter="example"):
            yield gc.report(row["displayName"], "", gc.seen(row))

    return gc.expand(q, ["text"], lookup)


def test_paging():
    with api(
        {"cases": [{"displayName": "A", "firstSeenTime": START}], "nextPageToken": "a/b"},
        {"cases": [{"displayName": "B", "lastSeen": END}]},
    ) as get:
        a, b = run(query())["results"]["Object"]
    check(a, START)
    check(b, last=END)
    assert get.call_args.args == (BASE + "/cases",)
    params = get.call_args.kwargs
    assert params["params"] == {"filter": "example", "pageSize": 40, "pageToken": "a/b"}
    assert params["headers"]["Authorization"] == "Bearer private"
    assert not params["allow_redirects"] and params["timeout"]


def test_limits():
    with api(*[{"nextPageToken": str(i)} for i in range(5)]):
        assert "incomplete" in fields(run(query())["results"]["Object"][0])["text"]
    with api({"nextPageToken": "a"}, {"nextPageToken": "a"}):
        assert "error" in run(query())
    with api({}):
        assert "No matching" in fields(run(query())["results"]["Object"][0])["text"]


@pytest.mark.parametrize(
    "reply",
    [
        requests.Timeout("private"),
        Mock(status_code=302),
        Mock(status_code=403),
        Mock(status_code=429),
        Mock(status_code=500),
        {"error": "private"},
        {"cases": {}},
        Mock(status_code=200, json=Mock(side_effect=ValueError("private"))),
    ],
)
def test_bad_response(reply):
    with api(reply):
        result = run(query())
    assert "error" in result and "private" not in str(result)


@pytest.mark.parametrize(
    "bad",
    [
        query(location="eu.example"),
        query(project="../other"),
        query(instance="x?y"),
        query(access_token="bad\ntoken"),
        query("domain", "example.org"),
        "{}",
        "invalid",
    ],
)
def test_invalid_request(bad):
    with api() as get:
        assert "error" in run(bad)
        get.assert_not_called()


def test_adc_pinned(monkeypatch):
    monkeypatch.setenv("GOOGLE_CHRONICLE_ADC_INSTANCE", PARENT)
    with api() as get:
        assert "error" in run(query(instance="elsewhere", access_token=""))
        get.assert_not_called()
    pytest.importorskip("google.auth")
    with patch("google.auth.default", return_value=(Mock(token="refreshed"), None)) as default, api({}) as get:
        assert "results" in run(query(access_token=""))
        assert get.call_args.kwargs["headers"]["Authorization"] == "Bearer refreshed"
        default.return_value[0].refresh.assert_called_once()
