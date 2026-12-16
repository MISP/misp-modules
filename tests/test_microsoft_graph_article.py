import pytest

from misp_modules.modules.expansion import microsoft_graph_article as module
from tests.graph_helpers import END, SOURCE, TIME, UTC, api, check_window, fields, query

ARTICLE = {
    "id": "a272d5ab",
    "title": "Article title",
    "summary": {"content": "Overview", "format": "text"},
    "createdDateTime": TIME,
    "lastUpdatedDateTime": END,
}
ARTIFACT = {"@odata.type": "#microsoft.graph.security.hostname", "id": "example.org", "firstSeenDateTime": TIME}


def test_article_with_indicators():
    with api(ARTICLE, {"value": [{"artifact": ARTIFACT}], "@odata.nextLink": "https://example.org"}) as send:
        report, indicator = module.handler(query("a272d5ab"))["results"]["Object"]
    get, indicators = send.call_args_list
    assert get.args[1].endswith("/threatIntelligence/articles/a272d5ab")
    assert indicators.args[1] == get.args[1] + "/indicators"
    assert fields(report) == {"title": "Article title", "summary": "Overview"}
    assert report["name"] == "report" and UTC in report["comment"] and END in report["comment"]
    assert "first 1 indicators" in report["comment"]
    assert {r["referenced_uuid"] for r in report["ObjectReference"]} == {SOURCE, indicator["uuid"]}
    assert indicator["name"] == "domain-ip" and fields(indicator)["hostname"] == "example.org"
    check_window(report)
    check_window(indicator, UTC)


@pytest.mark.parametrize("kind", ["malware-type", "domain", "hostname"])
def test_single_term_search(kind):
    with api({"value": [ARTICLE]}) as send:
        (report,) = module.handler(query("example", kind))["results"]["Object"]
    assert send.call_count == 1 and send.call_args.kwargs["params"] == {"$search": '"example"', "$top": 10}
    assert ARTICLE["id"] in report["comment"]


def test_reject_multiword_search():
    with api() as send:
        assert "single term" in module.handler(query("two terms", "malware-type"))["error"]
    send.assert_not_called()


def test_indicator_limit():
    with api(ARTICLE, {"value": [{"artifact": ARTIFACT}] * 51}):
        objects = module.handler(query("a272d5ab"))["results"]["Object"]
    assert len(objects) == 51 and "first 50" in objects[0]["comment"]
