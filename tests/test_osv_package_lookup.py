import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.expansion import osv_package_lookup as module

SOURCE = "c50ac49d-aed9-4724-a534-09f7c4697496"
PURL = "pkg:npm/%40example/widget@1.2.3"
GIT_RANGE = {"type": "GIT", "repo": "https://example.org/repo", "events": [{"introduced": "0"}, {"fixed": "abcd"}]}
VERSION_RANGE = {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.3.0"}, {"introduced": "2.0.0"}]}
RECORD = {
    "id": "OSV-TEST-1",
    "aliases": ["GHSA-test"],
    "summary": "Example advisory",
    "affected": [
        {"package": {"ecosystem": "npm", "name": "@example/widget"}, "ranges": [VERSION_RANGE, GIT_RANGE]},
        {"package": {"ecosystem": "Go", "name": "example.org/other"}, "versions": ["0.8.0"]},
    ],
}


def attribute(value=PURL, kind="uri"):
    return {"attribute": {"type": kind, "value": value, "uuid": SOURCE}}


def component(name="software-component", kind="uri"):
    return {
        "object": {
            "name": name,
            "uuid": SOURCE,
            "Attribute": [
                {"object_relation": "purl", "type": kind, "value": PURL},
            ],
        }
    }


@pytest.fixture
def post():
    with patch.object(module.requests, "Session") as session:
        yield session.return_value.__enter__.return_value.post


def page(data):
    response = Mock(status_code=200)
    response.json.return_value = data
    return response


@pytest.mark.parametrize("source", [attribute(), attribute(kind="purl"), component(), component("package-url", "purl")])
def test_expansion_and_pagination(source, post):
    post.side_effect = [
        page({"vulns": [RECORD], "next_page_token": "next"}),
        page({"vulns": [RECORD, {"id": "withdrawn", "withdrawn": "2023-01-01T00:00:00Z"}, {"id": "OSV-TEST-2"}]}),
    ]
    objects = module.handler(json.dumps(source))["results"]["Object"]
    calls = post.call_args_list
    assert [call.kwargs["json"] for call in calls] == [
        {"package": {"purl": PURL}},
        {"package": {"purl": PURL}, "page_token": "next"},
    ]
    assert all(call.args == (module.QUERY_URL,) for call in calls)
    advisory, ranges, versions, second = objects
    assert advisory["name"] == second["name"] == "vulnerability"
    ids = {a["value"]: a["comment"] for a in advisory["Attribute"] if a["object_relation"] == "id"}
    assert ids == {"OSV-TEST-1": "OSV advisory ID", "GHSA-test": "Published alias"}
    assert any(a["value"] == "https://osv.dev/vulnerability/OSV-TEST-1" for a in advisory["Attribute"])
    assert advisory["ObjectReference"][0]["referenced_uuid"] == SOURCE
    for annotation in (ranges, versions):
        assert annotation["ObjectReference"][0]["referenced_uuid"] == advisory["uuid"]
    first = json.loads(ranges["Attribute"][0]["value"])
    assert first["ranges"] == [VERSION_RANGE, GIT_RANGE]
    assert first["fixed_versions"] == ["1.3.0"]
    other = json.loads(versions["Attribute"][0]["value"])
    assert other["package"]["name"] == "example.org/other"
    assert other["versions"] == ["0.8.0"] and "fixed_versions" not in other


@pytest.mark.parametrize(
    "source",
    [
        attribute("pkg:npm/%40scope/widget"),
        attribute("pkg:pypi/name?source=x@1"),
        attribute("https://example.org/pkg@1"),
        attribute("pkg:pypi/name@"),
        attribute(kind="domain"),
        {"object": {"name": "file"}},
        {"object": {"name": "software-component", "uuid": SOURCE, "Attribute": []}},
    ],
)
def test_invalid_input_never_queries_osv(source, post):
    assert "error" in module.handler(json.dumps(source))
    post.assert_not_called()


def test_no_matches_and_discovery(post):
    assert module.handler() is False
    assert set(module.introspection()["input"]) == {"uri", "purl", "software-component", "package-url"}
    assert module.version()["module-type"] == ["expansion"]
    post.return_value = page({})
    assert module.handler(json.dumps(attribute())) == {"results": {"Object": []}}


@pytest.mark.parametrize("second", [requests.Timeout(), page({"next_page_token": "repeat"}), page({"vulns": "oops"})])
def test_incomplete_pages_return_error(post, second):
    post.side_effect = [page({"vulns": [RECORD], "next_page_token": "repeat"}), second]
    assert "error" in module.handler(json.dumps(attribute()))


def test_rate_limit_is_an_error(post):
    response = requests.Response()
    response.status_code = 429
    post.return_value = response
    assert "429" in module.handler(json.dumps(attribute()))["error"]
