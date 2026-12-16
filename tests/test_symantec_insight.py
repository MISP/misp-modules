import pytest

from misp_modules.modules.expansion import symantec_insight as module
from tests.symantec_helpers import END, SHA256, START, api, check, fields, query


def test_file_insight():
    data = {
        "file": SHA256,
        "firstSeen": "2024-05-22",
        "lastSeen": "2024-09-24",
        "reputation": "BAD",
        "reputationConfidence": 100,
        "prevalence": "LessThanFifty",
        "targetOrgs": {"topCountries": ["us,in"], "topIndustries": ["government"]},
        "actors": ["Example actor"],
        "associatedReferences": [{"url": "https://example.org/report", "description": "Bulletin"}],
    }
    with api(data) as request:
        report, bulletin = module.handler(query())["results"]["Object"]
    assert request.call_args.args == (
        "GET",
        f"https://api.sep.eu.securitycloud.symantec.com/v1/threat-intel/insight/file/{SHA256}",
    )
    assert report["name"] == "reputation" and report["template_uuid"] == "0a606d84-87ea-4a92-9bdb-528f899ff531"
    values = fields(report)
    assert values["classification"] == "malicious" and float(values["score"]) == 100
    assert all(v in values["text"] for v in ("LessThanFifty", "us,in", "government", "Example actor"))
    assert fields(bulletin) == {"title": "Bulletin", "link": "https://example.org/report"}
    check(report, START, END)
    check(bulletin)


def test_cbx_url():
    url = "https://example.org/path?x=1#test"
    data = {
        "network": url,
        "reputation": "UNKNOWN",
        "reputation_confidence": 0,
        "prevalence_band": "LessThanFive",
        "threat_risk_level": {"level": 0},
        "categorization": {"categories": [{"id": 38, "name": "Technology/Internet"}]},
        "last_seen": "2024-09-24T01:00:00+01:00",
    }
    with api(data) as request:
        (report,) = module.handler(query("url", url, region="cbx-us"))["results"]["Object"]
    assert (
        request.call_args.args[1]
        == "https://api.us.security.com/common/threat-intel/v1/insight/network/"
        "https%3A%2F%2Fexample.org%2Fpath%3Fx%3D1%23test"
    )
    values = fields(report)
    assert values["classification"] == "unknown" and float(values["score"]) == 0
    assert "Risk level: 0" in values["text"] and "Technology/Internet (38)" in values["text"]
    check(report, last=END)


@pytest.mark.parametrize(
    "first,last,expected",
    [("bad", "2024-09-24", (None, END)), ("2024-05-22", "2021-01-01", (START, None)), (None, None, (None, None))],
)
def test_partial_windows(first, last, expected):
    with api({"network": "example.org", "reputation": "GOOD", "firstSeen": first, "lastSeen": last}):
        (obj,) = module.handler(query("domain", "example.org"))["results"]["Object"]
    assert fields(obj)["classification"] == "benign"
    check(obj, *expected)


def test_dates_without_verdict():
    with api({"file": SHA256, "firstSeen": "2024-05-22"}):
        (note,) = module.handler(query())["results"]["Object"]
    assert note["name"] == "annotation"
    check(note, START)
