import pytest

from misp_modules.modules.expansion import crowdstrike_report as module
from tests.crowdstrike_helpers import SOURCE, UTC, api, check_window, fields, query


def test_report_and_mentions():
    row = {
        "id": 42,
        "name": "Report title",
        "url": "https://example.org/report",
        "type": {"name": "Intelligence"},
        "summary": "Summary",
        "created_date": 1704067200,
        "last_modified_date": 1704153600,
        "actors": [{"name": "Actor", "first_seen": UTC}, None],
        "malware": [{"family_name": "Family", "community_identifiers": ["Alias"]}],
    }
    with api(row) as send:
        report, actor, family = module.handler(query("Actor", "threat-actor"))["results"]["Object"]
    request = send.call_args.kwargs
    assert request["url"].endswith("/intel/combined/reports/v1")
    assert request["params"] == {"q": "Actor", "limit": 10, "fields": ["__full__"]}
    assert report["name"] == "report"
    assert fields(report) == {"title": row["name"], "link": row["url"], "type": "Intelligence", "summary": "Summary"}
    assert "42" in report["comment"] and UTC in report["comment"] and "2024-01-02" in report["comment"]
    assert {(ref["relationship_type"], ref["referenced_uuid"]) for ref in report["ObjectReference"]} == {
        ("related-to", SOURCE),
        ("mentions", actor["uuid"]),
        ("mentions", family["uuid"]),
    }
    assert actor["name"] == "intrusion-set" and fields(actor)["name"] == "Actor"
    assert family["name"] == "malware"
    assert fields(family) == {"name": "Family", "alias": "Alias", "is_family": True}
    check_window(report)
    check_window(actor, UTC)
    check_window(family)


@pytest.mark.parametrize("kind", ["text", "campaign-name", "malware-type"])
def test_summary_fallback_and_observation_scope(kind):
    row = {
        "name": "Report",
        "short_description": "Brief",
        "url": "javascript:alert(1)",
        "last_seen": UTC,
        "actors": [{"name": "Actor"}],
    }
    with api(row):
        report, actor = module.handler(query(kind=kind))["results"]["Object"]
    assert fields(report) == {"title": "Report", "summary": "Brief"}
    check_window(report, None, UTC)
    check_window(actor)
