import json

import pytest

from misp_modules.modules.expansion import firehol_blocklists

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="192.0.2.1", **config):
    return json.dumps({"attribute": {"type": "ip-src", "value": value, "uuid": UUID, "to_ids": True}, "config": config})


@pytest.fixture()
def snapshots(tmp_path, monkeypatch):
    monkeypatch.setenv("MISP_FIREHOL_LISTS", str(tmp_path))
    return tmp_path


def test_snapshot_membership_is_exact_and_keeps_most_specific_prefix(snapshots):
    (snapshots / "unrelated.ipset").write_text("192.0.2.10\n", encoding="utf-8")
    (snapshots / "matching.netset").write_text(
        "# Source File Date: Sat Dec 5 08:14:43 UTC 2026\n"
        "# This File Date  : Sat Dec 5 08:57:25 UTC 2026\n"
        "# Category        : attacks\n192.0.2.0/24\n192.0.2.0/28\n2001:db8::/32\n",
        encoding="utf-8",
    )
    result = firehol_blocklists.handler(query(max_age_days=0))
    (annotation,) = result["results"]["Object"]
    assert annotation["name"] == "annotation" and annotation["ObjectReference"][0]["referenced_uuid"] == UUID
    assert annotation["first_seen"] == annotation["last_seen"] == "2026-12-05T08:57:25+00:00"
    values = {a["object_relation"]: a["value"] for a in annotation["Attribute"]}
    assert json.loads(values["text"])["matched_network"] == "192.0.2.0/28"
    assert values["ref"] == "https://iplists.firehol.org/?ipset=matching"
    assert result["results"]["Attribute"][0]["to_ids"] is True


def test_undated_ipv6_list_matches_without_invented_dates(snapshots):
    (snapshots / "v6.netset").write_text("2001:db8:200::/48\n", encoding="utf-8")
    result = firehol_blocklists.handler(query("2001:db8:200::1"))
    (annotation,) = result["results"]["Object"]
    assert "first_seen" not in annotation and "last_seen" not in annotation


def test_aged_snapshot_is_ignored(snapshots):
    (snapshots / "old.ipset").write_text("# Source File Date: 2020-06-08T11:00:00Z\n192.0.2.1\n", encoding="utf-8")
    result = firehol_blocklists.handler(query(max_age_days=1))
    assert result["results"]["Object"] == []
    assert result["results"]["Attribute"][0]["uuid"] == UUID


def test_malformed_snapshot_and_configuration_return_errors(snapshots, monkeypatch):
    (snapshots / "bad.netset").write_text("html error page\n", encoding="utf-8")
    assert "invalid address" in firehol_blocklists.handler(query())["error"]
    assert "max_age_days" in firehol_blocklists.handler(query(max_age_days=True))["error"]
    monkeypatch.delenv("MISP_FIREHOL_LISTS")
    assert "MISP_FIREHOL_LISTS" in firehol_blocklists.handler(query())["error"]
