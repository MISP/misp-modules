from misp_modules.modules.expansion import trellix_insights_event as module
from tests.trellix_helpers import ID, TIME, UTC, api, check, fields, query


def test_execution():
    row = {
        "exec-uid": "one",
        "md5": "a" * 32,
        "campaign-id": ID,
        "timestamp": TIME,
        "customer-details": {"ma-id": "agent", "epo-tenant-id": "private"},
    }
    with api({"data": [{"attributes": row}]}) as send:
        file, report = module.handler(query("md5", "a" * 32))["results"]["Object"]
    assert send.call_args.args[1].endswith("/insights/v2/events")
    assert send.call_args.kwargs["params"]["filter[artefact_type][eq]"] == "md5"
    assert fields(report)["endpoint-id"] == "agent" and "private" not in str(report)
    assert report["ObjectReference"][0]["referenced_uuid"] == file["uuid"]
    check(file, UTC, UTC)
    check(report, UTC, UTC)


def test_campaign_filter():
    row = {"exec-uid": "two", "campaign-id": ID}
    with api({"data": [{"attributes": row}]}) as send:
        (report,) = module.handler(query())["results"]["Object"]
    assert send.call_args.kwargs["params"]["filter[campaign_id][eq]"] == ID
    check(report)


def test_flat_events():
    # Trellix Insights CDF Guide, page 22. SHA-256 is only present in iocs.
    row = {
        "id": 7767559,
        "exec_uid": "7889542aef0511edb548063f59524e99",
        "timestamp": "2023-05-10T07:35:06.000Z",
        "customer_details": {"ma_id": "agent", "epo_server_id": "server-private", "epo_tenant_id": "tenant-private"},
        "md5": "a" * 32,
        "campaign_id": ID,
        "iocs": [
            {"type": "md5", "value": "a" * 32},
            {"type": "sha1", "value": "b" * 40},
            {"type": "sha256", "value": "C" * 64},
        ],
    }
    with api({"events": [row], "metadata": {"totalRecords": 1, "nextOffset": "end"}}) as send:
        file, report = module.handler(query("sha256", "c" * 64))["results"]["Object"]
    assert send.call_count == 2
    assert fields(file) == {"md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64}
    assert len(file["Attribute"]) == 3
    assert fields(report)["id"] == row["exec_uid"]
    assert fields(report)["endpoint-id"] == "agent"
    assert ID in fields(report)["comment"] and "private" not in str(report)
    assert report["ObjectReference"][0]["referenced_uuid"] == file["uuid"]
    for obj in (file, report):
        check(obj, "2023-05-10T07:35:06+00:00", "2023-05-10T07:35:06+00:00")


def test_flat_event_pagination():
    first = {
        "events": [{"exec_uid": "other", "campaign_id": "33d8aaef-8bf2-4aa9-807e-7cc6e3b424d7"}],
        "metadata": {"nextOffset": "opaque+offset"},
    }
    second = {
        "events": [{"exec_uid": "match", "campaign_id": ID, "timestamp": TIME}],
        "metadata": {"nextOffset": "end"},
    }
    with api(first, second) as send:
        (report,) = module.handler(query())["results"]["Object"]
    assert fields(report)["id"] == "match"
    check(report, UTC, UTC)
    assert send.call_args.kwargs["params"] == {
        "filter[campaign_id][eq]": ID,
        "page[limit]": 25,
        "page[offset]": "opaque+offset",
    }


def test_repeated_event_offset():
    page = {"events": [], "metadata": {"nextOffset": "same"}}
    with api(page, page):
        assert "offset" in module.handler(query())["error"]


def test_missing_hash_is_not_a_match():
    with api(
        {
            "events": [{"exec_uid": "other", "iocs": [{"type": "domain", "value": "example.org"}]}],
            "metadata": {"nextOffset": "end"},
        }
    ):
        (note,) = module.handler(query("md5", "a" * 32))["results"]["Object"]
    assert note["name"] == "annotation"


def test_conflicting_digests():
    row = {"exec_uid": "one", "md5": "a" * 32, "iocs": [{"type": "md5", "value": "b" * 32}]}
    with api({"events": [row], "metadata": {"nextOffset": "end"}}):
        assert "Conflicting" in module.handler(query("md5", "a" * 32))["error"]
