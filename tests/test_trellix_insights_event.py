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
