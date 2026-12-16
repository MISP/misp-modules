from misp_modules.modules.expansion import trellix_insights_campaign as module
from tests.trellix_helpers import END, ID, TIME, api, check, fields, query


def test_campaign_and_indicators():
    campaign = {"id": ID, "attributes": {"name": "Example", "updated-on": TIME}}
    values = [
        ("md5", "a" * 32),
        ("ip", "192.0.2.1"),
        ("domain", "example.org"),
        ("url", "https://example.org"),
        ("mutex", "test"),
    ]
    rows = [{"attributes": {"type": k, "value": v}} for k, v in values]
    rows[0]["attributes"]["last-seen"] = END
    with api({"data": campaign}, {"data": rows}) as send:
        *objects, report = module.handler(query())["results"]["Object"]
    assert send.call_args.kwargs["params"]["filter[campaign][id]"] == ID
    assert send.call_args.args[1].endswith("/insights/v2/iocs")
    assert fields(report)["title"] == "Example"
    assert [o["name"] for o in objects] == ["file", "domain-ip", "domain-ip", "url", "mutex"]
    assert {o["uuid"] for o in objects} <= {r["referenced_uuid"] for r in report["ObjectReference"]}
    check(report)
    check(objects[0], last=END)


def test_exact_name():
    row = {"id": ID, "attributes": {"name": "Example"}}
    with api({"data": [row, {"attributes": {"name": "ExampleTwo"}}]}, {"data": []}) as send:
        (report,) = module.handler(query("campaign-name", "Example"))["results"]["Object"]
    assert send.call_args_list[1].kwargs["params"]["filter[name][eq]"] == "Example"
    assert fields(report)["title"] == "Example"
    with api({"data": [row, row]}):
        assert "error" in module.handler(query("campaign-name", "Example"))
