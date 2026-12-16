from misp_modules.modules.expansion import eset_connect_applications as module
from tests.eset_connect_helpers import ID, SOURCE, TIME, UTC, api, check, fields, query


def test_inventory():
    app = {"uuid": ID, "displayName": "Editor", "publisherDisplayName": "Publisher", "version": {"name": "1.0"}}
    with api(
        {"applications": [app], "nextPageToken": "two"},
        {"applications": [{"uuid": SOURCE, "displayName": "Other", "first_seen": TIME}]},
    ) as send:
        first, second = module.handler(query())["results"]["Object"]
    assert send.call_args.args[1].endswith(f"/v1/devices/{ID}/applications")
    assert send.call_args.kwargs["params"]["pageToken"] == "two"
    assert fields(first) == {"name": "Editor", "vendor": "Publisher", "version": "1.0"}
    check(first)
    check(second, UTC)


def test_empty_inventory():
    with api({"applications": []}):
        assert module.handler(query())["results"]["Object"][0]["name"] == "annotation"
