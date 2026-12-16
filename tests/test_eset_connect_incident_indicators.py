from misp_modules.modules.expansion import eset_connect_incident_indicators as module
from tests.eset_connect_helpers import END, ID, SOURCE, TIME, UTC, api, check, fields, query


def test_incident_pages():
    first = {
        "uuid": SOURCE,
        "@timestamp": TIME,
        "threat": {"indicator": {"first_seen": TIME, "last_seen": END, "ip": "192.0.2.1"}},
    }
    second = {"uuid": ID, "threat": {"enrichments": [{"indicator": {"name": "Sample", "first_seen": TIME}}]}}
    with api({"indicators": [first], "nextPageToken": "a+b"}, {"indicators": [second]}) as send:
        report, ip, other, note = module.handler(query())["results"]["Object"]
    assert fields(report)["id"] == SOURCE
    assert fields(ip)["ip"] == "192.0.2.1"
    assert fields(note)["text"] == "Sample"
    check(report, UTC, UTC)
    check(ip, UTC, END)
    check(other)
    check(note, UTC)
    for call in send.call_args_list[1:]:
        assert call.args[1].endswith(f"/v3/incidents/{ID}/indicators")
        assert call.kwargs["params"]["view"] == "INDICATOR_VIEW_FULL"


def test_empty_incident():
    with api({"indicators": []}):
        assert module.handler(query())["results"]["Object"][0]["name"] == "annotation"
