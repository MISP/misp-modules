from misp_modules.modules.expansion import google_chronicle_entity_alerts as module
from tests.chronicle_helpers import BASE, SHA, START, api, check, fields, query


def test_counts():
    with api(
        {"alertCounts": [{"rule": "Example", "count": "15"}], "hasMoreAlerts": True, "timeline": {"startTime": START}}
    ) as get:
        report, note = module.handler(query("sha256", SHA))["results"]["Object"]
    assert get.call_args.args == (BASE + ":findEntityAlerts",)
    assert get.call_args.kwargs["params"]["fieldAndValue.valueType"] == "HASH_SHA256"
    assert fields(report)["summary"].endswith("15")
    check(report)
    assert "incomplete" in fields(note)["text"]
