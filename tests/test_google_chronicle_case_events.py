import pytest

from misp_modules.modules.expansion import google_chronicle_case_events as module
from tests.chronicle_helpers import ALPHA, PARENT, START, api, check, fields, query


@pytest.mark.parametrize("value,path", [("123", "/cases/123/events"), ("123/abc", "/cases/123/detections/abc/events")])
def test_event(value, path):
    row = {
        "name": PARENT + "/cases/123/events/1",
        "event": {"metadata": {"eventTimestamp": START, "eventType": "TEST"}, "target": {"hostname": "pc"}},
        "sources": [{"name": "private"}],
    }
    with api({"caseEvents": [row]}) as get:
        report, device = module.handler(query("text", value))["results"]["Object"]
    assert get.call_args.args == (ALPHA + path,)
    assert fields(device)["name"] == "pc" and "private" not in str(report)
    check(device, START, START)
