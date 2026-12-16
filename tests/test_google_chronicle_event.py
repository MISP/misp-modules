from misp_modules.modules.expansion import google_chronicle_event as module
from tests.chronicle_helpers import BASE, PARENT, START, api, check, fields, query


def test_event():
    udm = {"metadata": {"eventTimestamp": START, "eventType": "NETWORK_CONNECTION"}, "src": {"ip": ["192.0.2.1"]}}
    with api({"name": PARENT + "/events/a%2Fb%2B%3D", "udm": udm}) as get:
        report, ip = module.handler(query("text", "a/b+="))["results"]["Object"]
    assert get.call_args.args == (BASE + "/events/a%2Fb%2B%3D",)
    assert fields(ip)["ip"] == "192.0.2.1"
    check(report, START, START)


def test_enrichment():
    data = {
        "udm": {"metadata": {"eventType": "TEST"}},
        "udmEnrichedFields": {"field": {"sources": [{"displayName": "Example", "entity": "private"}]}},
    }
    with api(data) as get:
        (report,) = module.handler(query("text", "enriched/abc"))["results"]["Object"]
    assert get.call_args.args == (BASE + "/events/abc:fetchEnrichedEvent",)
    assert "Example" in report["comment"] and "private" not in str(report)
    check(report)
