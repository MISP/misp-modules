from misp_modules.modules.expansion import google_chronicle_associations as module
from tests.chronicle_helpers import BASE, END, PARENT, START, api, check, fields, query


def test_threats():
    row = {
        "threatDisplayName": "Example",
        "id": "a",
        "firstReferenceTime": START,
        "lastReferenceTime": END,
        "alias": [{"associationName": "Other"}],
    }
    with api({"iocAssociations": [row]}, {}) as get:
        (report,) = module.handler(query())["results"]["Object"]
    assert get.call_args.args == (BASE + "/iocAssociations:fetchRelated",)
    params = [c.kwargs["params"] for c in get.call_args_list]
    assert [p["associationType"] for p in params] == ["THREAT_ACTOR", "MALWARE"]
    assert params[0]["ioc"] == PARENT + "/iocs/123"
    assert "Other" in fields(report)["summary"]
    check(report, START, END)


def test_by_id():
    with api({"name": PARENT + "/iocAssociations/id", "type": "MALWARE"}) as get:
        (report,) = module.handler(query("text", "iocAssociations/id"))["results"]["Object"]
    assert get.call_args.args == (BASE + "/iocAssociations/id",)
    check(report)
