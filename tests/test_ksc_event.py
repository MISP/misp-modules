from misp_modules.modules.expansion import ksc_event as module
from tests.ksc_helpers import END, TIME, UTC, check, fields, query, typed, view


def test_event():
    row = {
        "event_db_id": typed("long", 4294967297),
        "event_type": "GNRL_EV_VIRUS_FOUND",
        "hostname": "internal",
        "KLEVP_EVENT_HOST_NETBIOSNAME": "PC",
        "rise_time": typed("datetime", TIME),
        "registration_time": typed("datetime", END),
        "GNRL_EA_PARAM_5": "Example.Signature",
        "product_name": "KES",
        "GNRL_EA_SEVERITY": 4,
    }
    with view(row) as post:
        sig, report = module.handler(query("counter", "4294967297"))["results"]["Object"]
    params = post.call_args_list[1].kwargs["json"]
    assert params["wstrViewName"] == "EventsSrvViewName" and params["wstrFilter"] == "(event_db_id=4294967297)"
    assert fields(sig)["signature"] == "Example.Signature" and fields(report)["hostname"] == "PC"
    assert fields(report)["endpoint-id"] == "internal"
    assert report["ObjectReference"][0]["referenced_uuid"] == sig["uuid"]
    check(sig, UTC, UTC)
    check(report, UTC, UTC)


def test_other_event():
    row = {
        "event_db_id": typed("long", 2),
        "KLEVP_EVENT_HOST_NETBIOSNAME": "pc",
        "event_type": "KLPRCI_TaskState",
        "GNRL_EA_PARAM_5": "private",
        "registration_time": typed("datetime", END),
    }
    with view(row) as post:
        (report,) = module.handler(query("hostname", "PC"))["results"]["Object"]
    assert post.call_args_list[1].kwargs["json"]["wstrFilter"] == '(KLEVP_EVENT_HOST_NETBIOSNAME="PC")'
    assert "private" not in str(report)
    check(report)
