from misp_modules.modules.expansion import sophos_detection as module
from tests.sophos_helpers import SOURCE, api, check_window, fields, query


def response(row):
    return {"data": {"detectionRetrieveById": {"status": "OK", "alerts": {"list": [row]}}}}


def test_detection_window_and_links():
    row = {
        "id": SOURCE,
        "status": "OPEN",
        "metadata": {"title": "Example", "severity": 0},
        "events_metadata": {
            "began_at": {"seconds": 100, "nanos": 123456789},
            "ended_at": {"seconds": 150, "nanos": 0},
            "first_event_id": "rn:first",
            "last_event_id": "rn:last",
        },
        "attack_technique_ids": ["T1001"],
    }
    with api(response(row)) as send:
        pattern, first, last, report = module.handler(query())["results"]["Object"]
    assert send.call_args.args == ("POST", "https://api.taegis.sophos.com/graphql")
    assert send.call_args.kwargs["json"]["variables"] == {"input": {"iDs": [SOURCE]}}
    assert fields(pattern)["id"] == "T1001" and fields(report)["summary"] == "Severity 0"
    assert fields(last)["id"] == "rn:last"
    start = "1970-01-01T00:01:40.123456+00:00"
    end = "1970-01-01T00:02:30+00:00"
    check_window(first, start, start)
    check_window(last, end, end)
    check_window(report, start, end)
    assert len(report["ObjectReference"]) == 4


def test_detection_creation_time_does_not_date_event_references():
    row = {
        "id": SOURCE,
        "metadata": {"created_at": {"seconds": 150, "nanos": 0}},
        "events_metadata": {"first_event_id": "rn:first", "last_event_id": "rn:last"},
    }
    with api(response(row)):
        first, last, report = module.handler(query())["results"]["Object"]
    check_window(report, "1970-01-01T00:02:30+00:00", "1970-01-01T00:02:30+00:00")
    check_window(first, None, None)
    check_window(last, None, None)


def test_single_event_with_only_end_time():
    row = {
        "id": SOURCE,
        "events_metadata": {
            "first_event_id": "rn:only",
            "last_event_id": "rn:only",
            "ended_at": {"seconds": 150, "nanos": 0},
        },
    }
    with api(response(row)):
        event, report = module.handler(query())["results"]["Object"]
    end = "1970-01-01T00:02:30+00:00"
    check_window(event, end, end)
    check_window(report, None, end)


def test_metadata_only_and_rpc_error():
    with api(response({"id": "det-1", "metadata": {"first_seen_at": {"seconds": 1, "nanos": 0}}})):
        (report,) = module.handler(query("text", "det-1"))["results"]["Object"]
    check_window(report, "1970-01-01T00:00:01+00:00", None)
    with api({"data": {"detectionRetrieveById": {"status": "INVALID_REQUEST"}}}):
        assert "error" in module.handler(query())


def test_invalid_timestamp():
    row = {"id": SOURCE, "events_metadata": {"began_at": {"seconds": 10**30, "nanos": 0}}}
    with api(response(row)):
        assert "error" in module.handler(query())
