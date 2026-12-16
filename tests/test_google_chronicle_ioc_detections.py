from misp_modules.modules.expansion import google_chronicle_ioc_detections as module
from tests.chronicle_helpers import ALPHA, START, api, check, fields, query


def test_detection_pages():
    row = {"detectionId": "one", "assetIp": "192.0.2.1", "detectionTime": START, "userId": "private", "icScore": 0}
    with api({"nextPageToken": "two"}, {"detections": [row]}) as get:
        (report,) = module.handler(query())["results"]["Object"]
    assert get.call_args.args == (ALPHA + "/iocs/123:searchCuratedDetectionsForIoc",)
    params = get.call_args.kwargs["params"]
    assert params["pageToken"] == "two" and "timestampRange.startTime" in params
    assert "private" not in str(report) and fields(report)["ip"] == "192.0.2.1"
    check(report, START, START)
