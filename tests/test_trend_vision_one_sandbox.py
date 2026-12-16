from misp_modules.modules.expansion import trend_vision_one_sandbox as module
from tests.trend_vision_one_helpers import BASE, END, ID, SHA1, SHA256, START, api, check, fields, query


def test_file_result():
    with api(
        {
            "id": ID,
            "type": "file",
            "digest": {"sha1": SHA1, "sha256": SHA256},
            "arguments": "private",
            "riskLevel": "high",
            "analysisCompletionDateTime": END,
            "detectionNames": ["Example"],
            "threatTypes": ["Test"],
        }
    ) as get:
        report, file = module.handler(query())["results"]["Object"]
    assert get.call_args.args == (BASE + "/v3.0/sandbox/analysisResults/" + ID,)
    assert report["name"] == "sandbox-report"
    assert fields(report)["score"] == "high"
    assert "private" not in str(report)
    assert "Detection: Example" in str(report) and "Threat type: Test" in str(report)
    assert fields(file) == {"sha1": SHA1, "sha256": SHA256}
    assert file["ObjectReference"][0]["referenced_uuid"] == report["uuid"]
    check(report)
    check(file)


def test_url_result():
    with api({"id": "result-1", "url": "https://example.org/", "firstSeen": START, "lastSeen": END}):
        report, url = module.handler(query("text", "result-1"))["results"]["Object"]
    assert fields(url)["url"] == "https://example.org/"
    for obj in report, url:
        check(obj, START, END)


def test_bad_id():
    with api({"id": "another"}) as get:
        assert "error" in module.handler(query("text", "../other"))
        get.assert_not_called()
        assert "error" in module.handler(query())
