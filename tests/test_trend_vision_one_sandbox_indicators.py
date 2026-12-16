from misp_modules.modules.expansion import trend_vision_one_sandbox_indicators as module
from tests.trend_vision_one_helpers import BASE, END, ID, SHA1, START, api, check, fields, query


def test_independent_observations_and_shared_root_across_pages():
    path = BASE + "/v3.0/sandbox/analysisResults/" + ID + "/suspiciousObjects"
    one = {
        "rootSha1": SHA1,
        "ip": "192.0.2.1",
        "riskLevel": "high",
        "analysisCompletionDateTime": END,
        "expiredDateTime": END,
    }
    two = {"rootSha1": SHA1.upper(), "type": "domain", "value": "Example.org", "firstSeen": START, "lastSeen": END}
    with api({"items": [one], "nextLink": path + "?page=2"}, {"items": [two]}) as get:
        root, ip, domain = module.handler(query())["results"]["Object"]
    assert get.call_args_list[0].args == (path,)
    assert fields(root) == {"sha1": SHA1}
    assert fields(ip) == {"ip-src": "192.0.2.1"}
    assert "high" in ip["comment"]
    assert fields(domain) == {"domain": "example.org"}
    for obj in ip, domain:
        assert obj["ObjectReference"][0]["referenced_uuid"] == root["uuid"]
    check(root)
    check(ip)
    check(domain, START, END)


def test_skip_redactions_and_unsupported_records():
    with api(
        {
            "items": [
                {"ip": "x.x.x.x", "rootSha1": SHA1},
                {"type": "unknown", "value": "private"},
                {"senderMailAddress": "test@example.org"},
            ]
        }
    ):
        (email,) = module.handler(query("text", "result-2"))["results"]["Object"]
    assert fields(email) == {"from": "test@example.org"}
    check(email)


def test_invalid_result_id():
    with api() as get:
        assert "error" in module.handler(query("text", "id?x=3"))
        get.assert_not_called()
