import pytest

from misp_modules.modules.expansion import google_chronicle_ioc as module
from tests.chronicle_helpers import BASE, END, PARENT, SHA, START, api, check, fields, query


@pytest.mark.parametrize(
    "kind,value,field,type_name",
    [
        ("domain", "example.org", "domain", "DOMAIN_NAME"),
        ("ip-dst", "192.0.2.1", "destinationIpAddress", "RESOLVED_IP_ADDRESS"),
        ("sha256", SHA, "hashSha256", "HASH_SHA256"),
    ],
)
def test_match(kind, value, field, type_name):
    row = {
        "name": PARENT + "/iocs/one",
        "artifactIndicator": {field: value},
        "gtiThreatScore": 0,
        "discoveryTime": START,
        "lastUpdateTime": END,
        "verdictInfo": [{"maliciousCount": 2}],
    }
    with api({"iocs": [row, {"artifactIndicator": {}}]}, post=True) as post:
        report, item = module.handler(query(kind, value))["results"]["Object"]
    assert post.call_args.args == (BASE + "/iocs:find",)
    assert post.call_args.kwargs["json"] == {"fieldAndValue": [{"value": value, "valueType": type_name}]}
    assert fields(report)["case-number"] == "one" and "gtiThreatScore: 0" in fields(report)["summary"]
    assert report["uuid"] == item["ObjectReference"][0]["referenced_uuid"]
    check(item, START)
    check(report, START)


def test_by_id():
    with api({"name": PARENT + "/iocs/123", "artifactIndicator": {"url": "https://example.org/"}}) as get:
        report, item = module.handler(query())["results"]["Object"]
    assert get.call_args.args == (BASE + "/iocs/123",)
    assert fields(item)["url"] == "https://example.org/"
    check(report)
