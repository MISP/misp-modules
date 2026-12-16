import pytest

from misp_modules.modules.expansion import trend_vision_one_suspicious_object as module
from tests.trend_vision_one_helpers import BASE, END, SHA1, SHA256, START, api, check, fields, query


def test_local_match_does_not_send_input_or_expose_other_records():
    row = {
        "type": "fileSha256",
        "fileSha256": SHA256,
        "scanAction": "log",
        "riskLevel": "high",
        "inExceptionList": False,
        "lastModifiedDateTime": START,
        "expiredDateTime": END,
        "description": "private",
    }
    with api(
        {"items": [{"type": "domain", "domain": "other.org", "riskLevel": "private"}], "nextLink": "?page=2"},
        {"items": [row]},
    ) as get:
        (note,) = module.handler(query("sha256", SHA256.upper()))["results"]["Object"]
    assert get.call_args_list[0].args == (BASE + "/v3.0/threatintel/suspiciousObjects",)
    assert SHA256 not in str(get.call_args_list)
    text = fields(note)["text"]
    assert "high" in text and "log" in text and "In exception list: False" in text
    assert END in text and "private" not in text
    check(note)


@pytest.mark.parametrize(
    "kind,value,key,raw",
    [
        ("sha1", SHA1, "fileSha1", SHA1.upper()),
        ("domain", "EXAMPLE.org", "domain", "example.org"),
        ("ip-src", "192.0.2.1", "ip", "192.0.2.1"),
        ("ip-dst", "2001:db8::1", "ip", "2001:db8:0::1"),
        ("email-src", "User@example.org", "senderMailAddress", "user@example.org"),
        ("url", "https://example.org/A", "url", "https://example.org/A"),
    ],
)
def test_match(kind, value, key, raw):
    with api({"items": [{"type": key, "value": raw, "lastSeenDateTime": END}]}):
        (note,) = module.handler(query(kind, value))["results"]["Object"]
    assert "Listed" in fields(note)["text"]
    check(note, last=END)


def test_url_path_case_and_invalid_type():
    with api({"items": [{"url": "https://example.org/A"}, {"type": "domain", "url": "https://example.org/a"}]}):
        (note,) = module.handler(query("url", "https://example.org/a"))["results"]["Object"]
    assert "No matching" in fields(note)["text"]
