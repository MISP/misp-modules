import pytest

from misp_modules.modules.expansion import trend_vision_one_email as module
from tests.trend_vision_one_helpers import BASE, END, START, api, check, fields, query

URL = "https://example.org/a?x=3"
ROW = {
    "mailFromAddresses": ["sender@example.org"],
    "mailToAddresses": ["user@example.org"],
    "mailMsgSubject": "Test",
    "mailMsgId": "<123@example.org>",
    "mailSenderIp": "192.0.2.1",
    "mailUrlsRealLink": [URL, URL],
    "eventTime": 1704067200000,
    "mailWholeHeader": ["private"],
}


@pytest.mark.parametrize(
    "kind,value,key",
    [
        ("email-src", "Sender@example.org", "mailFromAddresses"),
        ("email-dst", "user@example.org", "mailToAddresses"),
        ("url", URL, "mailUrlsRealLink"),
        ("email-message-id", "<123@example.org>", "mailMsgId"),
    ],
)
def test_activity(kind, value, key):
    with api({"items": [ROW, {}]}) as get:
        mail, link = module.handler(query(kind, value))["results"]["Object"]
    assert get.call_args.args == (BASE + "/v3.0/search/emailActivities",)
    assert get.call_args.kwargs["headers"]["TMV1-Query"] == f'{key}:"{value}"'
    assert fields(mail)["ip-src"] == "192.0.2.1" and "private" not in str(mail)
    assert fields(link) == {"url": URL} and link["ObjectReference"][0]["referenced_uuid"] == mail["uuid"]
    check(mail, START, START)
    check(link, START, START)


def test_redacted_ip_and_partial_search():
    row = dict(ROW, mailSenderIp="xx.yy.zz.ww", lastSeen=END)
    with api({"items": [row], "progressRate": 30}):
        mail, link, note = module.handler(query("url", URL))["results"]["Object"]
    assert "ip-src" not in fields(mail) and "incomplete" in fields(note)["text"]
    check(mail, last=END)
    check(link, last=END)


def test_reject_query_syntax():
    with api() as get:
        assert "error" in module.handler(query("email-message-id", 'test"'))
        get.assert_not_called()
