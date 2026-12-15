import pytest

from misp_modules.modules.expansion import sophos_email as module
from tests.sophos_helpers import REGION, SOURCE, TIME, api, check_window, fields, query


@pytest.mark.parametrize(
    "kind,value,key",
    [
        ("email-src", "sender@example.org", "fromContains"),
        ("email-dst", "to@example.org", "toContains"),
        ("email-subject", "Subject", "subjectContains"),
        ("email-attachment", "sample.pdf", "attachmentNameContains"),
        ("uuid", SOURCE, "id"),
    ],
)
def test_message(kind, value, key):
    row = {
        "id": SOURCE,
        "from": {"localAddress": "sender", "domainAddress": "example.org"},
        "forRecipient": "to@example.org",
        "subject": "Subject",
        "mimeMessageId": "<a@example.org>",
        "receivedAt": "2026-02-01T04:05:01Z",
        "quarantinedAt": TIME,
        "attachments": {"items": [{"name": "sample.pdf", "sizeInBytes": 140}]},
    }
    with api({"items": [], "pages": {"nextKey": "p2"}}, {"items": [row], "pages": {}}) as send:
        file_obj, email = module.handler(query(kind, value))["results"]["Object"]
    assert send.call_args.args == ("POST", REGION + "/email/v1/quarantine/messages/search")
    body = send.call_args.kwargs["json"]
    assert body["filter"] == {key: value} and body["pageFromKey"] == "p2"
    assert body["beginDate"] < body["endDate"]
    assert fields(email)["message-id"] == "<a@example.org>" and fields(email)["to"] == "to@example.org"
    assert fields(file_obj)["filename"] == "sample.pdf"
    assert email["ObjectReference"][0]["referenced_uuid"] == file_obj["uuid"]
    for obj in (email, file_obj):
        check_window(obj, first="2026-02-01T04:05:01+00:00")


def test_exact_subject_and_no_files():
    with api(
        {
            "items": [{"id": SOURCE, "subject": "AB"}, {"id": SOURCE, "subject": "A", "attachments": {"total": 0}}],
            "pages": {},
        }
    ):
        (obj,) = module.handler(query("email-subject", "A"))["results"]["Object"]
    assert obj["name"] == "email" and fields(obj)["subject"] == "A"
    check_window(obj, None, None)
