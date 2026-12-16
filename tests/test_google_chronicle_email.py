import pytest

from misp_modules.modules.expansion import google_chronicle_email as module
from tests.chronicle_helpers import START, api, check, fields, query


@pytest.mark.parametrize(
    "kind,value,field",
    [
        ("email-src", "sender@example.org", "from"),
        ("email-dst", "user@example.org", "to"),
        ("email-message-id", "<id@example.org>", "mail_id"),
    ],
)
def test_email(kind, value, field):
    mail = {
        "from": "Sender@example.org",
        "to": ["user@example.org"],
        "mailId": "<id@example.org>",
        "subject": ["Test"],
        "bcc": ["private"],
    }
    udm = {"metadata": {"eventTimestamp": START}, "network": {"email": mail}}
    with api({"events": [{"udm": udm}, {"udm": {}}]}) as get:
        (item,) = module.handler(query(kind, value))["results"]["Object"]
    modifier = "" if field == "mail_id" else " nocase"
    assert get.call_args.kwargs["params"]["query"] == f'network.email.{field} = "{value}"{modifier}'
    assert fields(item)["subject"] == "Test" and "private" not in str(item)
    check(item, START, START)


def test_literal():
    with api() as get:
        assert "error" in module.handler(query("email-message-id", 'a"'))
        get.assert_not_called()


def test_message_id_remains_case_sensitive():
    udm = {"network": {"email": {"mailId": "<A@example.org>"}}}
    with api({"events": [{"udm": udm}]}):
        (note,) = module.handler(query("email-message-id", "<a@example.org>"))["results"]["Object"]
    assert "No matching" in fields(note)["text"]
