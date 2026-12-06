import base64
import json
from email.message import EmailMessage
from unittest.mock import patch

from misp_modules.modules.expansion import outlook_msg
from misp_modules.modules.import_mod import email_import

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
MSG = outlook_msg.OLE_MAGIC + b"synthetic Outlook message"


def query(data=MSG, **config):
    return json.dumps(
        {
            "attribute": {
                "type": "attachment",
                "uuid": UUID,
                "value": "message.msg",
                "data": base64.b64encode(data).decode(),
                "last_seen": "2023-11-14T22:13:20Z",
            },
            "config": config,
        }
    )


def test_reuses_email_parsing_preserves_evidence_and_links_attachment(monkeypatch):
    eml = EmailMessage()
    eml["From"] = "sender@example.org"
    eml["To"] = "recipient@example.org"
    eml["Subject"] = "Example"
    eml.set_content("See https://example.org/ref")
    monkeypatch.setattr(email_import.EMailObject, "_msg_to_eml", lambda self, data: eml)
    result = outlook_msg.handler(query(extract_urls=True))["results"]
    msg, url = result["Object"]
    assert msg["name"] == "email" and url["name"] == "url"
    assert msg["last_seen"] == "2023-11-14T22:13:20+00:00"
    assert any(r["referenced_uuid"] == UUID for r in msg["ObjectReference"])
    original = next(a for a in msg["Attribute"] if a["object_relation"] == "msg")
    assert base64.b64decode(original["data"]) == MSG


def test_rejects_non_outlook_before_calling_importer():
    with patch.object(outlook_msg, "import_email") as handler:
        assert "container header" in outlook_msg.handler(query(b"Subject: hi"))["error"]
    handler.assert_not_called()


def test_rejects_compound_file_without_original_msg():
    with patch.object(
        outlook_msg, "import_email", return_value={"results": {"Object": [{"name": "email", "Attribute": []}]}}
    ):
        assert "supported Outlook MSG" in outlook_msg.handler(query())["error"]
