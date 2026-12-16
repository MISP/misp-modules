from misp_modules.modules.expansion import eset_connect_quarantine as module
from tests.eset_connect_helpers import END, ID, TIME, UTC, api, check, fields, query


def test_quarantine_file():
    row = dict(uuid=ID, quarantineTime=TIME, file={"path": "/sample", "hashSha1": "a" * 40})
    with api({"object": row}) as send:
        (file,) = module.handler(query())["results"]["Object"]
    assert send.call_args.args == ("GET", f"https://eu.quarantine-management.eset.systems/v1/quarantined-objects/{ID}")
    assert fields(file)["sha1"] == "a" * 40
    check(file, UTC, UTC)


def test_email():
    mid = "<sample@example.org>"
    mail = {
        "internetMessageId": mid,
        "subject": "Test",
        "from": "Test <sender@example.org>",
        "to": "to@example.org",
        "headers": ["private"],
        "attachments": [{"hashSha2256": "B" * 64}],
    }
    row = dict(uuid=ID, email=mail, first_seen=TIME, last_seen=END)
    with api({"objects": [row, {"email": {"internetMessageId": "different"}}]}) as send:
        message, attachment = module.handler(query("email-message-id", mid))["results"]["Object"]
    assert send.call_args.kwargs["params"]["filter.emailInternetMessageId"] == mid
    assert fields(message)["from"] == "sender@example.org" and "private" not in str(message)
    assert fields(attachment)["sha256"] == "b" * 64
    assert attachment["ObjectReference"][0]["referenced_uuid"] == message["uuid"]
    check(message, UTC, END)
    check(attachment, UTC, END)


def test_metadata_only():
    row = dict(uuid=ID, quarantineTime=TIME, email={"attachments": [{}]})
    with api({"object": row}):
        (note,) = module.handler(query())["results"]["Object"]
    assert note["name"] == "annotation" and ID in fields(note)["text"]
    check(note, UTC, UTC)


def test_region():
    with api() as send:
        assert "error" in module.handler(query().replace("EU", "jpn"))
        send.assert_not_called()
