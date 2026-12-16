from misp_modules.modules.expansion import bitdefender_exchange_quarantine as module
from tests.gravityzone_helpers import BASE, END, ID, OTHER, START, api, check, fields, page, query


def test_exchange_metadata():
    mail = {
        "senderEmail": "a@example.org",
        "senderIP": "192.0.2.1",
        "recipients": ["b@example.org", "c@example.org"],
        "subject": "Test",
        "realRecipients": ["private@example.org"],
        "firstSeen": START,
    }
    item = dict(id=ID, threatName="Example", quarantinedOn=END, details={"email": mail})
    with api(page(item, dict(item, id=OTHER, threatName="Example2"))) as post:
        email, signature = module.handler(query("text", "Example"))["results"]["Object"]
    assert post.call_args.args[0] == BASE + "/v1.0/jsonrpc/quarantine/exchange"
    request = post.call_args.kwargs["json"]
    assert request["method"] == "getQuarantineItemsList" and request["params"]["filters"] == {"threatName": "Example"}
    assert fields(email)["ip-src"] == "192.0.2.1" and fields(email)["from"] == "a@example.org"
    assert [a["value"] for a in email["Attribute"] if a["object_relation"] == "to"] == mail["recipients"]
    assert "private" not in str(email)
    assert signature["ObjectReference"][0]["referenced_uuid"] == email["uuid"]
    check(email, START)
    check(signature, END, END)


def test_sender_ip_without_headers():
    mail = {"senderIP": "192.0.2.1", "senderEmail": "", "subject": "", "recipients": [], "firstSeen": START}
    item = dict(id=ID, threatName="Example", quarantinedOn=END, details={"email": mail})
    with api(page(item)):
        sender, signature = module.handler(query("text", "Example"))["results"]["Object"]
    assert sender["name"] == "ip-port" and sender["name"] in module.introspection()["objects"]
    assert fields(sender) == {"ip-src": "192.0.2.1"}
    assert signature["ObjectReference"][0]["referenced_uuid"] == sender["uuid"]
    check(sender, START)
    check(signature, END, END)


def test_signature_only():
    with api(page(dict(id=ID, threatName="Threat", details={}))):
        (sig,) = module.handler(query("text", "Threat"))["results"]["Object"]
    assert fields(sig)["signature"] == "Threat"
    check(sig)


def test_invalid_search():
    with api() as post:
        assert "error" in module.handler(query("text", "*"))
        post.assert_not_called()
