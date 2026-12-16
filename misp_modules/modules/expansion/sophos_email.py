from ipaddress import ip_address

from misp_modules.lib import sophos

moduleconfig = sophos.CONFIG
mispattributes = {
    "topics": ["Email and phishing"],
    "input": ["email-src", "email-dst", "email-subject", "email-attachment", "uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "email", "file"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Sophos Email Quarantine",
    "description": "Find quarantined email by sender, recipient, subject, attachment name or Sophos email UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Sophos tenant service principal"],
    "features": (
        "Checks exact matches in the past seven days of standard quarantine. Only message and attachment metadata are"
        " retrieved."
    ),
    "references": ["https://developer.sophos.com/email-quarantine/"],
    "input": "email-src, email-dst, email-subject, email-attachment, uuid",
    "output": "Returns email and linked file objects.",
}


FILTERS = {
    "email-src": "fromContains",
    "email-dst": "toContains",
    "email-subject": "subjectContains",
    "email-attachment": "attachmentNameContains",
    "uuid": "id",
}


def _address(item):
    return f"{item['localAddress']}@{item['domainAddress']}" if item else None


def _lookup(tenant, kind, value):
    rows = tenant.pages(
        "/email/v1/quarantine/messages/search",
        search=True,
        beginDate=sophos.utc_days_ago(7),
        endDate=sophos.utc_days_ago(0),
        filter={FILTERS[kind]: value},
    )
    for row in rows:
        sender = _address(row.get("from"))
        envelope = _address(row.get("envelopeSender"))
        recipients = [_address(item) for item in row.get("to", [])]
        attachments = sophos.records((row.get("attachments") or {}).get("items", []))
        candidates = {
            "uuid": [row["id"]],
            "email-subject": [row.get("subject")],
            "email-src": [sender, envelope],
            "email-dst": [*recipients, row.get("forRecipient")],
            "email-attachment": [item.get("name") for item in attachments],
        }
        if not any(item and item.casefold() == value.casefold() for item in candidates[kind]):
            continue
        first, last = row.get("receivedAt"), row.get("quarantinedAt")
        fields = [
            ("from", sender or envelope),
            ("subject", row.get("subject")),
            ("message-id", row.get("mimeMessageId")),
        ]
        if row.get("clientIp"):
            fields.append(("ip-src", str(ip_address(row["clientIp"]))))
        fields.extend(("to", address) for address in dict.fromkeys([*recipients, row.get("forRecipient")]))
        comment = f"Sophos quarantine {row['id']} ({row.get('reason', 'unspecified')})"
        message = sophos.make_object("email", fields, first, last, comment)
        for item in attachments:
            if not item.get("name"):
                continue
            details = [("filename", item["name"]), ("size-in-bytes", item.get("sizeInBytes"))]
            file_obj = sophos.make_object("file", details, first, last)
            message.add_reference(file_obj.uuid, "contains")
            yield file_obj
        yield message


def handler(q=False):
    return sophos.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
