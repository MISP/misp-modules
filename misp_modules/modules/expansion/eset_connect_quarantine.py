from email.utils import getaddresses

from misp_modules.lib import eset_connect as eset

moduleconfig = eset.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["uuid", "email-message-id"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "email", "file"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "ESET Connect Quarantined Object",
    "description": "Look up quarantined items by object UUID or exact email Message-ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "ESET Connect API read access"],
    "features": (
        "Reads email metadata and file or attachment hashes. It excludes message bodies and headers and never downloads"
        " or releases content."
    ),
    "references": [
        "https://help.eset.com/protect_cloud/en-US/eset_connect.html",
        "https://help.eset.com/eset_connect/en-US/quarantine_management_v1_quarantined-objects_objectUuid_get.html",
    ],
    "input": "uuid, email-message-id",
    "output": "Returns email and file objects.",
}


def _objects(row):
    times = eset.window(row, row.get("quarantineTime"), row.get("quarantineTime"))
    comment = f"ESET quarantine {row['uuid']}"
    if row.get("quarantineReason"):
        comment += f" ({row['quarantineReason']})"
    mail = row.get("email") or {}
    fields = [("message-id", mail.get("internetMessageId")), ("subject", mail.get("subject"))]
    for key in ("from", "to", "cc"):
        if mail.get(key):
            fields.extend((key, address) for _, address in getaddresses([mail[key]]) if address)
    message = None
    if any(v for k, v in fields if k != "cc"):
        message = eset.make_object(
            "email", fields + [("ip-src", mail.get("senderIpAddress"))], eset.window(mail, *times), comment
        )
        yield message
    has_attachment = False
    for attachment in mail.get("attachments") or []:
        file = eset.file_object(attachment, times, comment)
        if file is not None:
            has_attachment = True
            if message is not None:
                file.add_reference(message.uuid, "attachment-of")
            yield file
    file = eset.file_object(row.get("file") or {}, times, comment)
    if file is not None:
        yield file
    elif message is None and not has_attachment:
        yield eset.make_object("annotation", [("text", comment)], times)


def _lookup(client, kind, value):
    path = "/v1/quarantined-objects"
    if kind == "uuid":
        yield from _objects(client.detail(path, "object", value))
    else:
        for row in client.pages(path, "objects", **{"filter.emailInternetMessageId": value}):
            if (row.get("email") or {}).get("internetMessageId") == value:
                yield from _objects(row)


def handler(q=False):
    return eset.expand(q, mispattributes["input"], "quarantine-management", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
