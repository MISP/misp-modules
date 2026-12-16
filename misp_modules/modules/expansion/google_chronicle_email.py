from misp_modules.lib import google_chronicle as gc

moduleconfig = gc.CONFIG
mispattributes = {
    "topics": ["Audit logs", "Email and phishing"],
    "input": ["email-src", "email-dst", "email-message-id"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "email"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Email",
    "description": "Find Chronicle email observations by sender, recipient or Message-ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Extracts sender, direct recipients, message ID and subject lines from matching UDM events. Blind recipients,"
        " headers and body content are excluded."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/udmSearch"
    ],
    "input": "email-src, email-dst, email-message-id",
    "output": "Linked MISP objects (annotation, email).",
}

FIELDS = {"email-src": "from", "email-dst": "to", "email-message-id": "mailId"}


def _lookup(client, kind, value):
    if any(c in value for c in ('"', "\\", "*")):
        raise ValueError
    field = FIELDS[kind]
    # Search paths use UDM names, while Event JSON uses lower camel case.
    if field == "mailId":
        query = f'network.email.mail_id = "{value}"'
    else:
        query = f'network.email.{field} = "{value}" nocase'
    data = client.request(":udmSearch", dict(gc.interval(), query=query, limit=50))
    client.partial = bool(data.get("moreDataAvailable"))
    for event in gc.rows(data, "events"):
        udm = event["udm"]
        mail = (udm.get("network") or {}).get("email") or {}
        if field == "mailId":
            if mail.get(field) != value:
                continue
        else:
            candidates = (mail.get("to") or []) if field == "to" else [mail.get("from")]
            if not any(addr and addr.casefold() == value.casefold() for addr in candidates):
                continue
        fields = [("message-id", mail.get("mailId")), ("from", mail.get("from"))]
        fields.extend(("to", address) for address in mail.get("to") or [])
        fields.extend(("subject", subject) for subject in mail.get("subject") or [])
        metadata = udm.get("metadata") or {}
        yield gc.obj("email", fields, gc.seen(mail, metadata, point=metadata.get("eventTimestamp")))


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
