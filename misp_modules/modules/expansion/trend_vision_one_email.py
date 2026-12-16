from misp_modules.lib import trend_vision_one as v1

moduleconfig = v1.CONFIG
mispattributes = {
    "topics": ["Email and phishing", "URLs and web archives"],
    "input": ["email-src", "email-dst", "email-message-id", "url"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "email", "url"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "TrendAI Vision One Email Activity",
    "description": "Find Vision One email activity by sender, recipient, Message-ID or destination URL.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "TrendAI Vision One API read access"],
    "features": (
        "Checks the exact value in each matching message. Real links become URL objects linked to the email. Results"
        " omit message bodies, raw headers and mailbox identifiers."
    ),
    "references": [
        "https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/detection-and-response",
        "https://github.com/trendmicro/tm-v1-schema/blob/main/doc/Email%20Activity%20Data.yaml",
        "https://github.com/trendmicro/tm-v1-api-mockup/tree/main/src/main/resources/mappings/xdr/v3/search",
    ],
    "input": "email-src, email-dst, email-message-id, url",
    "output": "Linked MISP objects (email, url).",
}

FIELDS = {
    "email-src": "mailFromAddresses",
    "email-dst": "mailToAddresses",
    "email-message-id": "mailMsgId",
    "url": "mailUrlsRealLink",
}


def _lookup(client, kind, value):
    if any(c in value for c in ('"', "\\", "*")):
        raise v1.VisionOneError("Use a literal email search value without quotes, backslashes or wildcards.")
    field = FIELDS[kind]
    for row in client.items("search/emailActivities", query=f'{field}:"{value}"', mode="default", top=100):
        candidates = v1.values(row.get(field))
        if kind in ("email-src", "email-dst"):
            if not any(addr.casefold() == value.casefold() for addr in candidates):
                continue
        elif value not in candidates:
            continue
        times = v1.window(row, row.get("eventTimeDT") or row.get("eventTime"))
        fields = [("subject", row.get("mailMsgSubject")), ("message-id", row.get("mailMsgId"))]
        for key, relation in (("mailFromAddresses", "from"), ("mailToAddresses", "to")):
            fields.extend((relation, addr) for addr in v1.values(row.get(key)) if addr)
        email = None
        if any(v for _, v in fields):
            if row.get("mailSenderIp"):
                try:
                    fields.append(("ip-src", v1.normalize("ip-src", row["mailSenderIp"])))
                except ValueError:
                    # Vision One can redact the address.
                    pass
            email = v1.make_object("email", fields, times, "TrendAI Vision One email activity")
            yield email
        for url in dict.fromkeys(v1.values(row.get("mailUrlsRealLink"))):
            try:
                url = v1.normalize("url", url)
            except ValueError:
                continue
            link = v1.make_object("url", [("url", url)], times, "TrendAI Vision One email link")
            if email:
                link.add_reference(email.uuid, "contained-in")
            yield link


def handler(q=False):
    return v1.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
