from misp_modules.lib import gravityzone as gz

moduleconfig = gz.CONFIG
mispattributes = {
    "topics": ["Email and phishing"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["email", "ip-port", "av-signature", "annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Bitdefender GravityZone Exchange Quarantine",
    "description": "Look up GravityZone Exchange quarantine records by exact threat name.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "GravityZone Control Center API read access"],
    "features": (
        "Supply a threat name as text. The module checks exact matches after filtering and links the detection to its"
        " email metadata. This service requires Security for Exchange."
    ),
    "references": [
        "https://www.bitdefender.com/business/support/en/77209-125277-public-api.html",
        "https://www.bitdefender.com/business/support/en/77209-140256-getquarantineitemslist.html",
    ],
    "input": "text",
    "output": "Linked MISP objects (email, ip-port, av-signature).",
}


def _lookup(client, kind, value):
    if "*" in value:
        raise gz.GravityZoneError("Supply an exact threat name.")
    for row in client.pages(
        "v1.0/jsonrpc/quarantine/exchange", "getQuarantineItemsList", filters={"threatName": value}
    ):
        if row["threatName"].casefold() != value.casefold():
            continue
        date = row.get("quarantinedOn")
        times = gz.window(row, date, date)
        details = row["details"]
        mail = details.get("email") or {}
        comment = f"GravityZone Exchange quarantine {row['id']}"
        signature = gz.make_object(
            "av-signature",
            [("software", "Bitdefender Security for Exchange"), ("signature", row["threatName"])],
            times,
            comment,
        )
        recipients = mail.get("recipients") or []
        if not isinstance(recipients, list):
            raise ValueError
        fields = [("from", mail.get("senderEmail")), ("subject", mail.get("subject"))]
        fields.extend(("to", address) for address in recipients)
        fields = [(key, field) for key, field in fields if field and field.strip()]
        # ip-src alone does not satisfy the email template's requiredOneOf.
        template = "email" if fields else "ip-port"
        if mail.get("senderIP"):
            fields.append(("ip-src", gz.normalize("ip-src", mail["senderIP"])))
        if fields:
            metadata = gz.make_object(template, fields, gz.window(mail, *times), comment)
            signature.add_reference(metadata.uuid, "related-to")
            yield metadata
        yield signature


def handler(q=False):
    return gz.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
