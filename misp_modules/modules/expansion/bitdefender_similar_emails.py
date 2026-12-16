from misp_modules.lib import gravityzone as gz

moduleconfig = gz.CONFIG
mispattributes = {
    "topics": ["Email and phishing"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["email", "annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Bitdefender GravityZone Similar Emails",
    "description": "Find emails similar to a reference message in the same GravityZone company.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "GravityZone Control Center API read access"],
    "features": (
        "Supply the external mailId as text. This provider identifier differs from the RFC Message-ID. The module"
        " labels the reference email when it is returned and includes the similarity hash in the comment."
    ),
    "references": [
        "https://www.bitdefender.com/business/support/en/77209-125277-public-api.html",
        "https://www.bitdefender.com/business/support/en/77209-1471093-getsimilaremails.html",
    ],
    "input": "text",
    "output": "Linked MISP objects (email).",
}


def _lookup(client, kind, value):
    if value == "0" or any(c.isspace() for c in value) or "@" in value:
        raise gz.GravityZoneError("Supply the external GravityZone mailId.")
    for row in client.pages("v1.0/jsonrpc/incidents", "getSimilarEmails", emailId=value):
        recipients = row.get("to") or []
        if not isinstance(recipients, list):
            raise ValueError
        fields = [("from", row.get("from")), ("subject", row.get("subject"))]
        fields.extend(("to", address) for address in recipients)
        date = row.get("receivedTime")
        role = "reference" if row["mailId"] == value else "similar"
        comment = f"GravityZone {role} email {row['_id']}"
        if row.get("similarityHash"):
            comment += f" (similarity hash: {row['similarityHash']})"
        yield gz.make_object("email", fields, gz.window(row, date, date), comment)


def handler(q=False):
    return gz.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
