from misp_modules.lib import gravityzone as gz
from misp_modules.lib.observation_times import observation_datetime

moduleconfig = gz.CONFIG
mispattributes = {
    "topics": ["Blocklists and reputation", "Endpoint security"],
    "input": ["md5", "sha256", "filename"],
    "format": "misp_standard",
    "output": [],
    "objects": ["file", "annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Bitdefender GravityZone File Blocklist",
    "description": "Check exact MD5, SHA-256 and application path entries in the GravityZone blocklist.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "GravityZone Control Center API read access"],
    "features": (
        "Use a filename attribute with the full path for a literal, case-sensitive path match. The API lists rules"
        " without a lookup filter, so the module compares them locally. Connection rules and wildcard expansion are"
        " excluded. The query value stays local."
    ),
    "references": [
        "https://www.bitdefender.com/business/support/en/77209-125277-public-api.html",
        "https://www.bitdefender.com/business/support/en/77209-135328-getblocklistitems.html",
    ],
    "input": "md5, sha256, filename",
    "output": "Linked MISP objects (file, annotation).",
}


def _lookup(client, kind, value):
    # The API does not provide a server-side filter. Match standalone rules
    # only, since connection criteria alone do not block a file.
    for row in client.pages("v1.2/jsonrpc/incidents", "getBlocklistItems"):
        details = row["details"]
        if kind == "filename":
            if row["type"] != "path" or details["path"] != value:
                continue
            fields = [("fullpath", value)]
        else:
            if row["type"] != "hash" or details["algorithm"].lower() != kind or details["hash"].lower() != value:
                continue
            fields = [(kind, value), ("filename", (details.get("file") or {}).get("name"))]
        times = gz.window(row)
        file = gz.make_object("file", fields, times, "GravityZone blocklist match")
        text = f"GravityZone {row['type']} blocklist rule {row['id']}"
        origin = (row.get("source") or {}).get("type")
        if origin:
            text += f" ({origin})"
        note_fields = [("text", text)]
        created = observation_datetime(row.get("created"))
        if created:
            note_fields.append(("creation-date", created.isoformat()))
        note = gz.make_object("annotation", note_fields, times)
        note.add_reference(file.uuid, "describes")
        yield file
        yield note


def handler(q=False):
    return gz.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
