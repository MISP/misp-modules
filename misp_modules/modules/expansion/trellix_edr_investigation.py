from misp_modules.lib import trellix

moduleconfig = trellix.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Case management", "Endpoint security"],
    "input": ["uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "forensic-case"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Trellix EDR Investigation",
    "description": "Look up a Trellix EDR investigation by UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Trellix tenant API key and OAuth client credentials"],
    "features": (
        "Returns the investigation name, ID, summary, case type, priority and status. Excludes ownership and evidence"
        " details."
    ),
    "references": ["https://developer.manage.trellix.com/public/mvision/apis/home"],
    "input": "uuid",
    "output": "Returns forensic-case objects.",
}


def _lookup(client, kind, value):
    row = client.detail("/edr/v2/investigations", value)
    context = ["Trellix EDR investigation"]
    for key in ("caseType", "priority", "status"):
        if row.get(key):
            context.append(f"{key}={row[key]}")
    fields = [("case-number", value), ("case-name", row["name"]), ("additional-comments", row.get("summary"))]
    yield trellix.make_object("forensic-case", fields, trellix.window(row), " / ".join(context))


def handler(q=False):
    return trellix.expand(q, mispattributes["input"], "mi.user.investigate", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
