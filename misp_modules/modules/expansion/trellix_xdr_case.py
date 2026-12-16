from misp_modules.lib import trellix

moduleconfig = trellix.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Case management"],
    "input": ["counter"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "forensic-case"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Trellix XDR Case",
    "description": "Look up an XDR case by numeric case ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Trellix tenant API key and OAuth client credentials"],
    "features": (
        "Returns the case name, summary, description, severity, status and alert count. Omits user records, notes and"
        " entries."
    ),
    "references": ["https://developer.manage.trellix.com/public/mvision/apis/home"],
    "input": "counter",
    "output": "Returns forensic-case objects.",
}


def _lookup(client, kind, value):
    row = client.detail("/xdr/v2/cases", value)
    context = ["Trellix XDR case"]
    for key in ("display_id", "severity", "status", "alerts_count"):
        if row.get(key) is not None:
            context.append(f"{key}={row[key]}")
    summary = "\n".join(row[key] for key in ("summary", "description") if row.get(key))
    fields = [("case-number", value), ("case-name", row["name"]), ("additional-comments", summary)]
    yield trellix.make_object("forensic-case", fields, trellix.window(row), " / ".join(context))


def handler(q=False):
    return trellix.expand(q, mispattributes["input"], "xdr.alr.r", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
