from misp_modules.lib import trellix

moduleconfig = trellix.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents"],
    "input": ["uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "edr-report"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Trellix XDR Alert",
    "description": "Retrieve an XDR alert by UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Trellix tenant API key and OAuth client credentials"],
    "features": (
        "Includes the alert name, message, rule, risk, status and ATT&CK identifiers. Excludes assignee details and"
        " analyst notes."
    ),
    "references": ["https://developer.manage.trellix.com/public/mvision/apis/home"],
    "input": "uuid",
    "output": "Returns edr-report objects.",
}


def _lookup(client, kind, value):
    row = client.detail("/xdr/v2/alerts", value)
    details = [row["name"]]
    if row.get("message"):
        details.append(row["message"])
    for key in ("risk", "ruleId", "generatedBy"):
        if row.get(key):
            details.append(f"{key}={row[key]}")
    status = (row.get("status") or {}).get("value")
    if status:
        details.append(f"status={status}")
    if row.get("attacks"):
        details.append("ATT&CK " + ", ".join(row["attacks"]))
    fields = [("id", value), ("product", "Trellix XDR"), ("comment", "\n".join(details))]
    when = row.get("time")
    yield trellix.make_object("edr-report", fields, trellix.window(row, when, when))


def handler(q=False):
    return trellix.expand(q, mispattributes["input"], "xdr.alr.r", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
