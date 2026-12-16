from misp_modules.lib import eset_connect as eset

moduleconfig = eset.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Case management", "Endpoint security"],
    "input": ["uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "incident"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "ESET Connect Incident",
    "description": "Retrieve an ESET incident by UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "ESET Connect API read access"],
    "features": (
        "Maps the incident name, severity, status and description and preserves ATT&CK technique IDs, affected asset"
        " IDs and indicator UUIDs in the incident context."
    ),
    "references": [
        "https://help.eset.com/protect_cloud/en-US/eset_connect.html",
        "https://help.eset.com/eset_connect/en-US/incident_management_v3_incidents_incidentUuid_get.html",
    ],
    "input": "uuid",
    "output": "Returns incident objects.",
}


def _lookup(client, kind, value):
    row = client.detail("/v3/incidents", "incident", value)
    context = []
    if row.get("mitreTechniqueIds"):
        context.append("MITRE ATT&CK = " + ", ".join(row["mitreTechniqueIds"]))
    for asset in row.get("affectedAssets") or []:
        for key in ("deviceUuid", "identityUuid"):
            if asset.get(key):
                context.append(f"{key} = {asset[key]}")
    if row.get("indicatorUuids"):
        context.append("Indicators = " + ", ".join(row["indicatorUuids"]))
    fields = [
        ("name", row.get("displayName") or value),
        ("description", row.get("description")),
        ("criticality", row.get("severity")),
        ("investigation_status", row.get("status")),
    ]
    yield eset.make_object("incident", fields, eset.window(row), "\n".join(context))


def handler(q=False):
    return eset.expand(q, mispattributes["input"], "incident-management", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
