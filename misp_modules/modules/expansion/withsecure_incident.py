from misp_modules.lib import withsecure as ws

moduleconfig = ws.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Case management", "Endpoint security"],
    "input": ["uuid", "text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "incident"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "WithSecure Elements Incident",
    "description": "Look up a Broad Context Detection (BCD) by incident UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "WithSecure Elements API read access"],
    "features": "Returns the BCD name, severity, risk score, categories, sources, investigation status and resolution.",
    "references": ["https://connect.withsecure.com/api-reference/elements/"],
    "input": "uuid, text",
    "output": "Returns incident objects.",
}


def _lookup(client, kind, value):
    incident_id = ws.identifier(value)
    for row in client.items("/incidents/v1/incidents", incidentId=incident_id):
        if ws.identifier(row["incidentId"]) != incident_id:
            continue
        if client.scope and ws.identifier(row["organizationId"]) != client.scope["organizationId"]:
            continue
        fields = [
            ("name", row.get("name") or row.get("incidentPublicId") or incident_id),
            ("criticality", row.get("severity") or row.get("riskLevel")),
            ("investigation_status", row.get("status")),
            ("determination", row.get("resolution")),
        ]
        if row.get("riskScore") is not None:
            fields.append(("score", f"WithSecure risk score: {row['riskScore']}"))
        for key, relation in (("categories", "incident_type"), ("sources", "detection_method")):
            values = row.get(key, [])
            if not isinstance(values, list):
                raise ValueError
            fields.extend((relation, item) for item in dict.fromkeys(values))
        # updatedTimestamp also changes on administrative edits.
        yield ws.make_object(
            "incident",
            fields,
            first=row.get("createdTimestamp"),
            comment=f"WithSecure BCD {row.get('incidentPublicId') or incident_id}",
        )


def handler(q=False):
    return ws.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
