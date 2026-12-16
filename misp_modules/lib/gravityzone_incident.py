"""Common fields for GravityZone incident detail and endpoint history."""

from misp_modules.lib import gravityzone as gz


def summary(row):
    incident_id = gz.identifier(row["incidentId"])
    details = row.get("details") or {}
    title = details.get("detectionName") or f"GravityZone incident #{row.get('incidentNumber') or incident_id}"
    description = [f"GravityZone incident {incident_id}"]
    for field in ("incidentNumber", "incidentType", "mainAction"):
        if row.get(field) is not None:
            description.append(f"{field}: {row[field]}")
    fields = [
        ("name", title),
        ("investigation_status", row.get("status")),
        ("criticality", row.get("priority")),
        ("description", "\n".join(description)),
    ]
    if row.get("severityScore") is not None:
        fields.append(("score", f"GravityZone severity: {row['severityScore']}/100"))
    attacks = row.get("attackTypes") or []
    if not isinstance(attacks, list):
        raise ValueError
    fields.extend(("incident_type", attack) for attack in attacks)
    # lastUpdated tracks endpoint reports. lastIncidentChange includes manual edits.
    return gz.make_object("incident", fields, gz.window(row, row.get("created"), row.get("lastUpdated")))
