from misp_modules.lib import sophos

moduleconfig = sophos.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Case management"],
    "input": ["uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "edr-report", "incident"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Sophos Fusion Case",
    "description": "Retrieve a Sophos Fusion case and evidence references by case UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Sophos tenant service principal"],
    "features": (
        "Reads case details and up to 50 references of each evidence type from Cases GraphQL. A case comment flags"
        " truncation."
    ),
    "references": ["https://developer.sophos.com/cases-graphql/"],
    "input": "uuid",
    "output": "Returns an incident linked to edr-report objects with detection and event IDs.",
}


QUERY = """
query CaseDetails($case: CaseArguments!, $evidence: CaseEvidenceArguments!) {
  case(arguments: $case) {
    id shortId title severity createdAt closedAt
    type { name } primaryStatus { name } primaryVerdict { name }
  }
  caseEvidence(arguments: $evidence) {
    id eventsEvidence { eventId createdAt } detectionsEvidence { detectionId createdAt }
  }
}
"""


def _lookup(tenant, kind, value):
    data = tenant.graphql(QUERY, case={"id": value}, evidence={"id": value})
    case = data["case"]
    if case is None:
        return
    if case["id"] != value:
        raise ValueError
    fields = [
        ("name", case["title"]),
        ("incident_type", case["type"]["name"]),
        ("score", case["severity"]),
        ("investigation_status", case["primaryStatus"]["name"]),
        ("determination", (case.get("primaryVerdict") or {}).get("name")),
    ]
    incident = sophos.make_object(
        "incident",
        fields,
        case.get("createdAt"),
        case.get("closedAt"),
        f"Sophos Fusion case {case['shortId']} ({value})",
    )
    evidence = data["caseEvidence"]
    if evidence is not None:
        if evidence["id"] != value:
            raise ValueError
        for key, field, label in (
            ("detectionsEvidence", "detectionId", "detection"),
            ("eventsEvidence", "eventId", "event"),
        ):
            items = sophos.records(evidence.get(key) or [])
            if len(items) > 50:
                incident.comment += f" (first 50 of {len(items)} {label} references)"
            for entry in items[:50]:
                when = entry.get("createdAt")
                report = sophos.make_object(
                    "edr-report",
                    [("id", entry[field]), ("product", f"Sophos Fusion {label}")],
                    when,
                    when,
                    "Evidence added to Sophos case",
                )
                incident.add_reference(report.uuid, "includes")
                yield report
    yield incident


def handler(q=False):
    return sophos.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
