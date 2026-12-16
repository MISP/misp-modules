from misp_modules.lib import microsoft_graph as graph
from misp_modules.lib.microsoft_graph_defender import alert_report

moduleconfig = graph.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Case management"],
    "input": ["text"],
    "format": "misp_standard",
    "objects": ["incident", "edr-report"],
    "output": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Microsoft Graph Defender Incident",
    "description": "Retrieve a Defender incident with its related alerts by Graph incident ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Microsoft Graph SecurityIncident.Read.All"],
    "features": (
        "Run the expansion on a text attribute containing a Graph incident ID. The module requests $expand=alerts and"
        " links the incident to up to 100 returned edr-report objects. Each report includes its Graph alert ID. A"
        " comment flags additional results. No further pages or alert evidence are fetched."
    ),
    "references": [
        graph.DOCS + "security-incident-get?view=graph-rest-1.0",
        graph.DOCS + "resources/security-incident?view=graph-rest-1.0",
    ],
    "input": "text",
    "output": "Linked MISP objects using the following templates: incident, edr-report.",
}


MAX_ALERTS = 100


def _lookup(client, kind, value, source):
    row = client.entity("incidents", value, **{"$expand": "alerts"})
    fields = [
        ("name", graph.text(row.get("displayName")) or f"Defender incident {value}"),
        ("description", row.get("description")),
        ("criticality", row.get("severity")),
        ("investigation_status", row.get("status")),
        ("determination", row.get("determination")),
        ("score", row.get("priorityScore")),
    ]
    incident = graph.make_object(
        "incident",
        row,
        fields,
        "Defender incident",
        first=row.get("firstActivityDateTime"),
        last=row.get("lastActivityDateTime"),
    )
    if classification := graph.text(row.get("classification")):
        incident.comment += f" | Classification: {classification}"
    incident.add_reference(source, "related-to")
    alerts = graph.records(row.get("alerts", []))
    if len(alerts) > MAX_ALERTS or row.get("alerts@odata.nextLink"):
        incident.comment += f" | Showing first {min(MAX_ALERTS, len(alerts))} alerts"
    reports = []
    for alert in alerts[:MAX_ALERTS]:
        if alert.get("incidentId") and alert["incidentId"] != value:
            raise graph.GraphError("Microsoft Graph returned an alert for a different incident.")
        report = alert_report(alert)
        incident.add_reference(report.uuid, "includes")
        reports.append(report)
    yield incident
    yield from reports


def handler(q=False):
    return graph.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
