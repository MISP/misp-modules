"""Defender alert summaries shared by alert and incident expansions."""

from misp_modules.lib import microsoft_graph as graph


def alert_report(row):
    if not graph.text(row.get("id")):
        raise graph.GraphError("Microsoft Graph returned an alert without an ID.")
    summary = [graph.text(row.get("title")), graph.text(row.get("description"))]
    for key, label in (
        ("incidentId", "Incident"),
        ("severity", "Severity"),
        ("status", "Status"),
        ("classification", "Classification"),
        ("determination", "Determination"),
        ("detectionSource", "Detection source"),
    ):
        if value := graph.text(row.get(key)):
            summary.append(f"{label}: {value}")
    fields = [
        ("id", row["id"]),
        ("product", graph.text(row.get("productName")) or row.get("serviceSource")),
        ("comment", "\n".join(filter(None, summary))),
    ]
    return graph.make_object(
        "edr-report",
        row,
        fields,
        "Defender alert",
        first=row.get("firstActivityDateTime"),
        last=row.get("lastActivityDateTime"),
    )
