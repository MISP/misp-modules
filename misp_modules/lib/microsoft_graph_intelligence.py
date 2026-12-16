"""Microsoft Threat Intelligence article and profile results."""

import re
from urllib.parse import urlsplit

from misp_modules.lib import microsoft_graph as graph

MAX_INDICATORS = 50
MAX_MATCHES = 10


def content(row, key):
    return graph.text(graph.child(row, key).get("content"))


def _artifact_fields(artifact):
    kind = graph.text(artifact.get("@odata.type")).split(".")[-1]
    identifier = graph.text(artifact.get("id"))
    if kind in ("ipAddress", "host") and (address := graph.address(identifier)):
        return "domain-ip", [("ip", address)]
    if kind in ("hostname", "host") and identifier:
        try:
            return "domain-ip", [("hostname", graph.hostname(identifier))]
        except ValueError:
            pass

    value = graph.text(artifact.get("value"))
    label = graph.text(artifact.get("kind")) or kind or "artifact"
    if kind == "unclassifiedArtifact" and value:
        algorithm = label.lower().replace("-", "")
        length = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}.get(algorithm)
        if length and len(value) == length and re.fullmatch(r"[a-fA-F0-9]+", value):
            return "file", [(algorithm, value.lower())]
        if algorithm == "url":
            try:
                url = urlsplit(value)
                if url.scheme in ("http", "https") and url.hostname:
                    return "url", [("url", value)]
            except ValueError:
                pass
    if value or identifier:
        return "annotation", [("text", f"{label}: {value or identifier}")]
    raise graph.GraphError("Microsoft Graph returned an indicator without an artifact value or ID.")


def _indicator(row):
    artifact = graph.child(row, "artifact")
    template, fields = _artifact_fields(artifact)
    # A host's general history can be much longer than its use in this specific indicator.
    window = row
    if not any(graph.date(row.get(key)) for key in ("firstSeenDateTime", "lastSeenDateTime")):
        window = dict(
            row, firstSeenDateTime=artifact.get("firstSeenDateTime"), lastSeenDateTime=artifact.get("lastSeenDateTime")
        )
    return graph.make_object(template, window, fields, "threat intelligence indicator")


def lookup(client, collection, kind, value, source, convert):
    if kind != "text":
        if not re.fullmatch(r"[\w.-]+(?: [\w.-]+)*", value):
            raise graph.GraphError("Provide a search term without query operators.")
        page = client.get(collection, **{"$search": f'"{value}"', "$top": MAX_MATCHES})
        for row in graph.records(page.get("value"))[:MAX_MATCHES]:
            if kind == "threat-actor" and row.get("kind") != "actor":
                continue
            obj = convert(row)
            obj.add_reference(source, "related-to")
            yield obj
        return

    row = client.entity(collection, value)
    obj = convert(row)
    obj.add_reference(source, "related-to")
    page = client.get(f"{collection}/{value}/indicators")
    rows = graph.records(page.get("value"))
    if len(rows) > MAX_INDICATORS or page.get("@odata.nextLink"):
        obj.comment += f" | Showing first {min(len(rows), MAX_INDICATORS)} indicators"
    indicators = [_indicator(item) for item in rows[:MAX_INDICATORS]]
    for indicator in indicators:
        obj.add_reference(indicator.uuid, "related-to")
    yield obj
    yield from indicators
