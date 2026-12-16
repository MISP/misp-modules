"""Chronicle indicator lookup and validated resource references."""

from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_entities import indicator

ARTIFACTS = {
    "domain": "domain",
    "ip-src": "destinationIpAddress",
    "ip-dst": "destinationIpAddress",
    "md5": "hashMd5",
    "sha1": "hashSha1",
    "sha256": "hashSha256",
    "url": "url",
}


def find(client, kind, value):
    value_type = "RESOLVED_IP_ADDRESS" if kind.startswith("ip-") else gc.TYPES[kind]
    data = client.request("/iocs:find", body={"fieldAndValue": [{"value": value, "valueType": value_type}]})
    for row in gc.rows(data, "iocs"):
        raw = (row.get("artifactIndicator") or {}).get(ARTIFACTS[kind])
        if raw and gc.normalize(kind, raw) == value:
            yield row


def ioc_ids(client, kind, value):
    if kind == "text":
        yield gc.segment(value)
        return
    prefix = client.parent + "/iocs/"
    ids = set()
    for row in find(client, kind, value):
        if not row["name"].startswith(prefix):
            raise ValueError
        identifier = gc.segment(row["name"][len(prefix) :])
        if identifier not in ids:
            ids.add(identifier)
            yield identifier


def ioc_objects(row):
    identifier = row["name"].rsplit("/", 1)[-1]
    description = gc.summary(
        row, "sourceFeed", "priority", "categorization", "confidenceScore", "gtiThreatScore", "rawSeverity"
    )
    for verdict in gc.rows(row, "verdictInfo"):
        description += "\n" + gc.summary(verdict, "sourceProvider", "verdictResponse", "maliciousCount", "benignCount")
    times = gc.seen(row, {"firstSeen": row.get("discoveryTime")})
    report = gc.report(row.get("displayName") or "Chronicle IOC", description.strip(), times, identifier)
    yield report
    artifact = row.get("artifactIndicator") or {}
    for kind, key in ARTIFACTS.items():
        if artifact.get(key):
            item = indicator(kind, artifact[key], times, "Chronicle IOC " + identifier)
            if item:
                item.add_reference(report.uuid, "described-by")
                yield item
            break
