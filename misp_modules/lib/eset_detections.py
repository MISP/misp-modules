"""Common ESET Connect v2 detection fields, also returned for detection groups."""

from misp_modules.lib import eset_connect as eset


def objects(row):
    device = row.get("device") or {}
    network = row.get("networkTraffic") or {}
    details = []
    for key in (
        "displayName",
        "category",
        "typeName",
        "severityLevel",
        "severityScore",
        "resolved",
        "edrRuleUuid",
        "groupSize",
        "resolvedCount",
    ):
        if row.get(key) is not None and row[key] != "":
            details.append(f"{key} = {row[key]}")
    if device.get("displayName"):
        details.append(f"Device = {device['displayName']}")
    if row.get("detectionOccurenceUuids"):
        occurrences = "Occurrences = " + ", ".join(row["detectionOccurenceUuids"])
    else:
        occurrences = None
    times = eset.window(row, row.get("occurTime"), row.get("occurTime"))
    report = eset.make_object(
        "edr-report",
        [
            ("id", row["uuid"]),
            ("product", "ESET Connect"),
            ("endpoint-id", device.get("uuid")),
            ("ip", network.get("localIpAddress")),
            ("comment", "\n".join(details)),
        ],
        times,
        occurrences,
    )
    yield report
    # A nested file and the scanned object may describe different content.
    file = eset.file_object(row.get("file") or {}, times)
    if file is None and (row.get("objectTypeName") or "").casefold() == "file":
        file = eset.file_object(
            {
                "path": row.get("objectName"),
                "hashSha1": row.get("objectHashSha1"),
                "sizeBytes": row.get("objectSizeBytes"),
            },
            times,
        )
    if file is not None:
        file.add_reference(report.uuid, "related-to")
        yield file
    if eset.observable_url(row.get("objectUrl")):
        url = eset.make_object("url", [("url", row["objectUrl"])], times)
        url.add_reference(report.uuid, "related-to")
        yield url
