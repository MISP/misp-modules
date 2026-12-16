from misp_modules.lib import trend_vision_one as v1

moduleconfig = v1.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Endpoint security", "Malware and file reputation"],
    "input": ["hostname", "sha1", "sha256", "uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "av-signature", "edr-report", "file"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "TrendAI Vision One Detections",
    "description": "Find Vision One detections by host name, file hash or detection UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "TrendAI Vision One API read access"],
    "features": (
        "Links each detection report to the detected file and signature when present. SHA-1 and SHA-256 searches target"
        " the primary file hash fields. Each result must match the input exactly."
    ),
    "references": [
        "https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/v1-events-to-elasticsearch",
        "https://github.com/trendmicro/tm-v1-schema/blob/main/doc/Detections.yaml",
    ],
    "input": "hostname, sha1, sha256, uuid",
    "output": "Linked MISP objects (edr-report, file, av-signature).",
}

FIELDS = {
    "uuid": ("uuid",),
    "hostname": ("endpointHostName", "hostName"),
    "sha1": ("fileHash",),
    "sha256": ("fileHashSha256",),
}


def _matches(row, kind, value):
    for field in FIELDS[kind]:
        if not row.get(field):
            continue
        try:
            if v1.normalize(kind, row[field]) == value:
                return True
        except ValueError:
            # Some endpoint names include extra node details. Check the other field.
            continue
    return False


def _lookup(client, kind, value):
    query = " or ".join(f'{field}:"{value}"' for field in FIELDS[kind])
    for row in client.items("search/detections", query=query, top=100):
        if not _matches(row, kind, value):
            continue
        times = v1.window(row, row.get("eventTimeDT") or row.get("eventTime"))
        endpoint = row.get("endpointGUID") or row.get("endpointGuid")
        name = row.get("endpointHostName") or row.get("hostName")
        if row.get("uuid") or endpoint:
            fields = [
                ("product", "TrendAI Vision One"),
                ("id", row.get("uuid")),
                ("endpoint-id", endpoint),
                ("hostname", name),
            ]
            if row.get("severity") is not None:
                fields.append(("comment", f"Severity: {row['severity']}"))
            report = v1.make_object("edr-report", fields, times)
        else:
            report = v1.make_object("annotation", [("text", f"Vision One detection for {value}")], times)
        yield report
        fields = [("filename", n) for n in v1.values(row.get("fileName")) if n]
        for field_name, digest in (("fileHash", "sha1"), ("fileHashSha256", "sha256")):
            if row.get(field_name):
                try:
                    fields.append((digest, v1.normalize(digest, row[field_name])))
                except ValueError:
                    continue
        if fields:
            file = v1.make_object("file", fields, times)
            file.add_reference(report.uuid, "related-to")
            yield file
        if row.get("malName"):
            signature = v1.make_object(
                "av-signature", [("software", "TrendAI Vision One"), ("signature", row["malName"])], times
            )
            signature.add_reference(report.uuid, "related-to")
            yield signature


def handler(q=False):
    return v1.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
