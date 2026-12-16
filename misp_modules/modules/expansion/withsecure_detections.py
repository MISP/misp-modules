import re

from misp_modules.lib import withsecure as ws

moduleconfig = ws.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Endpoint security"],
    "input": ["uuid", "text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "edr-report", "file", "process"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "WithSecure Elements Detections",
    "description": "List the detections of a Broad Context Detection (BCD) by incident UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "WithSecure Elements API read access"],
    "features": "Links each detection report to the reported process and executable when available.",
    "references": ["https://connect.withsecure.com/api-reference/elements/"],
    "input": "uuid, text",
    "output": "Returns edr-report, file, process objects.",
}


def _lookup(client, kind, value):
    incident_id = ws.identifier(value)
    for row in client.items("/incidents/v1/detections", incidentId=incident_id, limit=100):
        if ws.identifier(row["incidentId"]) != incident_id:
            continue
        first = row.get("createdTimestamp")
        summary = [str(row[key]) for key in ("name", "detectionClass", "severity", "riskLevel") if row.get(key)]
        report = ws.make_object(
            "edr-report",
            [
                ("id", row["detectionId"]),
                ("endpoint-id", row.get("deviceId")),
                ("product", "WithSecure Elements EDR"),
                ("comment", " / ".join(summary)),
            ],
            first=first,
        )

        process = None
        if row.get("pid") is not None or row.get("exeName"):
            process = ws.make_object("process", [("pid", row.get("pid")), ("name", row.get("exeName"))], first=first)
            report.add_reference(process.uuid, "references")

        fields = [("filename", row.get("exeName")), ("fullpath", row.get("exePath"))]
        digest = row.get("exeHash") or ""
        algorithm = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(len(digest))
        if algorithm and re.fullmatch("[0-9a-fA-F]+", digest):
            fields.append((algorithm, digest.lower()))
        if any(value for _, value in fields):
            executable = ws.make_object("file", fields, first=first)
            report.add_reference(executable.uuid, "references")
            if process:
                process.add_reference(executable.uuid, "executes")
            yield executable
        if process:
            yield process
        yield report


def handler(q=False):
    return ws.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
