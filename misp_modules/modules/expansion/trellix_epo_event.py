import re

from misp_modules.lib import trellix

moduleconfig = trellix.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Endpoint security"],
    "input": ["uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "edr-report", "file"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Trellix ePO Event",
    "description": "Retrieve an ePO threat event by event UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Trellix tenant API key and OAuth client credentials"],
    "features": (
        "Links the analyzer, threat details and action to an optional target file. Trellix documents a three-day"
        " retention period for events."
    ),
    "references": ["https://developer.manage.trellix.com/public/mvision/apis/home"],
    "input": "uuid",
    "output": "Returns edr-report and file objects.",
}


FIELDS = (
    "id,detectedutc,timestamp,agentguid,analyzername,analyzerhostname,threatname,threattype,"
    "threatseverity,threatactiontaken,targetfilename,targethash"
)


def _lookup(client, kind, value):
    row = client.detail("/epo/v2/events", value, fields=FIELDS)
    when = row.get("detectedutc") or row.get("timestamp")
    times = trellix.window(row, when, when)
    details = [
        f"{k}={row[k]}"
        for k in ("threatname", "threattype", "threatseverity", "threatactiontaken")
        if row.get(k) is not None
    ]
    fields = [
        ("id", value),
        ("product", row.get("analyzername") or "Trellix ePO"),
        ("hostname", row.get("analyzerhostname")),
        ("endpoint-id", row.get("agentguid")),
        ("comment", " / ".join(details)),
    ]
    report = trellix.make_object("edr-report", fields, times, "Trellix ePO event")
    digest = row.get("targethash") or ""
    algorithm = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(digest))
    attrs = []
    if algorithm and re.fullmatch("[a-fA-F0-9]+", digest):
        attrs.append((algorithm, digest))
    if row.get("targetfilename"):
        attrs.append(("filename", row["targetfilename"]))
    if attrs:
        file = trellix.make_object("file", attrs, times)
        report.add_reference(file.uuid, "references")
        yield file
    yield report


def handler(q=False):
    return trellix.expand(q, mispattributes["input"], "epo.evt.r", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
