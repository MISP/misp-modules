from misp_modules.lib import trellix

moduleconfig = trellix.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Endpoint security"],
    "input": ["counter"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "edr-report", "file"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Trellix EDR Threat",
    "description": "Look up an EDR threat by numeric threat ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Trellix tenant API key and OAuth client credentials"],
    "features": (
        "Links an EDR report with the threat name, severity, score and status to an optional file containing the"
        " reported hashes."
    ),
    "references": ["https://developer.manage.trellix.com/public/mvision/apis/home"],
    "input": "counter",
    "output": "Returns edr-report and file objects.",
}


def _lookup(client, kind, value):
    row = client.detail("/edr/v2/threats", value)
    times = trellix.window(row, row.get("firstDetected"), row.get("lastDetected"))
    details = [row["name"]]
    for key in ("type", "severity", "score", "status"):
        if row.get(key) is not None:
            details.append(f"{key}={row[key]}")
    report = trellix.make_object(
        "edr-report", [("id", value), ("product", "Trellix EDR"), ("comment", " / ".join(details))], times
    )
    hashes = row.get("hashes") or {}
    fields = [(key, hashes[key]) for key in ("md5", "sha1", "sha256") if hashes.get(key)]
    if fields:
        file = trellix.make_object("file", fields, times)
        report.add_reference(file.uuid, "references")
        yield file
    yield report


def handler(q=False):
    return trellix.expand(q, mispattributes["input"], "soc.act.tg", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
