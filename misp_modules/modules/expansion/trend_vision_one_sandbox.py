from misp_modules.lib import trend_vision_one as v1

moduleconfig = v1.CONFIG
mispattributes = {
    "topics": ["Malware and file reputation", "Sandbox analysis"],
    "input": ["text", "uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "file", "sandbox-report", "url"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "TrendAI Vision One Sandbox Analysis",
    "description": "Retrieve an existing Vision One Sandbox Analysis result by result ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "TrendAI Vision One API read access"],
    "features": (
        "Returns a sandbox report with risk level, detection names and threat types. File digests and analyzed URLs are"
        " linked when present. The module does not submit samples or download reports."
    ),
    "references": [
        "https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/sandbox-submission",
        "https://github.com/trendmicro/tm-v1-api-mockup/tree/main/src/main/resources/mappings/xdr/v3/sandbox/analysis",
    ],
    "input": "text, uuid",
    "output": "Linked MISP objects (sandbox-report, file, url).",
}


def _lookup(client, kind, value):
    row = client.detail("sandbox/analysisResults", v1.identifier(value))
    times = v1.window(row)
    fields = [
        ("sandbox-type", "saas"),
        ("saas-sandbox", "TrendAI Vision One"),
        ("score", row.get("riskLevel")),
        ("results", f"Analysis ID: {value}"),
    ]
    for key, label in (
        ("detectionNames", "Detection"),
        ("threatTypes", "Threat type"),
        ("analysisCompletionDateTime", "Completed"),
    ):
        for item in v1.values(row.get(key)):
            if isinstance(item, str) and item:
                fields.append(("results", f"{label}: {item}"))
    report = v1.make_object("sandbox-report", fields, times)
    yield report
    digest = row.get("digest") or {}
    hashes = [(k, v1.normalize(k, digest[k])) for k in v1.HASH_LENGTH if digest.get(k)]
    if hashes:
        file = v1.make_object("file", hashes, times)
        file.add_reference(report.uuid, "analyzed-in")
        yield file
    if row.get("url"):
        url = v1.make_object("url", [("url", v1.normalize("url", row["url"]))], times)
        url.add_reference(report.uuid, "analyzed-in")
        yield url


def handler(q=False):
    return v1.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
