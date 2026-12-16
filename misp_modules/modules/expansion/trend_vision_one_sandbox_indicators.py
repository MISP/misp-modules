from misp_modules.lib import trend_vision_one as v1
from misp_modules.lib.trend_vision_one_indicators import TYPES, indicator

moduleconfig = v1.CONFIG
mispattributes = {
    "topics": ["Sandbox analysis", "Threat intelligence lookups"],
    "input": ["text", "uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "domain-ip", "email", "file", "ip-port", "url"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "TrendAI Vision One Sandbox Indicators",
    "description": "Extract suspicious indicators from a completed Vision One sandbox analysis.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "TrendAI Vision One API read access"],
    "features": (
        "Uses the analysis result ID to retrieve associated file hashes, IPs, domains, URLs and senders. Each indicator"
        " links to the submitted ID and, when available, to the root file identified by rootSha1."
    ),
    "references": [
        "https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/sandbox-submission",
        "https://github.com/trendmicro/tm-v1-api-mockup/tree/main/src/main/resources/mappings/xdr/v3/sandbox/report",
        "https://github.com/trendmicro/tm-v1-pytv1/blob/main/src/pytmv1/api/sandbox.py",
    ],
    "input": "text, uuid",
    "output": "Linked MISP objects (file, url, domain-ip, ip-port, email).",
}


def _lookup(client, kind, value):
    roots = {}
    for row in client.items(f"sandbox/analysisResults/{v1.identifier(value)}/suspiciousObjects"):
        comment = f"Vision One sandbox analysis {value}"
        if row.get("riskLevel"):
            comment += f" (risk: {row['riskLevel']})"
        for key in TYPES:
            if row.get("type") and key != row["type"]:
                continue
            raw = row.get(key) or (row.get("value") if row.get("type") == key else None)
            if not raw:
                continue
            obj = indicator(key, raw, row, comment)
            if not obj:
                continue
            if row.get("rootSha1"):
                root = indicator("fileSha1", row["rootSha1"], {}, "Vision One sandbox root file")
                if root:
                    digest = row["rootSha1"].lower()
                    if digest not in roots:
                        roots[digest] = root.uuid
                        yield root
                    obj.add_reference(roots[digest], "related-to")
            yield obj


def handler(q=False):
    return v1.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
