from misp_modules.lib import trend_vision_one as v1
from misp_modules.lib.trend_vision_one_indicators import TYPES

moduleconfig = v1.CONFIG
mispattributes = {
    "topics": ["Blocklists and reputation", "Threat intelligence lookups"],
    "input": ["sha1", "sha256", "domain", "ip-src", "ip-dst", "url", "email-src"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "TrendAI Vision One Suspicious Object",
    "description": "Check whether an indicator appears in the Vision One suspicious object list.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "TrendAI Vision One API read access"],
    "features": (
        "Compares the input locally to typed list entries. A linked annotation records the risk level, scan action,"
        " exception flag and expiration when supplied. The module never adds or removes entries."
    ),
    "references": [
        "https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/detection-and-response",
        "https://github.com/trendmicro/tm-v1-api-mockup/tree/main/src/main/resources/mappings/xdr/v3/object",
        "https://github.com/trendmicro/tm-v1-pytv1/blob/main/src/pytmv1/api/object.py",
    ],
    "input": "sha1, sha256, domain, ip-src, ip-dst, url, email-src",
    "output": "Linked MISP objects (annotation).",
}


def _lookup(client, kind, value):
    expected = "ip-src" if kind == "ip-dst" else kind
    field = next(key for key, (_, _, misp_type) in TYPES.items() if misp_type == expected)
    for row in client.items("threatintel/suspiciousObjects"):
        if row.get("type", field) != field:
            continue
        raw = row.get(field) or (row.get("value") if row.get("type") == field else None)
        try:
            candidate = v1.normalize(expected, raw)
        except ValueError:
            continue
        if expected == "email-src":
            candidate = candidate.casefold()
            value = value.casefold()
        if candidate != value:
            continue
        lines = ["Listed in TrendAI Vision One suspicious objects."]
        for key, label in (
            ("riskLevel", "Risk"),
            ("scanAction", "Scan action"),
            ("inExceptionList", "In exception list"),
            ("expiredDateTime", "Expiration"),
        ):
            if row.get(key) is not None:
                lines.append(f"{label}: {row[key]}")
        yield v1.make_object("annotation", [("text", "\n".join(lines))], v1.window(row))


def handler(q=False):
    return v1.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
