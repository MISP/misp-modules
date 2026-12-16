from misp_modules.lib import trend_vision_one as v1

moduleconfig = v1.CONFIG
mispattributes = {
    "topics": ["Indicator sharing", "Threat intelligence lookups"],
    "input": ["text", "uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "report"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "TrendAI Vision One Intelligence Sweep",
    "description": "Check an existing Vision One intelligence sweep by task ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "TrendAI Vision One API read access"],
    "features": (
        "Retrieves the task status, report ID and hit flag. An unfinished task is never treated as a negative result."
        " The module does not upload indicators, initiate a sweep or follow temporary download URLs."
    ),
    "references": ["https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/ioc-intelligence-sweeping"],
    "input": "text, uuid",
    "output": "Linked MISP objects (report).",
}


def _lookup(client, kind, value):
    for row in client.items("threatintel/tasks", filter=f"id eq '{v1.identifier(value)}'"):
        if row.get("id") != value:
            continue
        status = row["status"]
        if not isinstance(status, str) or not status:
            raise ValueError
        summary = f"Status: {status}"
        if status == "succeeded" and isinstance(row.get("isHit"), bool):
            summary += "\nHit: " + ("yes" if row["isHit"] else "no")
        fields = [
            ("title", f"Vision One intelligence sweep {value}"),
            ("summary", summary),
            ("case-number", row.get("reportId")),
        ]
        yield v1.make_object("report", fields, v1.window(row))


def handler(q=False):
    return v1.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
