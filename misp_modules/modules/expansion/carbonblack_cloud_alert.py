from misp_modules.lib import carbonblack as cb
from misp_modules.lib.carbonblack.report import report_objects

moduleconfig = cb.Cloud.config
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
    "name": "Carbon Black Cloud Alert",
    "description": "Retrieve a Carbon Black Cloud alert by its alert ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Carbon Black Cloud API access"],
    "features": (
        "Returns an EDR report with the device, alert type, severity and workflow status. Links the process "
        "and executable hashes when available. Excludes user details and alert notes."
    ),
    "references": [
        "https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/alerts-api/",
        "https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/",
    ],
    "input": "uuid, text",
    "output": "Linked MISP objects (edr-report, process, file) or an annotation for an empty search.",
}


def _lookup(client, kind, value):
    row = client.request(f"/api/alerts/v7/orgs/{client.org}/alerts/{value}")
    cb.require_match(row["id"], value)
    times = (row.get("first_event_timestamp"), row.get("last_event_timestamp"))
    if not any(times):
        times = (row.get("detection_timestamp"),) * 2
    details = {
        "Type": row.get("type"),
        "Severity": row.get("severity"),
        "Status": (row.get("workflow") or {}).get("status"),
    }
    yield from report_objects(
        "Carbon Black Cloud", value, row.get("device_id"), row.get("device_name"), details, row, times
    )


def handler(q=False):
    return cb.expand(q, mispattributes["input"], cb.Cloud, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
