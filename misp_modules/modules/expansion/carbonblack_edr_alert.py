from misp_modules.lib import carbonblack as cb
from misp_modules.lib.carbonblack.report import report_objects

moduleconfig = cb.EDR.config
mispattributes = {
    "topics": ["Alerts and incidents", "Endpoint security"],
    "input": ["uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "edr-report", "file", "process"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Carbon Black EDR Alert",
    "description": "Retrieve an on-premises Carbon Black EDR alert by its unique ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Carbon Black EDR API access"],
    "features": (
        "Checks the alert UUID and returns its type, severity, status, sensor and hostname in an EDR "
        "report. Includes the affected process and file digest when present."
    ),
    "references": [
        "https://developer.carbonblack.com/reference/enterprise-response/latest/rest-api/",
        "https://developer.carbonblack.com/reference/enterprise-response/authentication/",
    ],
    "input": "uuid",
    "output": "Linked MISP objects (edr-report, process, file) or an annotation for an empty search.",
}


def _lookup(client, kind, value):
    data = client.request("/api/v2/alert", params={"q": f'unique_id:"{value}"', "rows": 1})
    if data.get("incomplete_results"):
        raise cb.CarbonBlackError("Incomplete Carbon Black EDR alert search.")
    for row in cb.records(data["results"], data["total_results"], 1):
        cb.require_match(cb.normalize("uuid", row["unique_id"]), value)
        details = {"Type": row.get("alert_type"), "Severity": row.get("alert_severity"), "Status": row.get("status")}
        yield from report_objects(
            "Carbon Black EDR",
            value,
            row.get("sensor_id"),
            row.get("hostname"),
            details,
            dict(row, process_md5=row.get("md5")),
            (row.get("created_time"),) * 2,
        )


def handler(q=False):
    return cb.expand(q, mispattributes["input"], cb.EDR, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
