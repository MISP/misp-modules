from misp_modules.lib import ksc

moduleconfig = ksc.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Endpoint security"],
    "input": ["counter", "hostname"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "edr-report", "av-signature"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Kaspersky Security Center Event",
    "description": "Retrieve a KSC event by numeric event database ID or exact NetBIOS hostname.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "KSC 15.1 Administration Server with read access"],
    "features": (
        "Queries EventsSrvViewName for event type, severity, product and endpoint details. Virus and suspicious object"
        " events can include a linked antivirus signature."
    ),
    "references": [
        "https://support.kaspersky.com/ksc/15.1/211453",
        "https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00213.html",
    ],
    "input": "counter, hostname",
    "output": "Returns edr-report and av-signature objects.",
}


DETECTIONS = {"GNRL_EV_VIRUS_FOUND", "GNRL_EV_SUSPICIOUS_OBJECT_FOUND"}


def _lookup(client, kind, value):
    if kind == "counter":
        condition = f"(event_db_id={value})"
    else:
        condition = f"(KLEVP_EVENT_HOST_NETBIOSNAME={ksc.quoted(value)})"
    fields = [
        "event_db_id",
        "event_type",
        "event_type_display_name",
        "GNRL_EA_SEVERITY",
        "product_name",
        "hostname",
        "KLEVP_EVENT_HOST_NETBIOSNAME",
        "rise_time",
        "GNRL_EA_PARAM_5",
    ]
    for row in client.view("EventsSrvViewName", condition, fields):
        host = row.get("KLEVP_EVENT_HOST_NETBIOSNAME")
        key = str(row["event_db_id"]) if kind == "counter" else host
        if not key or key.casefold() != value.casefold():
            continue
        when = row.get("rise_time")
        product = row.get("product_name") or "Kaspersky Security Center"
        summary = row.get("event_type_display_name") or row["event_type"]
        if row.get("GNRL_EA_SEVERITY") is not None:
            summary += f" (severity {row['GNRL_EA_SEVERITY']})"
        attrs = [
            ("id", row["event_db_id"]),
            ("product", product),
            ("hostname", host),
            ("endpoint-id", row.get("hostname")),
            ("comment", summary),
        ]
        report = ksc.make_object("edr-report", attrs, when, when, "KSC event")
        if row.get("event_type") in DETECTIONS and row.get("GNRL_EA_PARAM_5"):
            signature = ksc.make_object(
                "av-signature", [("software", product), ("signature", row["GNRL_EA_PARAM_5"])], when, when
            )
            report.add_reference(signature.uuid, "references")
            yield signature
        yield report


def handler(q=False):
    return ksc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
