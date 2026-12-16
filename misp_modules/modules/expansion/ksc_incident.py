from misp_modules.lib import ksc

moduleconfig = ksc.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Case management", "Endpoint security"],
    "input": ["counter"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "incident", "device"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Kaspersky Security Center Incident",
    "description": "Retrieve a KSC incident by numeric incident ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "KSC 15.1 Administration Server with read access"],
    "features": (
        "Uses HostGroup.FindIncidents to return the reported incident type, severity, handling state and linked"
        " endpoint. Excludes user identities and free-text incident bodies."
    ),
    "references": [
        "https://support.kaspersky.com/ksc/15.1/211453",
        "https://support.kaspersky.com/help/KSC/15.1/KSCAPI/a00094.html",
    ],
    "input": "counter",
    "output": "Returns incident and device objects.",
}


SEVERITY = {1: "Information", 2: "Warning", 3: "Critical"}


def _lookup(client, kind, value):
    fields = [
        "KLINCDT_ID",
        "KLINCDT_TYPE",
        "KLINCDT_TYPE_DISPLAY_NAME",
        "KLINCDT_SEVERITY",
        "KLINCDT_IS_HANDLED",
        "KLHST_WKS_HOSTNAME",
        "KLHST_WKS_DN",
        "KLHST_WKS_WINHOSTNAME",
    ]
    for row in client.host_group(
        "FindIncidents", strFilter=f"(KLINCDT_ID={value})", pFieldsToReturn=fields, pFieldsToOrder=[]
    ):
        if str(row["KLINCDT_ID"]) != value:
            continue
        name = row.get("KLINCDT_TYPE_DISPLAY_NAME") or row.get("KLINCDT_TYPE") or f"KSC incident {value}"
        attrs = [
            ("name", name),
            ("incident_type", row.get("KLINCDT_TYPE")),
            ("criticality", SEVERITY.get(row.get("KLINCDT_SEVERITY"))),
        ]
        if isinstance(row.get("KLINCDT_IS_HANDLED"), bool):
            attrs.append(("investigation_status", "Handled" if row["KLINCDT_IS_HANDLED"] else "Unhandled"))
        incident = ksc.make_object("incident", attrs, comment=f"KSC incident {value}")
        host = row.get("KLHST_WKS_DN") or row.get("KLHST_WKS_WINHOSTNAME")
        if host or row.get("KLHST_WKS_HOSTNAME"):
            device = ksc.make_object("device", [("name", host), ("alias", row.get("KLHST_WKS_HOSTNAME"))])
            incident.add_reference(device.uuid, "involves")
            yield device
        yield incident


def handler(q=False):
    return ksc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
