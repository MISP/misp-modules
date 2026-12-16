from misp_modules.lib import sophos

moduleconfig = sophos.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "av-signature", "device"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Sophos Mobile Scan Results",
    "description": "Look up a managed mobile device and its Intercept X scan results by Sophos device UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Sophos tenant service principal"],
    "features": (
        "Reads device details and the first page of up to 50 scan results. A device comment flags additional pages."
    ),
    "references": ["https://developer.sophos.com/reference/mobile-v1/"],
    "input": "uuid",
    "output": "Returns a device linked to av-signature objects.",
}


def _lookup(tenant, kind, value):
    path = f"/mobile/v1/devices/{value}"
    row = tenant.get(path, fields="id,name,modelName,os,healthState,createdAt,lastSeenAt")
    if row["id"] != value:
        raise ValueError
    system = row.get("os") or {}
    fields = [
        ("name", row.get("name")),
        ("alias", value),
        ("device-type", row.get("modelName")),
        ("OS", system.get("name")),
        ("version", system.get("version")),
        ("status", (row.get("healthState") or {}).get("state")),
    ]
    device = sophos.make_object("device", fields, row.get("createdAt"), row.get("lastSeenAt"), "Sophos Mobile")
    scans = tenant.get(path + "/scan-results", view="full", pageSize=50, pageTotal="true")
    if scans["pages"].get("total", 1) > 1:
        device.comment += " (first page of 50 scan results only)"
    for scan in sophos.records(scans["items"]):
        name = scan.get("threatName") or scan.get("name")
        if not name:
            continue
        when = scan.get("detectedAt")
        signature = sophos.make_object(
            "av-signature",
            [("software", "Sophos Intercept X for Mobile"), ("signature", name), ("text", scan.get("identifier"))],
            when,
            when,
            scan.get("type"),
        )
        device.add_reference(signature.uuid, "has-detection")
        yield signature
    yield device


def handler(q=False):
    return sophos.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
