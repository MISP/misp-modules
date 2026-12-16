from misp_modules.lib import eset_connect as eset

moduleconfig = eset.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["uuid", "hostname", "ip-src", "ip-dst"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "ESET Connect Device",
    "description": "Look up a managed device by device UUID, system hostname or primary local IP address.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "ESET Connect API read access"],
    "features": (
        "Uses exact hostname or local address filters and includes the operating system, public address and device"
        " status when available."
    ),
    "references": [
        "https://help.eset.com/protect_cloud/en-US/eset_connect.html",
        "https://help.eset.com/eset_connect/en-US/device_management_v1_devices_get.html",
    ],
    "input": "uuid, hostname, ip-src, ip-dst",
    "output": "Returns device objects.",
}


def _lookup(client, kind, value):
    path = "/v1/devices"
    if kind == "uuid":
        rows = [client.detail(path, "device", value)]
    else:
        hostname = kind == "hostname"
        key = "systemHostname" if hostname else "primaryLocalIpAddress"
        rows = client.pages(path, "devices", **{"systemHostnames" if hostname else "primaryLocalIpAddresses": value})
    for row in rows:
        if kind != "uuid":
            candidate = row.get(key)
            if not candidate or eset.normalize(kind, candidate).casefold() != value.casefold():
                continue
        system = row.get("operatingSystem") or {}
        fields = [
            ("name", row.get("displayName") or row.get("systemHostname") or row["uuid"]),
            ("alias", row["uuid"]),
            ("dns-name", row.get("systemHostname")),
            ("OS", system.get("displayName")),
            ("device-type", row.get("deviceType")),
            ("status", row.get("functionalityStatus")),
            ("description", row.get("description")),
        ]
        for address in dict.fromkeys((row.get("primaryLocalIpAddress"), row.get("publicIpAddress"))):
            if address:
                fields.append(("ip-address", eset.normalize("ip-src", address)))
        yield eset.make_object("device", fields, eset.window(row, last=row.get("lastSyncTime")))


def handler(q=False):
    return eset.expand(q, mispattributes["input"], "device-management", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
