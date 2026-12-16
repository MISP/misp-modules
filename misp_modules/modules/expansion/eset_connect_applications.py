from misp_modules.lib import eset_connect as eset

moduleconfig = eset.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "software"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "ESET Connect Installed Applications",
    "description": "List applications reported by ESET for a device UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "ESET Connect API read access"],
    "features": (
        "Returns one software object per reported application with its publisher and version. Coverage depends on what"
        " the device reports."
    ),
    "references": [
        "https://help.eset.com/protect_cloud/en-US/eset_connect.html",
        "https://help.eset.com/eset_connect/en-US/device_management_v1_devices_deviceUuid_applications_get.html",
    ],
    "input": "uuid",
    "output": "Returns software objects.",
}


def _lookup(client, kind, value):
    for row in client.pages(f"/v1/devices/{value}/applications", "applications"):
        version = row.get("version") or {}
        fields = [
            ("name", row["displayName"]),
            ("vendor", row.get("publisherDisplayName")),
            ("version", version.get("name")),
        ]
        yield eset.make_object("software", fields, eset.window(row), f"ESET application {row['uuid']}")


def handler(q=False):
    return eset.expand(q, mispattributes["input"], "device-management", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
