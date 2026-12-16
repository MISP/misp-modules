from misp_modules.lib import gravityzone as gz

moduleconfig = gz.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["hostname", "mac-address", "text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["device", "annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Bitdefender GravityZone Endpoint",
    "description": "Look up a GravityZone endpoint by exact name, MAC address or managed endpoint ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "GravityZone Control Center API read access"],
    "features": (
        "Use a text attribute for the 24-character hexadecimal endpoint ID. Name and MAC searches use recursive"
        " inventory filters and verify exact matches locally. A name must contain at least three characters. The"
        " returned device alias holds the endpoint ID."
    ),
    "references": [
        "https://www.bitdefender.com/business/support/en/77209-125277-public-api.html",
        "https://www.bitdefender.com/business/support/en/77209-128483-getendpointslist.html",
        "https://www.bitdefender.com/business/support/en/77209-128484-getmanagedendpointdetails.html",
    ],
    "input": "hostname, mac-address, text",
    "output": "Linked MISP objects (device).",
}


def _lookup(client, kind, value):
    if kind == "text":
        target = gz.identifier(value)
        row = client.call("v1.0/jsonrpc/network", "getManagedEndpointDetails", endpointId=target)
        if gz.identifier(row["id"]) != target:
            raise gz.GravityZoneError("GravityZone returned a different endpoint.")
        rows = [row]
    else:
        if kind == "hostname" and (len(value) < 3 or "*" in value):
            raise gz.GravityZoneError("Supply an exact endpoint name of at least three characters.")
        details = {"macs": [value]} if kind == "mac-address" else {"name": value}
        filters = {"depth": {"allItemsRecursively": True}, "details": details}
        rows = client.pages("v1.1/jsonrpc/network", "getEndpointsList", filters=filters)
    for row in rows:
        if kind == "hostname" and row["name"].casefold() != value.casefold():
            continue
        macs = list(dict.fromkeys(gz.normalize("mac-address", mac) for mac in row.get("macs") or []))
        if kind == "mac-address":
            if value not in macs:
                continue
            macs.remove(value)
            macs.insert(0, value)
        fields = [
            ("name", row.get("name")),
            ("alias", gz.identifier(row["id"])),
            ("dns-name", row.get("fqdn")),
            ("OS", row.get("operatingSystem") or row.get("operatingSystemVersion")),
        ]
        for address in dict.fromkeys((row.get("ip"), row.get("publicIp"))):
            if address:
                fields.append(("ip-address", gz.normalize("ip-src", address)))
        if macs:
            # The device template permits a single MAC-address.
            fields.append(("MAC-address", macs[0]))
            if len(macs) > 1:
                fields.append(("description", "Additional MAC addresses: " + ", ".join(macs[1:])))
        yield gz.make_object("device", fields, gz.window(row), "Bitdefender GravityZone endpoint")


def handler(q=False):
    return gz.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
