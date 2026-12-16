from ipaddress import ip_address

from misp_modules.lib import withsecure as ws
from misp_modules.lib.observation_times import set_observation_window

moduleconfig = ws.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["uuid", "text", "hostname", "ip-src", "ip-dst"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "WithSecure Elements Device",
    "description": "Look up a managed device by UUID, exact device name or public IP address.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "WithSecure Elements API read access"],
    "features": "Returns the device ID, name, alias, operating system, type, status and reported IP addresses.",
    "references": ["https://connect.withsecure.com/api-reference/elements/"],
    "input": "uuid, text, hostname, ip-src, ip-dst",
    "output": "Returns device objects.",
}


def _addresses(row):
    seen = set()
    for key in ("publicIpAddress", "ipAddresses", "ipv6Addresses"):
        for raw in (row.get(key) or "").split(","):
            try:
                address = ip_address(raw.strip())
            except ValueError:
                continue
            if address not in seen and "%" not in raw:
                seen.add(address)
                yield "ip-address", str(address)


def _lookup(client, kind, value):
    if kind in ("text", "uuid"):
        key, value = "deviceId", ws.identifier(value)
    elif kind == "hostname":
        if len(value) > 255 or any(char in value for char in "*?"):
            raise ValueError
        key = "name"
    else:
        if "%" in value:
            raise ValueError
        key, value = "publicIpAddress", str(ip_address(value))

    for row in client.items("/devices/v1/devices", limit=100, **{key: value}):
        device_id = ws.identifier(row["id"])
        if key == "deviceId" and device_id != value:
            continue
        if key == "name" and (row.get("name") or "").casefold() != value.casefold():
            continue
        if key == "publicIpAddress" and (not row.get(key) or str(ip_address(row[key])) != value):
            continue
        os = row.get("os") or {}
        fields = [
            ("name", row.get("name")),
            ("alias", device_id),
            ("device-type", row.get("type")),
            ("status", row.get("state")),
            ("OS", " ".join(part for part in (os.get("name"), os.get("version")) if part)),
            *_addresses(row),
        ]
        if row.get("alias") != device_id:
            fields.append(("alias", row.get("alias")))
        # Current addresses and other mutable details have no individual history.
        device = ws.make_object("device", fields, comment="WithSecure Elements registration and latest status update")
        set_observation_window(device, row.get("registrationTimestamp"), row.get("statusUpdateTimestamp"))
        yield device


def handler(q=False):
    return ws.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
