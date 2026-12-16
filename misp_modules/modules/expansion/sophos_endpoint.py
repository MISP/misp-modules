import re
from ipaddress import ip_address

from misp_modules.lib import sophos

moduleconfig = sophos.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["hostname", "ip-src", "ip-dst", "mac-address", "uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Sophos Endpoint",
    "description": "Look up managed computers and servers in a Sophos tenant.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Sophos tenant service principal"],
    "features": (
        "Matches a hostname, IP address, MAC address or endpoint UUID. Hostname substring matches are filtered locally."
    ),
    "references": ["https://developer.sophos.com/reference/endpoint-v1/"],
    "input": "hostname, ip-src, ip-dst, mac-address, uuid",
    "output": "Returns device objects with OS, health and network addresses.",
}


FILTERS = {
    "hostname": "hostnameContains",
    "ip-src": "ipAddresses",
    "ip-dst": "ipAddresses",
    "mac-address": "macAddresses",
    "uuid": "ids",
}


def _lookup(tenant, kind, value):
    selection = "id,type,hostname,os,health,ipv4Addresses,ipv6Addresses,macAddresses,lastSeenAt"
    for row in tenant.pages("/endpoint/v1/endpoints", fields=selection, **{FILTERS[kind]: value}):
        hostname = row["hostname"]
        if kind == "hostname" and hostname.casefold() != value.casefold():
            continue
        addresses = {str(ip_address(ip)) for key in ("ipv4Addresses", "ipv6Addresses") for ip in row.get(key, [])}
        if kind in ("ip-src", "ip-dst") and value not in addresses:
            continue
        macs = []
        for raw in row.get("macAddresses", []):
            compact = re.sub("[-:.]", "", raw.lower())
            if re.fullmatch("[0-9a-f]{12}", compact):
                macs.append(":".join(compact[i : i + 2] for i in range(0, 12, 2)))
        if kind == "mac-address":
            mac = value.lower().replace("-", ":")
            if mac not in macs:
                continue
        else:
            mac = macs[0] if macs else None
        if kind == "uuid" and row["id"] != value:
            continue
        fields = [
            ("name", hostname),
            ("alias", row["id"]),
            ("device-type", row.get("type")),
            ("OS", row.get("os", {}).get("name")),
            ("status", row.get("health", {}).get("overall")),
            ("MAC-address", mac),
        ]
        fields.extend(("ip-address", ip) for ip in sorted(addresses))
        yield sophos.make_object("device", fields, last=row.get("lastSeenAt"), comment="Sophos Endpoint")


def handler(q=False):
    return sophos.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
