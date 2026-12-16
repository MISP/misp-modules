import re
from ipaddress import ip_address

from misp_modules.lib import trellix

moduleconfig = trellix.CONFIG
mispattributes = {
    "topics": ["Endpoint security"],
    "input": ["hostname", "ip-src", "ip-dst", "uuid", "counter"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Trellix ePO Device",
    "description": "Look up ePO devices by computer name, IP, agent UUID or numeric device ID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Trellix tenant API key and OAuth client credentials"],
    "features": (
        "Checks exact matches locally and returns identifiers, network addresses, OS and management state. Reads up to"
        " four pages of 25 devices."
    ),
    "references": ["https://developer.manage.trellix.com/public/mvision/apis/home"],
    "input": "hostname, ip-src, ip-dst, uuid, counter",
    "output": "Returns device objects.",
}


FILTERS = {
    "hostname": "computerName",
    "ip-src": "ipAddress",
    "ip-dst": "ipAddress",
    "uuid": "agentGuid",
    "counter": "id",
}


def _lookup(client, kind, value):
    key = FILTERS[kind]
    fields = "id,name,computerName,ipAddress,ipHostName,macAddress,agentGuid,osType,osVersion,managed"
    for item in client.pages("/epo/v2/devices", fields=fields, **{f"filter[{key}]": value}):
        row = item["attributes"]
        candidate = str(item["id"]) if key == "id" else row.get(key)
        if not candidate or trellix.normalize(kind, candidate).casefold() != value.casefold():
            continue
        ip = row.get("ipAddress")
        mac = re.sub("[-:.]", "", row.get("macAddress") or "").lower()
        mac = ":".join(mac[i : i + 2] for i in range(0, 12, 2)) if re.fullmatch("[0-9a-f]{12}", mac) else None
        name = row.get("computerName") or row.get("name")
        attrs = [
            ("name", name),
            ("alias", item["id"]),
            ("alias", row.get("agentGuid")),
            ("dns-name", row.get("ipHostName")),
            ("MAC-address", mac),
            ("ip-address", str(ip_address(ip)) if ip else None),
            ("OS", " ".join(row[k] for k in ("osType", "osVersion") if row.get(k))),
        ]
        managed = row.get("managed")
        if managed is not None:
            status = {"true": "Managed", "false": "Unmanaged"}.get(str(managed).lower(), managed)
            attrs.append(("status", status))
        yield trellix.make_object("device", attrs, trellix.window(row), "Trellix ePO device")


def handler(q=False):
    return trellix.expand(q, mispattributes["input"], "epo.device.r", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
