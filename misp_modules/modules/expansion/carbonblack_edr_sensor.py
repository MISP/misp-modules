from misp_modules.lib import carbonblack as cb
from misp_modules.lib.carbonblack.device import device

moduleconfig = cb.EDR.config
mispattributes = {
    "topics": ["Endpoint security", "Network infrastructure"],
    "input": ["text", "hostname", "ip-src", "ip-dst"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Carbon Black EDR Sensor",
    "description": "Look up an on-premises Carbon Black EDR sensor by ID, hostname or IP address.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Carbon Black EDR API access"],
    "features": (
        "Checks hostnames and adapter IPs for exact matches. Returns a device with its sensor ID, OS, "
        "sensor version, status, adapter IPs and the first adapter MAC address."
    ),
    "references": [
        "https://developer.carbonblack.com/reference/enterprise-response/latest/rest-api/",
        "https://developer.carbonblack.com/reference/enterprise-response/authentication/",
    ],
    "input": "text, hostname, ip-src, ip-dst",
    "output": "Linked MISP objects (device) or an annotation for an empty search.",
}


def _lookup(client, kind, value):
    path = "/api/v1/sensor"
    if kind == "text":
        row = client.request(f"{path}/{cb.number(value)}")
        cb.require_match(str(row["id"]), value)
        rows = [row]
    else:
        field = "hostname" if kind == "hostname" else "ip"
        results = client.request(path, params={field: value})
        rows = cb.records(results, len(results), 100)
    for row in rows:
        names = [row.get("computer_name"), row.get("computer_dns_name")]
        if kind == "hostname" and not any(name and name.lower() == value.lower() for name in names):
            continue
        adapters = [pair.split(",") for pair in (row.get("network_adapters") or "").split("|") if pair]
        addresses = [cb.normalize("ip-src", ip) for ip, mac in adapters if ip]
        if kind in ("ip-src", "ip-dst") and value not in addresses:
            continue
        times = row.get("registration_time"), row.get("last_checkin_time")
        yield device(
            names[0] or names[1],
            row["id"],
            row.get("os_environment_display_string"),
            row.get("build_version_string"),
            row.get("status"),
            addresses,
            adapters[0][1] if adapters else None,
            times,
        )


def handler(q=False):
    return cb.expand(q, mispattributes["input"], cb.EDR, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
