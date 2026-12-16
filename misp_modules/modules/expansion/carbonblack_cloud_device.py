from misp_modules.lib import carbonblack as cb
from misp_modules.lib.carbonblack.device import device

moduleconfig = cb.Cloud.config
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
    "name": "Carbon Black Cloud Device",
    "description": "Look up a Carbon Black Cloud device by ID, hostname or IP address.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Carbon Black Cloud API access"],
    "features": (
        "Returns a device with its ID as an alias, operating system, status, MAC address and last reported "
        "IP addresses. Registration and last contact define the observation window."
    ),
    "references": [
        "https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/devices-api/",
        "https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/",
    ],
    "input": "text, hostname, ip-src, ip-dst",
    "output": "Linked MISP objects (device) or an annotation for an empty search.",
}


def _lookup(client, kind, value):
    path = f"/appservices/v6/orgs/{client.org}/devices"
    if kind == "hostname":
        value = value.lower()
    if kind == "text":
        row = client.request(f"{path}/{cb.number(value)}")
        cb.require_match(str(row["id"]), value)
        rows = [row]
    else:
        data = client.request(path + "/_search", body={"query": f'"{value}"', "start": 0, "rows": 100})
        rows = cb.records(data["results"], data["num_found"], 100)
    for row in rows:
        name = row.get("name") or ""
        if kind == "hostname" and name.rsplit("\\", 1)[-1].lower() != value:
            continue
        addresses = [
            cb.normalize("ip-src", row[key])
            for key in ("last_internal_ip_address", "last_external_ip_address")
            if row.get(key)
        ]
        if kind in ("ip-src", "ip-dst") and value not in addresses:
            continue
        times = row.get("registered_time"), row.get("last_contact_time")
        yield device(
            name,
            row["id"],
            row.get("os"),
            row.get("os_version"),
            row.get("status"),
            addresses,
            row.get("mac_address"),
            times,
        )


def handler(q=False):
    return cb.expand(q, mispattributes["input"], cb.Cloud, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
