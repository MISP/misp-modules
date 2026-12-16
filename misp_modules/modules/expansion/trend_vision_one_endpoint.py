from misp_modules.lib import trend_vision_one as v1

moduleconfig = v1.CONFIG
mispattributes = {
    "topics": ["Endpoint security", "Network infrastructure"],
    "input": ["hostname", "uuid", "ip-src", "ip-dst"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "TrendAI Vision One Endpoint",
    "description": "Look up a Vision One endpoint by name, agent GUID or IP address.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "TrendAI Vision One API read access"],
    "features": (
        "Uses the endpoint inventory query and checks each result for an exact match. The device alias stores the agent"
        " GUID. Names, MAC addresses and IPs are read from the inventory value fields. Login accounts are omitted."
    ),
    "references": [
        "https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/detection-and-response",
        "https://github.com/trendmicro/tm-v1-api-mockup/tree/main/src/main/resources/mappings/xdr/v3/search",
    ],
    "input": "hostname, uuid, ip-src, ip-dst",
    "output": "Linked MISP objects (device).",
}


def _value(row, key):
    data = row.get(key)
    return data.get("value") if isinstance(data, dict) else data


def _lookup(client, kind, value):
    field = {"hostname": "endpointName", "uuid": "agentGuid", "ip-src": "ip", "ip-dst": "ip"}[kind]
    for row in client.items("eiqs/endpoints", query=f"{field} eq '{value}'"):
        candidates = v1.values(_value(row, field))
        if not any(v1.normalize(kind, c) == value for c in candidates if c):
            continue
        name = _value(row, "endpointName")
        guid = row.get("agentGuid")
        fields = [
            ("name", name or guid or value),
            ("alias", guid),
            ("OS", row.get("osDescription") or row.get("osName")),
            ("version", row.get("osVersion")),
        ]
        for ip in dict.fromkeys(v1.values(_value(row, "ip"))):
            if ip:
                fields.append(("ip-address", v1.normalize("ip-src", ip)))
        macs = list(dict.fromkeys(v1.values(_value(row, "macAddress"))))
        if macs:
            fields.append(("MAC-address", macs[0]))
            if len(macs) > 1:
                fields.append(("description", "Additional MAC addresses: " + ", ".join(macs[1:])))
        yield v1.make_object("device", fields, v1.window(row), "TrendAI Vision One endpoint")


def handler(q=False):
    return v1.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
