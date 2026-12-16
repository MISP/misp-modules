import re
from urllib.parse import urlsplit

from misp_modules.lib import gravityzone as gz
from misp_modules.lib.gravityzone_incident import summary

moduleconfig = gz.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Endpoint security"],
    "input": ["text", "link", "url"],
    "format": "misp_standard",
    "output": [],
    "objects": ["incident", "device", "file", "process", "domain-ip", "url", "annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Bitdefender GravityZone Incident",
    "description": "Retrieve a GravityZone endpoint or organization incident and linked evidence.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "GravityZone Control Center API read access"],
    "features": (
        "Supply the 24-character hexadecimal incident ID as text or use the HTTPS console link ending in"
        " #!/incidents/view/ID. Only the ID goes to the configured API. The module maps incident status, priority,"
        " severity, attack types and selected endpoint, file, process, IP and URL nodes. It omits command lines, user"
        " accounts and raw alert payloads."
    ),
    "references": [
        "https://www.bitdefender.com/business/support/en/77209-125277-public-api.html",
        "https://www.bitdefender.com/business/support/en/77209-1464000-getincident.html",
    ],
    "input": "text, link, url",
    "output": "Linked MISP objects (incident, device, file, process, domain-ip, url).",
}


def _file(data, times):
    fields = [("filename", data.get("name")), ("fullpath", data.get("path")), ("size-in-bytes", data.get("size"))]
    for key in ("md5", "sha256"):
        if data.get(key):
            fields.append((key, gz.normalize(key, data[key])))
    return gz.make_object("file", fields, gz.window(data, *times))


def _entities(node):
    kind = node["type"]
    details = node.get("details") or {}
    times = gz.window(details, *gz.window(node))
    if kind in ("endpoint", "container_host", "server"):
        fields = [
            ("name", details.get("name") or node.get("name")),
            ("alias", details.get("endpointId") or details.get("id")),
        ]
        for ip in details.get("ips") or [details.get("ip")]:
            if ip:
                fields.append(("ip-address", gz.normalize("ip-src", ip)))
        if any(v for k, v in fields if k in ("name", "alias")):
            yield gz.make_object("device", fields, times)
    elif kind == "file" and details:
        yield _file(details, times)
    elif kind == "process_execution":
        image = _file(details["file"], times) if details.get("file") else None
        if image:
            yield image
        proc = details.get("process")
        if proc:
            fields = [
                ("name", proc.get("name") or node.get("name")),
                ("pid", proc.get("pid")),
                ("parent-pid", (proc.get("parent") or {}).get("pid")),
            ]
            date = proc.get("date")
            process = gz.make_object("process", fields, gz.window(proc, *(times if any(times) else (date, date))))
            if image:
                process.add_reference(image.uuid, "executes")
            yield process
    elif kind == "ip" and details.get("ip"):
        fields = [("ip", gz.normalize("ip-src", details["ip"]))]
        fields.extend(("domain", domain) for domain in details.get("domains") or [])
        yield gz.make_object("domain-ip", fields, times)
    elif kind == "domain":
        url = (details.get("domain") or {}).get("requestedURL")
        if url:
            parts = urlsplit(url)
            if parts.scheme in ("https", "http") and parts.hostname and parts.username is None:
                yield gz.make_object("url", [("url", url)], times)


def _lookup(client, kind, value):
    if kind in ("link", "url"):
        parts = urlsplit(value)
        match = re.fullmatch(r"!/incidents/view/([0-9a-fA-F]{24})/?", parts.fragment)
        if parts.scheme != "https" or not parts.hostname or parts.username is not None or not match:
            raise gz.GravityZoneError("Expected a GravityZone incident link.")
        value = match[1]
    target = gz.identifier(value)
    row = client.call("v1.2/jsonrpc/incidents", "getIncident", id=target)
    if gz.identifier(row["incidentId"]) != target:
        raise gz.GravityZoneError("GravityZone returned a different incident.")
    incident = summary(row)
    yield incident
    details = row.get("details") or {}
    nodes = details.get("nodes") or []
    if not any(n.get("type") == "endpoint" for n in nodes) and details.get("computerName"):
        nodes = [
            *nodes,
            {
                "type": "endpoint",
                "name": details["computerName"],
                "details": {"id": details.get("computerId"), "ip": details.get("computerIp")},
            },
        ]
    for node in nodes:
        for obj in _entities(node):
            obj.add_reference(incident.uuid, "part-of")
            yield obj


def handler(q=False):
    return gz.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
