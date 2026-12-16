from misp_modules.lib import gravityzone as gz
from misp_modules.lib.gravityzone_incident import summary

moduleconfig = gz.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Endpoint security"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["incident", "annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Bitdefender GravityZone Endpoint Incidents",
    "description": "Find endpoint and organization incidents involving one GravityZone endpoint.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "GravityZone Control Center API read access"],
    "features": (
        "Supply the 24-character hexadecimal endpoint ID as text. The server filters incidents by endpointId. Each"
        " result includes the incident ID, priority, severity, status, attack types and main action when available."
    ),
    "references": [
        "https://www.bitdefender.com/business/support/en/77209-125277-public-api.html",
        "https://www.bitdefender.com/business/support/en/77209-1463999-getincidentslist.html",
    ],
    "input": "text",
    "output": "Linked MISP objects (incident).",
}


def _lookup(client, kind, value):
    filters = {"endpointId": gz.identifier(value)}
    for row in client.pages("v1.2/jsonrpc/incidents", "getIncidentsList", filters=filters):
        yield summary(row)


def handler(q=False):
    return gz.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
