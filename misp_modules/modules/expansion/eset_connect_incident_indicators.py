from misp_modules.lib import eset_connect as eset
from misp_modules.lib import eset_indicators

moduleconfig = eset.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Case management", "Endpoint security"],
    "input": ["uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "edr-report", "file", "url", "ip-port"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "ESET Connect Incident Indicators",
    "description": "List indicators associated with an ESET incident by incident UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "ESET Connect API read access"],
    "features": (
        "Requests the full indicator view and links event reports to file, URL, network and threat intelligence"
        " evidence."
    ),
    "references": [
        "https://help.eset.com/protect_cloud/en-US/eset_connect.html",
        "https://help.eset.com/eset_connect/en-US/incident_management_v3_incidents_incidentUuid_indicators_get.html",
    ],
    "input": "uuid",
    "output": "Returns edr-report, file, url and ip-port objects.",
}


def _lookup(client, kind, value):
    for row in client.pages(f"/v3/incidents/{value}/indicators", "indicators", view=eset_indicators.FULL):
        yield from eset_indicators.objects(row)


def handler(q=False):
    return eset.expand(q, mispattributes["input"], "incident-management", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
