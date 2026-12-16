from misp_modules.lib import eset_connect as eset
from misp_modules.lib import eset_detections

moduleconfig = eset.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Endpoint security"],
    "input": ["uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "edr-report", "file", "url"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "ESET Connect Detection Group",
    "description": "Retrieve an ESET detection group by UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "ESET Connect API read access"],
    "features": (
        "Links the detection report to the scanned file and URL when available. Includes group size, resolved count and"
        " occurrence UUIDs."
    ),
    "references": [
        "https://help.eset.com/protect_cloud/en-US/eset_connect.html",
        "https://help.eset.com/eset_connect/en-US/incident_management_v2_detection-groups_detectionGroupUuid_get.html",
    ],
    "input": "uuid",
    "output": "Returns edr-report, file and url objects.",
}


def _lookup(client, kind, value):
    row = client.detail("/v2/detection-groups", "detectionGroup", value)
    yield from eset_detections.objects(row)


def handler(q=False):
    return eset.expand(q, mispattributes["input"], "incident-management", _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
