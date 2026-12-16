"""Retrieve one Falcon alert by its opaque composite ID."""

import re
from ipaddress import ip_address

from falconpy import Alerts

from misp_modules.lib import crowdstrike as falcon

moduleconfig = falcon.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Endpoint security"],
    "input": ["text"],
    "format": "misp_standard",
    "objects": ["edr-report", "crowdstrike-report", "device"],
    "output": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "CrowdStrike Falcon Alert",
    "description": "Retrieve a Falcon alert, detection details and device by composite ID.",
    "module-type": ["expansion"],
    "logo": "crowdstrike.png",
    "requirements": ["crowdstrike-falconpy", "Alerts Read"],
    "features": (
        "Set api_id to the OAuth2 client ID and apikey to its secret. Retrieves one alert without changing its state."
        " Review command lines and internal device details before sharing."
    ),
    "references": ["https://developer.crowdstrike.com/api-reference/collections/alerts/#postentitiesalertsv2"],
    "input": "A text attribute containing one Falcon alert composite ID.",
    "output": "An edr-report with optional crowdstrike-report and device objects.",
}


def _device(row):
    name = falcon.text(row.get("hostname")) or falcon.text(row.get("device_id"))
    if not name:
        return
    fields = [("name", name), ("OS", row.get("os_version"))]
    if address := falcon.text(row.get("local_ip")):
        try:
            fields.append(("ip-address", str(ip_address(address))))
        except ValueError:
            pass
    return falcon.make_object("device", row, fields, "device")


def _detection(row):
    parent = row.get("parent_details")
    digest = falcon.text(row.get("sha256"))
    fields = [
        ("filename", row.get("filename")),
        ("fullpath", row.get("filepath")),
        ("command", row.get("cmdline")),
        ("parent-command", parent.get("cmdline") if isinstance(parent, dict) else None),
    ]
    if re.fullmatch(r"[a-fA-F0-9]{64}", digest) and digest != "0" * 64:
        fields.append(("file-hash", digest))
    detection = falcon.make_object("crowdstrike-report", row, fields, "detection")
    if detection.attributes:
        return detection


def _lookup(client, value, source):
    rows = falcon.resources(client.get_alerts_v2(composite_ids=[value]))
    if not rows:
        return
    if len(rows) != 1 or rows[0].get("composite_id") != value:
        raise falcon.FalconError("The Falcon response did not match the requested alert ID.")
    row = rows[0]
    # The event timestamp describes a single observation. Device history is separate.
    if not row.get("first_seen") and not row.get("last_seen"):
        row = dict(row, first_seen=row.get("timestamp"), last_seen=row.get("timestamp"))
    summary = falcon.strings([row.get("display_name") or row.get("name"), row.get("description")])
    fields = [
        ("id", value),
        ("product", "CrowdStrike Falcon"),
        ("endpoint-id", row.get("agent_id")),
        ("comment", "\n".join(summary)),
    ]
    alert = falcon.make_object("edr-report", row, fields, "alert")
    alert.add_reference(source, "related-to")
    detection = _detection(row)
    device = _device(row["device"]) if isinstance(row.get("device"), dict) else None
    if detection:
        alert.add_reference(detection.uuid, "includes")
    if device:
        alert.add_reference(device.uuid, "observed-on")
    yield alert
    if detection:
        yield detection
    if device:
        yield device


def handler(q=False):
    return falcon.expand(q, mispattributes["input"], Alerts, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
