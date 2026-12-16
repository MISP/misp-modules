"""Import a bounded interval of Sophos SIEM alerts or events."""

import json
import re
import time
from ipaddress import ip_address

from pymisp import MISPEvent
from pymisp.exceptions import PyMISPError

from misp_modules.lib import sophos
from misp_modules.lib.observation_times import observation_datetime

moduleconfig = sophos.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents"],
    "inputSource": [],
    "output": ["MISP objects"],
    "format": "misp_standard",
    "userConfig": {
        "stream": {"type": "String", "message": "alerts (default) or events"},
        "minutes": {"type": "Integer", "message": "Look back 1 to 1440 minutes (default 60)"},
    },
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Sophos SIEM Import",
    "description": "Import a time interval of alerts or events from the Sophos SIEM Integration API.",
    "module-type": ["import"],
    "requirements": ["requests", "pymisp", "Sophos tenant service principal"],
    "features": "Reads up to three pages of 200 records, following the cursor and skipping repeated record IDs.",
    "references": ["https://developer.sophos.com/siem/"],
    "input": "Sophos tenant credentials, stream and lookback in minutes.",
    "output": "EDR reports linked to available AV signatures, files and remote IP addresses.",
}


def _records(tenant, stream, minutes):
    params = {"limit": 200}
    # Without a starting time Sophos returns the full rolling 24-hour window.
    if minutes < 1440:
        params["from_date"] = int(time.time()) - minutes * 60
    seen = set()
    for _ in range(3):
        page = tenant.get(f"/siem/v1/{stream}", **params)
        for row in sophos.records(page["items"]):
            if not isinstance(row["id"], str) or not row["id"]:
                raise ValueError
            if row["id"] not in seen:
                seen.add(row["id"])
                yield row
        if page["has_more"] is False:
            return
        if page["has_more"] is not True or not page.get("next_cursor"):
            raise ValueError
        params = {"cursor": page["next_cursor"], "limit": 200}
    raise sophos.SophosError("Too many Sophos SIEM records. Choose a shorter interval.")


def _objects(row, stream):
    when = observation_datetime(row.get("when")) or observation_datetime(row.get("created_at"))
    fields = [
        ("id", row["id"]),
        ("product", f"Sophos SIEM {stream}"),
        ("endpoint-id", row.get("endpoint_id")),
        ("comment", row.get("name") or row.get("description")),
    ]
    context = " / ".join(str(row[k]) for k in ("type", "severity", "location") if row.get(k))
    report = sophos.make_object("edr-report", fields, when, when, context)
    if row.get("threat"):
        signature = sophos.make_object(
            "av-signature", [("software", "Sophos"), ("signature", row["threat"])], when, when
        )
        report.add_reference(signature.uuid, "includes")
        yield signature
    digest = row.get("appSha256")
    if digest and re.fullmatch(r"[a-fA-F0-9]{64}", digest):
        file_obj = sophos.make_object("file", [("sha256", digest.lower())], when, when)
        report.add_reference(file_obj.uuid, "references")
        yield file_obj
    remote = (row.get("ips_threat_data") or {}).get("remoteIp")
    if remote:
        network = sophos.make_object("ip-port", [("ip", str(ip_address(remote)))], when, when)
        report.add_reference(network.uuid, "references")
        yield network
    yield report


def handler(q=False):
    if q is False:
        return False
    try:
        config = json.loads(q)["config"]
        stream = config.get("stream") or "alerts"
        minutes = int(str(config["minutes"])) if config.get("minutes") not in (None, "") else 60
        if stream not in ("alerts", "events") or not 1 <= minutes <= 1440:
            raise sophos.SophosError("Select alerts or events and 1 to 1440 minutes.")
        tenant = sophos.Tenant(config)
        event = MISPEvent()
        for row in _records(tenant, stream, minutes):
            for obj in _objects(row, stream):
                event.add_object(obj)
        if not event.objects:
            return {"error": "No Sophos SIEM records in this interval."}
        return sophos.results(event)
    except sophos.SophosError as exc:
        return {"error": str(exc)}
    except (AttributeError, KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Sophos SIEM request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
