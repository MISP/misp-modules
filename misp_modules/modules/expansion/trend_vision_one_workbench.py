from misp_modules.lib import trend_vision_one as v1
from misp_modules.lib.observation_times import observation_datetime
from misp_modules.lib.trend_vision_one_indicators import indicator

moduleconfig = v1.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents", "Case management", "Endpoint security"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "device", "domain-ip", "email", "file", "incident", "ip-port", "url"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "TrendAI Vision One Workbench Alert",
    "description": "Retrieve one Vision One Workbench alert with linked hosts and indicators.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "TrendAI Vision One API read access"],
    "features": (
        "Maps the alert model, status, severity, score, affected hosts and supported file, network and email"
        " indicators. The module omits account entities and command lines and leaves the investigation status"
        " unchanged."
    ),
    "references": [
        "https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/check-incident-details",
        "https://github.com/trendmicro/tm-v1-api-mockup/tree/main/src/main/resources/mappings/xdr/v3/workbench/alert",
    ],
    "input": "text",
    "output": "Linked MISP objects (incident, device, file, ip-port, domain-ip, url, email).",
}


def _times(alert):
    times = v1.window(alert)
    if any(times):
        return times
    matches = []
    for rule in alert.get("matchedRules") or []:
        for record in rule.get("matchedFilters") or []:
            for event in [record, *(record.get("matchedEvents") or [])]:
                instant = observation_datetime(event.get("matchedDateTime"))
                if instant:
                    matches.append(instant)
    return min(matches, default=None), max(matches, default=None)


def _hosts(alert):
    scope = alert.get("impactScope") or {}
    entities = scope.get("entities") if isinstance(scope, dict) else scope
    for entity in entities or []:
        host = entity.get("entityValue")
        if entity.get("entityType") != "host" or not isinstance(host, dict):
            continue
        if not host.get("name") and not host.get("guid"):
            continue
        fields = [("name", host.get("name")), ("alias", host.get("guid"))]
        for address in v1.values(host.get("ips")):
            try:
                fields.append(("ip-address", v1.normalize("ip-src", address)))
            except ValueError:
                continue
        yield v1.make_object("device", fields, v1.window(entity))


def _lookup(client, kind, value):
    alert = client.detail("workbench/alerts", v1.identifier(value))
    comment = f"Vision One Workbench {value}"
    fields = [
        ("name", alert.get("model") or comment),
        ("description", alert.get("description")),
        ("investigation_status", alert.get("status") or alert.get("investigationStatus")),
        ("determination", alert.get("investigationResult")),
        ("criticality", alert.get("severity")),
        ("detection_method", alert.get("alertProvider")),
    ]
    if alert.get("score") is not None:
        fields.append(("score", f"Vision One: {alert['score']}"))
    incident = v1.make_object("incident", fields, _times(alert), comment)
    yield incident
    for host in _hosts(alert):
        host.add_reference(incident.uuid, "part-of")
        yield host
    for item in alert.get("indicators") or []:
        obj = indicator(item.get("type"), item.get("value"), item, comment)
        if obj:
            obj.add_reference(incident.uuid, "related-to")
            yield obj


def handler(q=False):
    return v1.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
