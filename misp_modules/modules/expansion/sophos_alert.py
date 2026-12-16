from misp_modules.lib import sophos

moduleconfig = sophos.CONFIG
mispattributes = {
    "topics": ["Alerts and incidents"],
    "input": ["uuid"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "edr-report", "user-account"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Sophos Central Alert",
    "description": "Retrieve a Sophos Common API alert by its UUID.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Sophos tenant service principal"],
    "features": "Reads one alert and its associated agent and user when available.",
    "references": ["https://developer.sophos.com/reference/common-v1/"],
    "input": "uuid",
    "output": "Returns an edr-report and an optional user-account object.",
}


def _lookup(tenant, kind, value):
    alert = tenant.get(f"/common/v1/alerts/{value}")
    if alert["id"] != value:
        raise ValueError
    agent = alert.get("managedAgent") or {}
    when = alert.get("raisedAt")
    details = [
        ("id", value),
        ("product", alert.get("product")),
        ("endpoint-id", agent.get("id")),
        ("comment", alert.get("description")),
    ]
    if agent.get("type") in ("server", "computer"):
        details.append(("hostname", agent.get("name")))
    context = " / ".join(str(alert[k]) for k in ("category", "type", "severity") if alert.get(k))
    report = sophos.make_object("edr-report", details, when, when, "Sophos alert " + context)
    person = alert.get("person")
    if person:
        account = sophos.make_object(
            "user-account", [("user-id", person["id"]), ("username", person.get("name"))], when, when
        )
        report.add_reference(account.uuid, "related-to")
        yield account
    yield report


def handler(q=False):
    return sophos.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
