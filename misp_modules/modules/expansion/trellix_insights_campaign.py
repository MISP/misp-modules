from misp_modules.lib import trellix

moduleconfig = trellix.CONFIG + ["insights_scope"]
mispattributes = {
    "topics": ["Threat actors and campaigns", "Threat intelligence lookups"],
    "input": ["uuid", "campaign-name"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "report", "domain-ip", "file", "mutex", "url"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Trellix Insights Campaign",
    "description": "Find an Insights campaign by UUID or exact name and retrieve its indicators.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Trellix tenant API key and OAuth client credentials"],
    "features": (
        "Links the campaign report to file hashes, IPs, domains, mutexes and URLs. Name lookups must match one"
        " campaign. The IOC query reads at most four pages of 25 entries."
    ),
    "references": ["https://developer.manage.trellix.com/public/mvision/apis/home"],
    "input": "uuid, campaign-name",
    "output": "Returns report, domain-ip, file, mutex and url objects.",
}


def _indicator(row):
    kind, value = row["type"].lower(), row["value"]
    times = trellix.window(row)
    if kind in trellix.HASH_LENGTH:
        return trellix.make_object("file", [(kind, value)], times)
    if kind == "ip":
        value = trellix.normalize("ip-dst", value)
    if kind in ("ip", "domain"):
        return trellix.make_object("domain-ip", [(kind, value)], times)
    if kind == "url":
        return trellix.make_object("url", [("url", value)], times)
    if kind == "mutex":
        return trellix.make_object("mutex", [("name", value)], times)
    raise trellix.TrellixError("Unsupported Trellix campaign indicator type.")


def _lookup(client, kind, value):
    path = "/insights/v2/campaigns"
    if kind == "uuid":
        campaign = client.detail(path, value)
    else:
        matches = [
            item
            for item in client.pages(path, **{"filter[name][eq]": value})
            if item["attributes"]["name"].casefold() == value.casefold()
        ]
        if not matches:
            return
        if len(matches) > 1:
            raise trellix.TrellixError("Multiple Trellix campaigns matched. Use the campaign UUID.")
        campaign = matches[0]["attributes"]
        value = trellix.normalize("uuid", matches[0]["id"])

    fields = [
        ("title", campaign["name"]),
        ("summary", campaign.get("description")),
        ("link", campaign.get("kb-article-link")),
        ("type", "Report"),
    ]
    report = trellix.make_object("report", fields, trellix.window(campaign), f"Trellix Insights campaign {value}")
    for item in client.pages("/insights/v2/iocs", **{"filter[campaign][id]": value}):
        indicator = _indicator(item["attributes"])
        report.add_reference(indicator.uuid, "references")
        yield indicator
    yield report


def handler(q=False):
    return trellix.expand(q, mispattributes["input"], trellix.INSIGHTS, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
