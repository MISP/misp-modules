"""Find Falcon Intelligence reports and the actors and families they mention."""

from urllib.parse import urlsplit

from falconpy import Intel

from misp_modules.lib import crowdstrike as falcon
from misp_modules.lib.observation_times import observation_datetime

moduleconfig = falcon.CONFIG
mispattributes = {
    "topics": ["Threat actors and campaigns", "Threat intelligence lookups"],
    "input": ["text", "threat-actor", "malware-type", "campaign-name"],
    "format": "misp_standard",
    "objects": ["report", "intrusion-set", "malware"],
    "output": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "CrowdStrike Falcon Intelligence Reports",
    "description": "Search Falcon Intelligence reports and link the actors and malware families they mention.",
    "module-type": ["expansion"],
    "logo": "crowdstrike.png",
    "requirements": ["crowdstrike-falconpy", "Reports (Falcon Intelligence) Read"],
    "features": (
        "Set api_id to the OAuth2 client ID and apikey to its secret. Returns up to ten matching reports with"
        " summaries and links. No PDFs or attachments are downloaded."
    ),
    "references": [falcon.INTEL_DOCS + "#queryintelreportentities"],
    "input": "A text, threat-actor, malware-type or campaign-name attribute.",
    "output": "Report objects with references to intrusion-set and malware objects.",
}


def _link(value):
    url = falcon.text(value)
    try:
        parts = urlsplit(url)
        if parts.scheme in ("http", "https") and parts.hostname and parts.username is None:
            return url
    except ValueError:
        pass


def _mentions(row):
    for actor in row.get("actors") or []:
        if isinstance(actor, dict) and (name := falcon.text(actor.get("name"))):
            yield falcon.make_object("intrusion-set", actor, [("name", name)], "actor")
    for family in row.get("malware") or []:
        if isinstance(family, dict) and (name := falcon.text(family.get("family_name"))):
            fields = [("name", name), ("is_family", True)]
            fields.extend(("alias", alias) for alias in falcon.strings(family.get("community_identifiers")))
            yield falcon.make_object("malware", family, fields, "malware family")


def _lookup(client, value, source):
    response = client.query_report_entities(q=value, fields="__full__", limit=falcon.LIMIT)
    for row in falcon.resources(response)[: falcon.LIMIT]:
        title = falcon.text(row.get("name"))
        if not title:
            continue
        kind = row.get("type")
        if isinstance(kind, dict):
            kind = kind.get("name") or kind.get("value")
        fields = [
            ("title", title),
            ("summary", falcon.text(row.get("summary")) or row.get("short_description")),
            ("link", _link(row.get("url"))),
            ("type", kind),
        ]
        report = falcon.make_object("report", row, fields, "intelligence report")
        for key, label in (("created_date", "Created"), ("last_modified_date", "Modified")):
            if date := observation_datetime(row.get(key)):
                report.comment += f" | {label} {date.isoformat()}"
        report.add_reference(source, "related-to")
        mentions = list(_mentions(row))
        for obj in mentions:
            report.add_reference(obj.uuid, "mentions")
        yield report
        yield from mentions


def handler(q=False):
    return falcon.expand(q, mispattributes["input"], Intel, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
