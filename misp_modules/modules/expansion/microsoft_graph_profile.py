from misp_modules.lib import microsoft_graph as graph
from misp_modules.lib import microsoft_graph_intelligence as intel

moduleconfig = graph.CONFIG
mispattributes = {
    "topics": ["Threat actors and campaigns", "Threat intelligence lookups"],
    "input": ["text", "threat-actor"],
    "format": "misp_standard",
    "objects": ["intrusion-set", "software", "report", "domain-ip", "file", "url", "annotation"],
    "output": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Microsoft Graph Threat Intelligence Profile",
    "description": "Retrieve an actor or tool profile and its indicators or search by actor name.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Microsoft Graph ThreatIntelligence.Read.All"],
    "features": (
        "Use a text attribute containing the Graph intelligence profile ID for a profile and up to 50 indicators from"
        " the first page. A threat-actor attribute searches for actor profiles and returns up to ten matches. The"
        " object comment includes the ID for a subsequent lookup."
    ),
    "references": [
        graph.DOCS + "security-intelligenceprofile-get?view=graph-rest-1.0",
        graph.DOCS + "security-intelligenceprofile-list-indicators?view=graph-rest-1.0",
        graph.DOCS + "security-threatintelligence-list-intelprofiles?view=graph-rest-1.0",
    ],
    "input": "text, threat-actor",
    "output": (
        "Linked MISP objects using the following templates: intrusion-set, software, report, domain-ip, file, url,"
        " annotation."
    ),
}


def _profile(row):
    title = graph.text(row.get("title"))
    if not title:
        raise graph.GraphError("Microsoft Graph returned a profile without a title.")
    description = intel.content(row, "description") or intel.content(row, "summary")
    aliases = row.get("aliases")
    aliases = (
        list(dict.fromkeys(alias for a in aliases if (alias := graph.text(a)))) if isinstance(aliases, list) else []
    )
    kind = row.get("kind")
    if kind == "actor":
        template = "intrusion-set"
        fields = [("name", title), ("description", description)]
        fields.extend(("aliases", alias) for alias in aliases if alias.casefold() != title.casefold())
    elif kind == "tool":
        template = "software"
        fields = [("name", title)]
    else:
        template = "report"
        fields = [("title", title), ("summary", description), ("type", kind)]
    obj = graph.make_object(template, row, fields, "intelligence profile", first=row.get("firstActiveDateTime"))
    if kind == "tool":
        if aliases:
            obj.comment += " | Aliases: " + ", ".join(aliases)
        if description:
            obj.comment += " | " + description
    return obj


def _lookup(client, kind, value, source):
    return intel.lookup(client, "threatIntelligence/intelProfiles", kind, value, source, _profile)


def handler(q=False):
    return graph.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
