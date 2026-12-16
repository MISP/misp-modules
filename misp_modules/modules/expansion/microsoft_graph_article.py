from misp_modules.lib import microsoft_graph as graph
from misp_modules.lib import microsoft_graph_intelligence as intel

moduleconfig = graph.CONFIG
mispattributes = {
    "topics": ["Threat actors and campaigns", "Threat intelligence lookups"],
    "input": ["text", "malware-type", "domain", "hostname"],
    "format": "misp_standard",
    "objects": ["report", "domain-ip", "file", "url", "annotation"],
    "output": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Microsoft Graph Threat Intelligence Article",
    "description": "Retrieve a Microsoft threat intelligence article and its indicators or search by a single term.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Microsoft Graph ThreatIntelligence.Read.All"],
    "features": (
        "Use a text attribute containing the Graph article ID for a report and up to 50 indicators from the first page."
        " A malware-type, domain or hostname attribute runs a single-term search and returns up to ten report"
        " summaries. The report comment includes the ID for a subsequent lookup."
    ),
    "references": [
        graph.DOCS + "security-article-get?view=graph-rest-1.0",
        graph.DOCS + "security-article-list-indicators?view=graph-rest-1.0",
        graph.DOCS + "security-threatintelligence-list-articles?view=graph-rest-1.0",
    ],
    "input": "text, malware-type, domain, hostname",
    "output": "Linked MISP objects using the following templates: report, domain-ip, file, url, annotation.",
}


def _article(row):
    fields = [("title", row.get("title")), ("summary", intel.content(row, "summary"))]
    report = graph.make_object("report", row, fields, "threat intelligence article")
    for key, label in (("createdDateTime", "Created"), ("lastUpdatedDateTime", "Updated")):
        if stamp := graph.date(row.get(key)):
            report.comment += f" | {label} {stamp.isoformat()}"
    return report


def _lookup(client, kind, value, source):
    if kind != "text" and any(char.isspace() for char in value):
        raise graph.GraphError("Microsoft Graph article search supports a single term.")
    return intel.lookup(client, "threatIntelligence/articles", kind, value, source, _article)


def handler(q=False):
    return graph.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
