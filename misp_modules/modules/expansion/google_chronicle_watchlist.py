from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_entities import entity_objects

moduleconfig = gc.CONFIG + ["watchlist"]
mispattributes = {
    "topics": ["Alerts and incidents", "Endpoint security"],
    "input": ["hostname", "domain", "ip-src", "ip-dst", "email-src", "email-dst", "md5", "sha1", "sha256"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Google Chronicle Watchlist Membership",
    "description": "Check whether an indicator matches a member of a Chronicle watchlist.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Google SecOps OAuth access", "google-auth for optional ADC"],
    "features": (
        "Compares typed entity values locally and returns only matching membership annotations. Unrelated watchlist"
        " records and user properties remain private."
    ),
    "references": [
        "https://docs.cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.watchlists/listEntities"
    ],
    "input": "hostname, domain, ip-src, ip-dst, email-src, email-dst, md5, sha1, sha256",
    "output": "Linked MISP objects (annotation).",
}

RELATIONS = {
    "domain": ("domain-ip", "domain"),
    "hostname": ("device", "name"),
    "ip-src": ("ip-port", "ip"),
    "ip-dst": ("ip-port", "ip"),
    "email-src": ("email", "from"),
    "email-dst": ("email", "from"),
    **{k: ("file", k) for k in gc.HASHES},
}


def _lookup(client, kind, value):
    identifier = client.config.get("watchlist")
    if not identifier:
        raise gc.ChronicleError("Configure a Chronicle watchlist ID.")
    template, relation = RELATIONS[kind]
    route = f"/watchlists/{gc.segment(identifier)}:listEntities"
    for row in client.pages(route, "entities", version="v1alpha"):
        for item in entity_objects(row):
            if item.name != template:
                continue
            if any(
                attr.object_relation == relation and attr.value.casefold() == value.casefold()
                for attr in item.attributes
            ):
                times = (getattr(item, "first_seen", None), getattr(item, "last_seen", None))
                yield gc.obj("annotation", [("text", f"Matched Chronicle watchlist {identifier}")], times)
                break


def handler(q=False):
    return gc.expand(q, mispattributes["input"], _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
