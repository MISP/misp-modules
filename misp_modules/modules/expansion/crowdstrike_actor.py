"""Find Falcon Intelligence actor profiles."""

import re

from falconpy import Intel

from misp_modules.lib import crowdstrike as falcon

moduleconfig = falcon.CONFIG
mispattributes = {
    "topics": ["Threat actors and campaigns", "Threat intelligence lookups"],
    "input": ["threat-actor", "text"],
    "format": "misp_standard",
    "objects": ["intrusion-set"],
    "output": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "CrowdStrike Falcon Actors",
    "description": "Search Falcon Intelligence for threat actor profiles.",
    "module-type": ["expansion"],
    "logo": "crowdstrike.png",
    "requirements": ["crowdstrike-falconpy", "Actors (Falcon Intelligence) Read"],
    "features": (
        "Set api_id to the OAuth2 client ID and apikey to its secret. Returns up to ten full-text matches with"
        " aliases, objectives and first and last activity dates when available."
    ),
    "references": [falcon.INTEL_DOCS + "#queryintelactorentities"],
    "input": "A threat-actor or text attribute.",
    "output": "An intrusion-set object for each matching actor.",
}


def _lookup(client, value, source):
    response = client.query_actor_entities(q=value, fields="__full__", limit=falcon.LIMIT)
    for row in falcon.resources(response)[: falcon.LIMIT]:
        name = falcon.text(row.get("name"))
        if not name:
            continue
        description = falcon.text(row.get("description")) or row.get("short_description")
        fields = [("name", name), ("description", description)]
        aliases = row.get("known_as")
        if isinstance(aliases, str):
            aliases = re.split(r"[,;\n]", aliases)
        fields.extend(("aliases", alias) for alias in falcon.strings(aliases) if alias.casefold() != name.casefold())
        for goal in row.get("objectives") or []:
            if isinstance(goal, dict):
                fields.append(("goals", goal.get("value") or goal.get("name")))

        # Profile creation and modification dates do not indicate actor activity.
        record = dict(row)
        for bound, activity in (("first_seen", "first_activity_date"), ("last_seen", "last_activity_date")):
            if not record.get(bound):
                record[bound] = row.get(activity) or None
        actor = falcon.make_object("intrusion-set", record, fields, "actor")
        actor.add_reference(source, "related-to")
        yield actor


def handler(q=False):
    return falcon.expand(q, mispattributes["input"], Intel, _lookup)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
