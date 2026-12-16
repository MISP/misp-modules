from itertools import islice

from misp_modules.lib.observation_times import set_observation_window

from . import _ransomlook

mispattributes = {
    "topics": ["Threat actors and campaigns", "Threat intelligence lookups"],
    "input": list(_ransomlook.NAME_TYPES),
    "format": "misp_standard",
    "output": [],
    "objects": ["intrusion-set", "ransomware-group-post", "url"],
    "analyst_data": False,
}
moduleinfo = _ransomlook.module_info(
    "RansomLook Group Lookup",
    "Look up a ransomware group, its tracked mirrors and associated posts.",
    "A ransomware group name as a text, free-text or threat-actor attribute.",
    "An intrusion set with related URL and ransomware group post objects.",
    "Looks up the group by name. max_results limits mirror and post objects separately (default 50, maximum 250).",
)
moduleconfig = ["max_results"]


def _mirror(url, location):
    available = location.get("available")
    description = None
    if isinstance(available, bool):
        status = "up" if available else "down"
        description = f"RansomLook reported this mirror {status}."
    obj = _ransomlook.url_object(url, description)
    last_scrape = _ransomlook.date_value(location.get("lastscrape"))
    _ransomlook.add(obj, "last-seen", last_scrape)
    if available is True:
        set_observation_window(obj, last=last_scrape)
    return obj


def _group(value, _attribute_type, config):
    limit = _ransomlook.result_limit(config)
    payload = _ransomlook.request_json(f"group/{_ransomlook.path_segment(value)}", missing_ok=True)
    if payload is None or payload == []:
        return []
    if not isinstance(payload, list) or len(payload) != 2 or not isinstance(payload[0], dict):
        raise _ransomlook.RansomLookError("RansomLook API returned an unexpected group response.")
    metadata, posts = payload
    if metadata.get("private") is True:
        return []

    name = _ransomlook.text_value(metadata.get("name")) or value.lower()
    group = _ransomlook.group_object(name, _ransomlook.text_value(metadata.get("meta")))
    for alias in _ransomlook.string_values(metadata.get("aliases")):
        _ransomlook.add(group, "aliases", alias)
    objects = [group]

    seen_urls = set()
    for location in _ransomlook.records(metadata.get("locations")):
        url = _ransomlook.http_url(location.get("slug"))
        if not url or url in seen_urls:
            continue
        mirror = _mirror(url, location)
        group.add_reference(mirror.uuid, "uses")
        objects.append(mirror)
        seen_urls.add(url)
        if len(seen_urls) == limit:
            break

    post_objects = (obj for hit in _ransomlook.records(posts) if (obj := _ransomlook.post_object(hit, group=name)))
    for post in islice(post_objects, limit):
        post.add_reference(group.uuid, "attributed-to")
        objects.append(post)
    return objects


def handler(q=False):
    return _ransomlook.run_lookup(q, _ransomlook.NAME_TYPES, _group)


def introspection():
    return mispattributes


def version():
    return {**moduleinfo, "config": moduleconfig}
