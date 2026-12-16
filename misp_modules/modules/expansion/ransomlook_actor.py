from . import _ransomlook

mispattributes = {
    "topics": ["Threat actors and campaigns"],
    "input": list(_ransomlook.NAME_TYPES),
    "format": "misp_standard",
    "output": [],
    "objects": ["intrusion-set", "organization", "person", "url"],
    "analyst_data": False,
}
moduleinfo = _ransomlook.module_info(
    "RansomLook Actor Lookup",
    "Look up a public RansomLook threat actor profile.",
    "An actor name as a text, free-text or threat-actor attribute.",
    "A person object with aliases and related groups, forums, peers and public profile or wanted links.",
    "Looks up a public actor by name and preserves the relationships reported by RansomLook.",
)
moduleconfig = []


def _person(name):
    obj = _ransomlook.new_object("person")
    _ransomlook.add(obj, "handle", name)
    _ransomlook.add(obj, "role", "Threat actor")
    return obj


def _actor(value, _attribute_type, _config):
    profile = _ransomlook.request_json(f"actors/{_ransomlook.path_segment(value)}", missing_ok=True)
    if not profile:
        return []
    if not isinstance(profile, dict):
        raise _ransomlook.RansomLookError("RansomLook API returned an unexpected actor response.")
    name = _ransomlook.text_value(profile.get("name"))
    if not name or profile.get("private") is True:
        return []

    actor = _person(name)
    for alias in _ransomlook.string_values(profile.get("aliases")):
        _ransomlook.add(actor, "alias", alias)
    contacts = profile.get("contacts")
    if isinstance(contacts, dict):
        for address in _ransomlook.string_values(contacts.get("email")):
            _ransomlook.add(actor, "e-mail", address)
        for channel in ("telegram", "tox", "x", "bluesky"):
            for handle in _ransomlook.string_values(contacts.get(channel)):
                _ransomlook.add(actor, "handle", handle, comment=channel)

    objects = [actor]
    relations = profile.get("relations")
    if isinstance(relations, dict):
        for key in ("groups", "forums"):
            for related_name in _ransomlook.string_values(relations.get(key)):
                entity = _ransomlook.group_object(related_name, market=(key == "forums"))
                actor.add_reference(entity.uuid, "related-to")
                objects.append(entity)
        peers = relations.get("peers")
        if isinstance(peers, list):
            peer_names = _ransomlook.string_values(
                [peer.get("name") if isinstance(peer, dict) else peer for peer in peers]
            )
            for peer_name in peer_names:
                if peer_name.casefold() != name.casefold():
                    peer = _person(peer_name)
                    actor.add_reference(peer.uuid, "related-to")
                    objects.append(peer)

    links = dict.fromkeys(_ransomlook.string_values(profile.get("profile")), "Public actor profile")
    wanted = profile.get("wanted")
    if isinstance(wanted, dict):
        for agency, entry in wanted.items():
            if isinstance(entry, dict) and (link := _ransomlook.text_value(entry.get("url"))):
                links[link] = f"Wanted notice ({agency})"
    for link, description in links.items():
        obj = _ransomlook.url_object(link, description)
        if obj:
            actor.add_reference(obj.uuid, "related-to")
            objects.append(obj)
    return objects


def handler(q=False):
    return _ransomlook.run_lookup(q, _ransomlook.NAME_TYPES, _actor)


def introspection():
    return mispattributes


def version():
    return {**moduleinfo, "config": moduleconfig}
