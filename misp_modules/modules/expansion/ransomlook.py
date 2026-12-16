import json
from importlib.resources import files
from itertools import islice

from . import _ransomlook


def _misp_attribute_types():
    """Return the PyMISP attribute types for broad text search."""
    try:
        describe_types = files("pymisp.data").joinpath("describeTypes.json")
        with describe_types.open("r", encoding="utf-8") as handle:
            return json.load(handle)["result"]["types"]
    except (OSError, KeyError, ValueError):
        return [
            "md5",
            "sha1",
            "sha256",
            "filename",
            "ip-src",
            "ip-dst",
            "hostname",
            "domain",
            "email",
            "email-src",
            "email-dst",
            "url",
            "link",
            "comment",
            "text",
            "other",
            "threat-actor",
        ]


_INPUT_TYPES = list(dict.fromkeys([*_misp_attribute_types(), "freetext"]))

mispattributes = {
    "topics": ["Data breaches and exposure", "Threat actors and campaigns", "Threat intelligence lookups"],
    "input": _INPUT_TYPES,
    "format": "misp_standard",
    "output": [],
    "objects": ["breach", "intrusion-set", "organization", "ransom-note", "ransomware-group-post"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.1",
    "author": "MISP Project",
    "name": "RansomLook Lookup",
    "description": "Search RansomLook for ransomware posts, groups, markets, breach metadata and ransom notes.",
    "module-type": ["expansion", "hover"],
    "requirements": ["No API key required."],
    "features": (
        "Searches with an attribute value of at least two characters. Returns up to max_results objects per result "
        "type (default 50, maximum 250). RansomLook discovery timestamps populate the post's first_seen field."
    ),
    "references": ["https://www.ransomlook.io/", "https://www.ransomlook.io/doc/"],
    "input": "Any MISP attribute with a text value.",
    "output": "Ransomware group post, intrusion set, organization, breach and ransom note objects.",
}
moduleconfig = ["max_results"]


def _breach(hit):
    name = _ransomlook.text_value(hit.get("name"))
    if not name:
        return None
    obj = _ransomlook.new_object("breach", bundled=True)
    _ransomlook.add(obj, "name", name)
    _ransomlook.add(obj, "source", "RansomLook")
    _ransomlook.add(
        obj, "description", _ransomlook.text_value(hit.get("description")) or _ransomlook.text_value(hit.get("meta"))
    )
    _ransomlook.add(obj, "domain", _ransomlook.text_value(hit.get("domain")))
    _ransomlook.add(obj, "breach-date", _ransomlook.date_value(hit.get("date")))
    _ransomlook.add(obj, "added-date", _ransomlook.date_value(hit.get("indexed")))
    for column in _ransomlook.string_values(hit.get("columns")):
        _ransomlook.add(obj, "data-classes", column)
    count = str(hit.get("records", "")).strip().replace(",", "")
    if count.isascii() and count.isdecimal() and len(count) <= 20:
        _ransomlook.add(obj, "record-count", count)
    key = str(hit.get("key") or hit.get("id") or "")
    if key.isascii() and key.isdecimal():
        _ransomlook.add(obj, "link", f"{_ransomlook.API_URL}/leaks/leaks/{key}")
    return obj


def _note(hit):
    title = _ransomlook.text_value(hit.get("title")) or _ransomlook.text_value(hit.get("name"))
    content = _ransomlook.text_value(hit.get("content"))
    if not (title or content):
        return None
    obj = _ransomlook.new_object("ransom-note", bundled=True)
    _ransomlook.add(obj, "title", title)
    _ransomlook.add(obj, "content", content)
    _ransomlook.add(obj, "format", _ransomlook.text_value(hit.get("format")))
    _ransomlook.add(obj, "last-updated", _ransomlook.date_value(hit.get("updated_at")))
    _ransomlook.add(obj, "source", "RansomLook")
    groups = _ransomlook.string_values(hit.get("groups"))
    group = _ransomlook.text_value(hit.get("group_name"))
    if group and group not in groups:
        groups.append(group)
    for name in groups:
        _ransomlook.add(obj, "ransomware-group", name)
    note_id = _ransomlook.text_value(hit.get("id"))
    if note_id:
        _ransomlook.add(obj, "source-id", note_id)
        try:
            endpoint_id = _ransomlook.path_segment(note_id)
        except _ransomlook.RansomLookError:
            pass
        else:
            _ransomlook.add(obj, "link", f"{_ransomlook.API_URL}/notes/{endpoint_id}")
    return obj


def _entity(hit, *, market=False):
    name = _ransomlook.text_value(hit.get("name"))
    if name:
        return _ransomlook.group_object(name, _ransomlook.text_value(hit.get("meta")), market=market)
    return None


def _search(value, _attribute_type, config):
    if len(value) < 2:
        raise _ransomlook.RansomLookError("RansomLook searches require at least two characters.")
    limit = _ransomlook.result_limit(config)
    payload = _ransomlook.request_json("search", params={"q": value})

    if isinstance(payload, list):
        return list(
            islice(
                (obj for hit in _ransomlook.records(payload) if (obj := _ransomlook.post_object(hit, legacy=True))),
                limit,
            )
        )
    if not isinstance(payload, dict):
        raise _ransomlook.RansomLookError("RansomLook API returned an unexpected search response.")
    if not any(key in payload for key in ("groups", "markets", "leaks", "notes")):
        for key in ("results", "data", "hits", "posts"):
            if isinstance(payload.get(key), list):
                return list(
                    islice(
                        (
                            obj
                            for hit in _ransomlook.records(payload[key])
                            if (obj := _ransomlook.post_object(hit, legacy=True))
                        ),
                        limit,
                    )
                )

    objects = []
    objects.extend(
        islice(
            (obj for hit in _ransomlook.records(payload.get("posts")) if (obj := _ransomlook.post_object(hit))), limit
        )
    )
    objects.extend(islice((obj for hit in _ransomlook.records(payload.get("groups")) if (obj := _entity(hit))), limit))
    objects.extend(
        islice(
            (obj for hit in _ransomlook.records(payload.get("markets")) if (obj := _entity(hit, market=True))), limit
        )
    )
    objects.extend(islice((obj for hit in _ransomlook.records(payload.get("leaks")) if (obj := _breach(hit))), limit))
    objects.extend(islice((obj for hit in _ransomlook.records(payload.get("notes")) if (obj := _note(hit))), limit))
    return objects


def handler(q=False):
    return _ransomlook.run_lookup(q, _INPUT_TYPES, _search)


def introspection():
    return mispattributes


def version():
    return {**moduleinfo, "config": moduleconfig}
