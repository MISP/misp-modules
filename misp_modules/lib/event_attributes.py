"""Shared access to the attributes of the events that MISP sends to an export module."""


def _deleted(record):
    return str(record.get("deleted") or "0").lower() in ("1", "true")


def event_attributes(event):
    """Yield the attributes of an event, including those that belong to one of its objects."""
    collections = dict(event.get("Event") or {}, **event)
    yield from collections.get("Attribute") or []
    for misp_object in collections.get("Object") or []:
        if _deleted(misp_object):
            continue
        for attribute in misp_object.get("Attribute") or []:
            if not _deleted(attribute):
                yield attribute
