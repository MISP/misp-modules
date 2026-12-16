"""Restrict Unified Data Model output to event context and typed observables."""

import re
from urllib.parse import quote

from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_entities import noun_objects


def event_path(value):
    # Event IDs are Base64 bytes in the API. Encode them as a single path segment.
    if not re.fullmatch(r"[a-zA-Z0-9+/_-]{1,512}={0,2}", value):
        raise ValueError
    return "/events/" + quote(value, safe="")


def event_objects(row):
    udm = row.get("udm") or row.get("event") or {}
    metadata = udm.get("metadata") or {}
    if not metadata:
        return
    times = gc.seen(metadata, row, point=metadata.get("eventTimestamp"))
    identifier = metadata.get("id") or row.get("name", "").rsplit("/", 1)[-1]
    description = gc.summary(metadata, "vendorName", "productName", "productEventType", "logType")
    report = gc.report(metadata.get("eventType") or "Chronicle event", description, times, identifier)
    yield report
    for role in ("principal", "src", "target", "about", "intermediary", "observer"):
        nouns = udm.get(role) or []
        if isinstance(nouns, dict):
            nouns = [nouns]
        for noun in nouns:
            for item in noun_objects(noun, times, "Chronicle UDM " + role):
                item.add_reference(report.uuid, "related-to")
                yield item
