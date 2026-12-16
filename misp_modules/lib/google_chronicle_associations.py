"""Resolve a Chronicle threat pivot without accepting an arbitrary resource path."""

from misp_modules.lib import google_chronicle as gc
from misp_modules.lib.google_chronicle_ioc import ioc_ids


def pivots(client, kind, value):
    if kind == "text" and "/" in value:
        collection, identifier = value.split("/", 1)
        key = {"iocAssociations": "iocAssociation", "threatCollections": "threatCollection"}[collection]
        yield {key: f"{client.parent}/{collection}/{gc.segment(identifier)}"}
    else:
        for identifier in ioc_ids(client, kind, value):
            yield {"ioc": f"{client.parent}/iocs/{identifier}"}
