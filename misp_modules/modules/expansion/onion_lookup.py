import json

import requests
from pymisp import MISPAttribute, MISPEvent, MISPObject

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute, standard_error_message

mispattributes = {
    "topics": ["Network infrastructure"],
    "input": ["onion-address"],
    "format": "misp_standard",
    "output": [],
    "objects": ["tor-hiddenservice"],
    "analyst_data": False,
}

moduleinfo = {
    "version": "1",
    "author": "Sami Mokaddem",
    "name": "Onion Lookup",
    "description": (
        "MISP module using the MISP standard. Uses the onion-lookup service to get information about an onion."
    ),
    "module-type": ["expansion", "hover"],
    "references": ["https://onion.ail-project.org/"],
    "logo": "onion.png",
}

moduleconfig = []
ONION_LOOKUP_URL = "https://onion.ail-project.org/api/lookup/"


def getDetails(onion_address):
    url = f"{ONION_LOOKUP_URL}{onion_address}"
    try:
        response = requests.get(url, timeout=30)
    except requests.RequestException:
        return None
    if response.status_code != 200:
        return None
    try:
        details = response.json()
    except ValueError:
        return None
    if not isinstance(details, dict) or not details.get("id"):
        return None
    return details


def createObject(onion_details):
    misp_object = MISPObject("tor-hiddenservice")
    misp_object.comment = f"Enriched via onion-lookup: {ONION_LOOKUP_URL}{onion_details['id']}"
    onion_address = misp_object.add_attribute("address", onion_details["id"])
    first_seen = onion_details.get("first_seen")
    last_seen = onion_details.get("last_seen")
    if first_seen:
        misp_object.add_attribute("first-seen", first_seen)
    if last_seen:
        misp_object.add_attribute("last-seen", last_seen)
    if first_seen and last_seen:
        set_observation_window(misp_object, first_seen, last_seen)
    for lang in onion_details.get("languages") or []:
        misp_object.add_attribute("language", lang)
    for title in onion_details.get("titles") or []:
        misp_object.add_attribute("title", title)
    for tag in onion_details.get("tags") or []:
        onion_address.add_tag(tag)
    return misp_object


def enrichOnion(misp_event, attribute):
    onion_details = getDetails(attribute["value"])
    if onion_details is None:
        return False
    misp_object = createObject(onion_details)
    misp_event.add_object(misp_object)
    original_attribute = MISPAttribute()
    original_attribute.from_dict(**attribute)
    for tag in onion_details.get("tags") or []:
        original_attribute.add_tag(tag)
    misp_event.attributes.append(original_attribute)
    misp_object.add_reference(attribute["uuid"], "expanded-from")
    return misp_event


def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)

    # Input sanity check
    if not request.get("attribute") or not check_input_attribute(request["attribute"]):
        return {"error": f"{standard_error_message}, which should contain at least a type, a value and an uuid."}
    attribute = request["attribute"]

    # Make sure the Attribute's type is one of the expected type
    if attribute["type"] not in mispattributes["input"]:
        return {"error": "Unsupported attribute type."}

    # Use PyMISP to create compatible MISP Format
    misp_event = MISPEvent()
    if enrichOnion(misp_event, attribute) is False:
        return {"error": "Onion address not found in the onion-lookup service."}

    # Convert to the format understood by MISP
    results = {}
    event = misp_event.to_dict()
    for key in ("Attribute", "Object", "EventReport"):
        if key in event:
            results[key] = event[key]
    return {"results": results}


def introspection():
    return mispattributes


def version():
    moduleinfo["config"] = moduleconfig
    return moduleinfo
