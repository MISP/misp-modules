import base64
import json

from pymisp import MISPEvent, MISPObject, pymisp_json_default
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from ..import_mod.email_import import dict_handler as import_email
from . import check_input_attribute

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
MAX_INPUT = 20 * 1024 * 1024
mispattributes = {
    "topics": ["Digital forensics", "Email and phishing"],
    "input": ["attachment"],
    "format": "misp_standard",
    "output": [],
    "objects": ["elf", "elf-section", "email", "file", "macho", "macho-section", "pe", "pe-section", "url"],
    "analyst_data": False,
}
moduleconfig = ["extract_urls", "remove_subject_markers", "extract_forwarded_emails"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Outlook MSG Attachment Analysis",
    "description": "Parse an Outlook MSG attachment already present in a MISP event.",
    "module-type": ["expansion"],
    "requirements": ["pymisp", "extract-msg"],
    "features": (
        "Uses the same parsing and object mapping as Email Import. Preserves the original MSG, extracts email "
        "headers and attachments locally, and optionally extracts URLs and inline forwarded messages."
    ),
    "references": ["https://github.com/TeamMsgExtractor/msg-extractor"],
    "input": "An Outlook MSG attachment with a MISP UUID.",
    "output": "An email object and linked MISP objects for attachments, URLs and forwards.",
}


class OutlookMsgError(ValueError):
    pass


def _input(attribute):
    if not isinstance(attribute, dict) or not check_input_attribute(attribute) or attribute["type"] != "attachment":
        raise OutlookMsgError("An Outlook MSG attachment with a UUID is required.")
    encoded = attribute.get("data")
    if not isinstance(encoded, str) or not encoded:
        raise OutlookMsgError("The Outlook MSG attachment data is required.")
    if len(encoded) > 4 * ((MAX_INPUT + 2) // 3):
        raise OutlookMsgError("Outlook MSG attachments are limited to 20 MiB.")
    data = base64.b64decode(encoded, validate=True)
    if len(data) > MAX_INPUT:
        raise OutlookMsgError("Outlook MSG attachments are limited to 20 MiB.")
    if not data.startswith(OLE_MAGIC):
        raise OutlookMsgError("The attachment does not have an Outlook MSG container header.")
    return encoded


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request["attribute"]
        data = _input(attribute)
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise OutlookMsgError("The config must be a JSON object.")
        result = import_email({"data": data, "config": {option: config.get(option) for option in moduleconfig}})
        if "error" in result:
            return result
        objects = result["results"]["Object"]
        email = objects[0]
        if email["name"] != "email" or not any(a["object_relation"] == "msg" for a in email["Attribute"]):
            raise OutlookMsgError("The attachment is not a supported Outlook MSG message.")
        carrier = MISPObject("email", standalone=False)
        carrier.from_dict(**email)
        carrier.add_reference(attribute["uuid"], "derived-from")
        set_observation_window(carrier, attribute.get("first_seen"), attribute.get("last_seen"))
        objects[0] = carrier.to_dict()
        event = MISPEvent()
        event.add_attribute(**attribute)
        result["results"]["Attribute"] = json.loads(event.to_json())["Attribute"]
        return json.loads(json.dumps(result, default=pymisp_json_default))
    except OutlookMsgError as exc:
        return {"error": str(exc)}
    except (OSError, KeyError, TypeError, IndexError, ValueError, PyMISPError):
        return {"error": "Invalid Outlook MSG request or message."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
