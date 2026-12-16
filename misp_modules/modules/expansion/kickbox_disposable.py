import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://open.kickbox.com/v1/disposable/"
mispattributes = {
    "topics": ["Email and phishing"],
    "input": ["email-src", "email-dst", "email", "domain"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleconfig = []
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Kickbox Disposable Email",
    "description": "Check whether Kickbox classifies an email domain as disposable.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp"],
    "features": (
        "Only the normalized domain is sent to the free disposable domain endpoint. The mailbox "
        "name stays local. A negative flag does not establish mailbox validity or "
        "trustworthiness."
    ),
    "references": ["https://open.kickbox.com/"],
    "input": "email-src, email-dst, email, domain",
    "output": "Returns an annotation recording the disposable domain flag.",
}


def _domain(value):
    name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    labels = name.split(".")
    if (
        len(labels) < 2
        or len(name) > 253
        or labels[-1].isdigit()
        or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)
    ):
        raise ValueError
    return name


def _expand(value, attribute):
    if attribute["type"] != "domain":
        local, sep, value = value.partition("@")
        if not sep or not local or "@" in value:
            return {"error": "Expected an email address."}
    domain = _domain(value)
    response = requests.get(API_URL + domain, timeout=(5, 10), allow_redirects=False)
    if response.status_code != 200:
        return {"error": f"Kickbox Disposable Email returned HTTP {response.status_code}."}
    flag = response.json()["disposable"]
    if not isinstance(flag, bool):
        return {"error": "Invalid Kickbox disposable flag."}
    obj = MISPObject("annotation")
    verdict = "yes" if flag else "no"
    obj.add_attribute(
        "text", value=f"Kickbox disposable domain ({domain}): {verdict}", to_ids=False, disable_correlation=True
    )
    return obj


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request["attribute"]
        if (
            not isinstance(attribute, dict)
            or not check_input_attribute(attribute)
            or attribute["type"] not in mispattributes["input"]
            or not isinstance(attribute["uuid"], str)
            or not isinstance(attribute["value"], str)
            or not attribute["value"].strip()
        ):
            return {"error": "Expected a supported MISP attribute with a value and UUID."}
        UUID(attribute["uuid"])
        event = MISPEvent()
        source = event.add_attribute(**attribute)
        result = _expand(attribute["value"].strip(), attribute)
        if isinstance(result, dict):
            return result
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "Kickbox Disposable Email request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Kickbox Disposable Email request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
