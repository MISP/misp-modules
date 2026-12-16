"""Translate text attributes through a configured LibreTranslate instance."""

import json
from urllib.parse import urlsplit
from uuid import UUID

import requests
from pymisp import MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.indicator_list import boolean

from . import check_input_attribute

mispattributes = {
    "topics": ["Data conversion and reporting"],
    "input": ["text", "comment", "email-subject", "email-body"],
    "format": "misp_standard",
    "output": [],
    "objects": ["translation"],
    "analyst_data": False,
}
moduleconfig = ["url", "api_key", "source_language", "target_language"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "LibreTranslate",
    "description": "Translate a MISP text attribute using a configured LibreTranslate instance.",
    "module-type": ["expansion"],
    "data-source": "external",
    "logo": "",
    "requirements": ["Access to a LibreTranslate instance", "requests (included in the minimal and all extras)"],
    "features": (
        "Set url to the LibreTranslate base URL and api_key if the instance requires one. "
        "Source language defaults to auto detection and target language defaults to en. "
        "The module sends the attribute value as plain text to the configured instance. "
        "See the [configuration guide](https://github.com/MISP/misp-modules/blob/main/"
        "documentation/expansion/libretranslate.md)."
    ),
    "references": ["https://docs.libretranslate.com/api/operations/translate/"],
    "input": "A text, comment, email-subject or email-body attribute with type, value and uuid.",
    "output": "A translation object with a derived-from reference to the source attribute.",
}


def _setting(config, name, default=""):
    value = config.get(name)
    if value is None:
        return default
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string.")
    return value.strip() or default


def _endpoint(url):
    error = "Configure url as a LibreTranslate HTTP(S) base URL without credentials, a query or a fragment."
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ValueError(error) from None
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or port == 0
        or any(char in url for char in "?#\\")
        or "@" in parts.netloc
        or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url)
    ):
        raise ValueError(error)
    return f"{url.rstrip('/')}/translate"


def _translate(endpoint, payload):
    try:
        response = requests.post(endpoint, json=payload, timeout=30, allow_redirects=False)
    except requests.Timeout:
        raise ValueError("The LibreTranslate request timed out.") from None
    except requests.RequestException:
        raise ValueError("Could not reach the configured LibreTranslate instance.") from None
    if not 200 <= response.status_code < 300:
        raise ValueError(f"LibreTranslate returned HTTP {response.status_code}.")
    try:
        result = response.json()
    except ValueError:
        raise ValueError("LibreTranslate returned invalid JSON.") from None
    translated = result.get("translatedText") if isinstance(result, dict) else None
    if not isinstance(translated, str) or not translated.strip().strip("\x00"):
        raise ValueError("LibreTranslate did not return translated text.")
    return result


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
    except (TypeError, ValueError):
        return {"error": "Invalid JSON request."}
    if not isinstance(request, dict):
        return {"error": "The request must be a JSON object."}

    attribute = request.get("attribute")
    if not isinstance(attribute, dict) or not check_input_attribute(attribute):
        return {"error": "Provide an attribute with type, value and uuid."}
    if attribute["type"] not in mispattributes["input"]:
        return {"error": "Unsupported attribute type. Use text, comment, email-subject or email-body."}
    try:
        UUID(attribute["uuid"])
    except (AttributeError, TypeError, ValueError):
        return {"error": "The source attribute must have a valid UUID."}
    original = attribute["value"]
    if not isinstance(original, str) or not original.strip().strip("\x00"):
        return {"error": "The attribute value must be a nonempty string."}

    config = request.get("config")
    if config is None:
        config = {}
    if not isinstance(config, dict):
        return {"error": "Configuration must be a JSON object."}
    try:
        if boolean(attribute.get("deleted"), "deleted"):
            return {"error": "Deleted attributes cannot be translated."}
        endpoint = _endpoint(_setting(config, "url"))
        source = _setting(config, "source_language", "auto")
        target = _setting(config, "target_language", "en")
        if target == "auto":
            return {"error": "target_language must be a LibreTranslate language code, such as en."}
        api_key = _setting(config, "api_key")
        payload = {"q": original, "source": source, "target": target, "format": "text"}
        if api_key:
            payload["api_key"] = api_key
        result = _translate(endpoint, payload)
    except ValueError as error:
        return {"error": str(error)}

    if source == "auto":
        detected = result.get("detectedLanguage")
        source = detected.get("language") if isinstance(detected, dict) else None

    try:
        translation = MISPObject("translation", strict=True, standalone=False)
        fields = {
            "original-text": original,
            "translated-text": result["translatedText"],
            "translation-language": target,
            "translation-service": "LibreTranslate",
            "translation-type": "Automated translation",
        }
        if isinstance(source, str) and source.strip() and source != "auto":
            fields["original-language"] = source
        for relation, value in fields.items():
            translation.add_attribute(relation, value, to_ids=False, disable_correlation=True)
        translation.add_reference(attribute["uuid"], "derived-from")
        return {"results": {"Object": [json.loads(translation.to_json())]}}
    except PyMISPError:
        return {"error": "Could not create a MISP translation object."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
