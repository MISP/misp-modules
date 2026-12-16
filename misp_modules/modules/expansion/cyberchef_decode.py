import base64
import io
import json
import re

from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

MAX_INPUT = 65536
mispattributes = {
    "topics": ["Data conversion and reporting"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleconfig = ["encoding"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "CyberChef Decode",
    "description": "Decode Base64, hexadecimal or decimal character codes locally.",
    "module-type": ["expansion"],
    "logo": "",
    "requirements": ["pymisp"],
    "features": (
        "Provides the three CyberChef decoding operations represented in Cortex. Set encoding to base64, hex or "
        "charcode. Output is linked to the source as an annotation. UTF-8 data with control characters and other "
        "binary output are retained as an attachment. Existing source observation bounds are preserved."
    ),
    "references": ["https://gchq.github.io/CyberChef/"],
    "input": "A text attribute encoded as Base64, hexadecimal or decimal characters.",
    "output": "A linked annotation with decoded text or a binary attachment.",
}


class DecodeError(ValueError):
    pass


def _decode(value, encoding):
    if encoding == "base64":
        return base64.b64decode("".join(value.split()), validate=True)
    if encoding == "hex":
        return bytes.fromhex(value)
    if encoding == "charcode":
        parts = re.split(r"[,\s]+", value.strip())
        if not all(re.fullmatch(r"[0-9]{1,5}", part) and int(part) <= 65535 for part in parts):
            raise DecodeError("charcode requires decimal UTF-16 code units from 0 to 65535.")
        code_units = b"".join(int(part).to_bytes(2, "big") for part in parts)
        return code_units.decode("utf-16-be").encode("utf-8")
    raise DecodeError("encoding must be base64, hex or charcode.")


def _annotation(attribute, decoded, encoding):
    result = MISPObject("annotation")
    result.add_attribute("type", value=f"Decoded {encoding}", to_ids=False, disable_correlation=True)
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is not None and all(c.isprintable() or c in "\r\n\t" for c in text) and text.strip():
        result.add_attribute("text", value=text, to_ids=False, disable_correlation=True)
    else:
        result.add_attribute(
            "text", value=f"Decoded binary data ({len(decoded)} bytes)", to_ids=False, disable_correlation=True
        )
        result.add_attribute(
            "attachment", value="decoded.bin", data=io.BytesIO(decoded), to_ids=False, disable_correlation=True
        )
    set_observation_window(result, attribute.get("first_seen"), attribute.get("last_seen"))
    result.add_reference(attribute["uuid"], "describes")
    return result


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request.get("attribute") if isinstance(request, dict) else None
        if not isinstance(attribute, dict) or not check_input_attribute(attribute) or attribute["type"] != "text":
            raise DecodeError("A text attribute with a UUID is required.")
        value = attribute["value"]
        if not isinstance(value, str) or not value.strip() or len(value) > MAX_INPUT:
            raise DecodeError("Provide nonempty encoded text of at most 65536 characters.")
        config = request.get("config") or {}
        if not isinstance(config, dict):
            raise DecodeError("The config must be a JSON object.")
        encoding = config.get("encoding") or "base64"
        decoded = _decode(value, encoding)
        if not decoded:
            raise DecodeError("The decoded value is empty.")
        event = MISPEvent()
        event.add_attribute(**attribute)
        event.add_object(_annotation(attribute, decoded, encoding))
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except DecodeError as exc:
        return {"error": str(exc)}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid encoded text or decoding request."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
