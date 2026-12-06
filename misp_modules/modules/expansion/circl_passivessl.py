import json
import re
from ipaddress import ip_address

import pypssl
from pymisp import MISPAttribute, MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute, standard_error_message

FINGERPRINT_TYPES = ("sha1", "x509-fingerprint-sha1")
mispattributes = {
    "input": ["ip-src", "ip-dst", "ip-src|port", "ip-dst|port", *FINGERPRINT_TYPES],
    "format": "misp_standard",
}
moduleinfo = {
    "version": "0.3",
    "author": "Raphaël Vinot",
    "description": "Modules to access CIRCL Passive SSL.",
    "module-type": ["expansion", "hover"],
    "name": "CIRCL Passive SSL",
    "logo": "passivessl.png",
    "requirements": [
        "pypssl: Passive SSL python library",
        "A CIRCL passive SSL account with username & password",
    ],
    "features": (
        "Look up certificates by IP address or observed addresses by SHA-1 certificate fingerprint. Results use"
        " the x509 template. ICSI notary observation days become native first_seen and last_seen on certificates."
        " A username and password are required."
    ),
    "references": ["https://www.circl.lu/services/passive-ssl/"],
    "input": "An IP address (with optional port) or SHA-1 certificate fingerprint.",
    "output": "X.509 objects linked to the source attribute or observed IPs.",
}
moduleconfig = ["username", "password"]


def _notary_day(value):
    if type(value) not in (int, str) or not re.fullmatch(r"[0-9]{1,6}", str(value)):
        return None
    days = int(value)
    return observation_datetime(days * 86400) if days else None


class PassiveSSLParser:
    def __init__(self, attribute, authentication):
        self.misp_event = MISPEvent()
        self.attribute = MISPAttribute()
        self.attribute.from_dict(**attribute)
        self.misp_event.add_attribute(**self.attribute)
        self.pssl = pypssl.PyPSSL(basic_auth=authentication)
        self.cert_hash = "x509-fingerprint-sha1"
        self.mapping = {
            "issuer": ("text", "issuer"),
            "keylength": ("text", "pubkey-info-size"),
            "not_after": ("datetime", "validity-not-after"),
            "not_before": ("datetime", "validity-not-before"),
            "subject": ("text", "subject"),
        }

    def get_results(self):
        if hasattr(self, "result"):
            return self.result
        event = json.loads(self.misp_event.to_json())
        results = {key: event.get(key, []) for key in ("Attribute", "Object")}
        return {"results": results}

    def parse(self):
        if self.attribute.type in FINGERPRINT_TYPES:
            self._parse_fingerprint()
            return
        value = self.attribute.value.split("|")[0] if "|" in self.attribute.type else self.attribute.value

        try:
            results = self.pssl.query(value, timeout=20)
        except Exception:
            self.result = {
                "error": "There is an authentication error, please make sure you supply correct credentials."
            }
            return

        if not results:
            self.result = {"error": "Not found"}
            return

        if not isinstance(results, dict):
            self.result = {"error": "CIRCL Passive SSL returned an invalid IP lookup response."}
            return
        if "error" in results:
            self.result = {"error": results["error"]}
            return

        for observed_ip, certificates in results.items():
            address = str(ip_address(observed_ip))
            ip_uuid = self._handle_ip_attribute(address, self.attribute.type.split("|")[0])
            for certificate in certificates["certificates"]:
                if isinstance(certificate, str) and re.fullmatch(r"[0-9a-fA-F]{40}", certificate):
                    x509 = self._certificate(certificate)
                    x509.add_reference(ip_uuid, "seen-by")
                    self.misp_event.add_object(x509)

    def _parse_fingerprint(self):
        value = self.attribute.value.strip().lower()
        if re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){19}", value):
            value = value.replace(":", "")
        if not re.fullmatch(r"[0-9a-f]{40}", value):
            self.result = {"error": "CIRCL Passive SSL requires a SHA-1 certificate fingerprint."}
            return
        try:
            result = self.pssl.query_cert(value, timeout=20)
        except Exception:
            self.result = {"error": "CIRCL Passive SSL certificate lookup failed."}
            return
        if result == {}:
            return
        if not isinstance(result, dict) or result.get("error") or not isinstance(result.get("seen"), list):
            self.result = {"error": "CIRCL Passive SSL returned an invalid certificate lookup response."}
            return
        returned = result.get("certificate", value)
        if not isinstance(returned, str) or returned.lower() != value:
            self.result = {"error": "CIRCL Passive SSL returned a different certificate fingerprint."}
            return
        addresses = {}
        for raw in result["seen"]:
            if not isinstance(raw, str):
                continue
            try:
                address = ip_address(raw)
            except ValueError:
                continue
            if not getattr(address, "scope_id", None):
                addresses[str(address)] = None
        x509 = self._certificate(value)
        x509.add_reference(self.attribute.uuid, "related-to")
        for address in addresses:
            x509.add_reference(self._handle_ip_attribute(address, "ip-dst"), "seen-by")
        self.misp_event.add_object(x509)

    def _certificate(self, certificate):
        x509 = MISPObject("x509")
        x509.add_attribute(self.cert_hash, type=self.cert_hash, value=certificate, to_ids=False)
        try:
            details = self.pssl.fetch_cert(certificate, make_datetime=False, timeout=20)
        except Exception:
            details = None
        if not isinstance(details, dict) or details.get("error"):
            x509.comment = "CIRCL Passive SSL certificate details unavailable"
            return x509
        if isinstance(info := details.get("info"), dict):
            for feature, (attribute_type, relation) in self.mapping.items():
                value = info.get(feature)
                if attribute_type == "datetime":
                    value = observation_datetime(value)
                if value is not None and value != "":
                    x509.add_attribute(relation, type=attribute_type, value=value, to_ids=False)
        if isinstance(raw := details.get("raw"), str) and raw.startswith("-----BEGIN CERTIFICATE-----"):
            x509.add_attribute("pem", value=raw, to_ids=False)
        if isinstance(icsi := details.get("icsi"), dict):
            set_observation_window(x509, _notary_day(icsi.get("first_seen")), _notary_day(icsi.get("last_seen")))
        return x509

    def _handle_ip_attribute(self, value, attribute_type):
        if value == self.attribute.value.split("|")[0]:
            return self.attribute.uuid
        return self.misp_event.add_attribute(attribute_type, value, to_ids=False).uuid


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
    except (ValueError, TypeError):
        return {"error": "Invalid CIRCL Passive SSL request."}
    if not isinstance(request, dict) or not isinstance(request.get("config"), dict) or not request["config"]:
        return {"error": "CIRCL Passive SSL authentication is missing."}
    if not request["config"].get("username") or not request["config"].get("password"):
        return {"error": "CIRCL Passive SSL authentication is incomplete, please provide your username and password."}
    authentication = (request["config"]["username"], request["config"]["password"])
    if not isinstance(request.get("attribute"), dict) or not check_input_attribute(request["attribute"]):
        return {"error": f"{standard_error_message}, which should contain at least a type, a value and an uuid."}
    attribute = request["attribute"]
    if attribute["type"] not in mispattributes["input"] or not isinstance(attribute["value"], str):
        return {"error": "Unsupported attribute type."}
    try:
        pssl_parser = PassiveSSLParser(attribute, authentication)
        pssl_parser.parse()
        return pssl_parser.get_results()
    except (ValueError, TypeError, KeyError, AttributeError):
        return {"error": "Invalid CIRCL Passive SSL query or response."}


def introspection():
    return mispattributes


def version():
    moduleinfo["config"] = moduleconfig
    return moduleinfo
