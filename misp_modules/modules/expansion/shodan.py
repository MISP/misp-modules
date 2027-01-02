# -*- coding: utf-8 -*-

import json
import re
from datetime import datetime
from ipaddress import ip_address

import requests
from pymisp import MISPAttribute, MISPEvent, MISPObject

import shodan
from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute, standard_error_message

misperrors = {"error": "Error"}
IP_TYPES = ("ip-src", "ip-dst")
DNS_TYPES = ("domain", "hostname")
mispattributes = {
    "topics": ["Network infrastructure"],
    "input": [*IP_TYPES, *DNS_TYPES],
    "format": "misp_standard",
    "output": [],
    "objects": ["domain-ip", "ip-api-address", "ip-port", "passive-dns", "vulnerability", "x509"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "0.3",
    "author": "Raphaël Vinot",
    "description": "Module to query on Shodan.",
    "module-type": ["expansion"],
    "name": "Shodan Lookup",
    "logo": "shodan.png",
    "requirements": ["shodan python library", "An access to the Shodan API (apikey)"],
    "features": (
        "Look up existing Shodan host and DNS data. Choose host, host_history, dns, dns_history, dns_resolve or "
        "dns_reverse. The default is host for IPs and dns for names. Historical service and DNS observation dates "
        "come from the corresponding records. Domain information can consume a Shodan query credit."
    ),
    "references": ["https://developer.shodan.io/api"],
    "input": "An IP address, domain, or hostname attribute.",
    "output": "Linked host, service, certificate and DNS enrichment objects.",
}

moduleconfig = ["apikey", "mode", "page", "max_results"]


def _number(config, key, default, maximum):
    value = config.get(key)
    if value is None or value == "":
        return default
    if not re.fullmatch(r"[0-9]{1,3}", str(value)) or not 1 <= int(value) <= maximum:
        raise ValueError(f"Shodan {key} must be an integer from 1 to {maximum}.")
    return int(value)


def _hostname(value, *, allow_wildcard=False):
    name = value.strip().removesuffix(".").encode("idna").decode("ascii").lower()
    if len(name) > 253 or not all(
        (allow_wildcard and label == "*") or re.fullmatch(r"[a-z0-9_][a-z0-9_-]{0,62}", label)
        for label in name.split(".")
    ):
        raise ValueError("Invalid DNS name for the Shodan lookup.")
    return name


class ShodanParser:
    def __init__(self, attribute):
        self.misp_event = MISPEvent()
        self.attribute = MISPAttribute()
        self.attribute.from_dict(**attribute)
        self.misp_event.add_attribute(**self.attribute)
        self.ip_address_mapping = {
            "asn": {"type": "AS", "object_relation": "asn"},
            "city": {"type": "text", "object_relation": "city"},
            "country_code": {"type": "text", "object_relation": "country-code"},
            "country_name": {"type": "text", "object_relation": "country"},
            "isp": {"type": "text", "object_relation": "ISP"},
            "latitude": {"type": "float", "object_relation": "latitude"},
            "longitude": {"type": "float", "object_relation": "longitude"},
            "org": {"type": "text", "object_relation": "organization"},
            "postal_code": {"type": "text", "object_relation": "zipcode"},
            "region_code": {"type": "text", "object_relation": "region-code"},
        }
        self.ip_port_mapping = {
            "domains": {"type": "domain", "object_relation": "domain"},
            "hostnames": {"type": "hostname", "object_relation": "hostname"},
        }
        self.vulnerability_mapping = {
            "cvss": {"type": "float", "object_relation": "cvss-score"},
            "summary": {"type": "text", "object_relation": "summary"},
        }
        self.x509_mapping = {
            "bits": {"type": "text", "object_relation": "pubkey-info-size"},
            "expires": {"type": "datetime", "object_relation": "validity-not-after"},
            "issued": {"type": "datetime", "object_relation": "validity-not-before"},
            "issuer": {"type": "text", "object_relation": "issuer"},
            "serial": {"type": "text", "object_relation": "serial-number"},
            "sig_alg": {"type": "text", "object_relation": "signature_algorithm"},
            "subject": {"type": "text", "object_relation": "subject"},
            "type": {"type": "text", "object_relation": "pubkey-info-algorithm"},
            "version": {"type": "text", "object_relation": "version"},
        }

    def query_shodan(self, apikey):
        # Query Shodan and get the results in a json blob
        api = shodan.Shodan(apikey)
        query_results = api.host(self.attribute.value)

        # Parse the information about the IP address used as input
        ip_address_attributes = []
        for feature, mapping in self.ip_address_mapping.items():
            if query_results.get(feature):
                attribute = {"value": query_results[feature]}
                attribute.update(mapping)
                ip_address_attributes.append(attribute)
        if ip_address_attributes:
            ip_address_object = MISPObject("ip-api-address")
            set_observation_window(ip_address_object, last=query_results.get("last_update"))
            for attribute in ip_address_attributes:
                ip_address_object.add_attribute(**attribute)
            ip_address_object.add_reference(self.attribute.uuid, "describes")
            self.misp_event.add_object(ip_address_object)

        # Parse the hostnames / domains and ports associated with the IP address
        if query_results.get("ports"):
            ip_port_object = MISPObject("ip-port")
            ip_port_object.add_attribute(**self._get_source_attribute())
            feature = self.attribute.type.split("-")[1]
            for port in query_results["ports"]:
                attribute = {
                    "type": "port",
                    "object_relation": f"{feature}-port",
                    "value": port,
                }
                ip_port_object.add_attribute(**attribute)
            for feature, mapping in self.ip_port_mapping.items():
                for value in query_results.get(feature, []):
                    attribute = {"value": value}
                    attribute.update(mapping)
                    ip_port_object.add_attribute(**attribute)
            ip_port_object.add_reference(self.attribute.uuid, "extends")
            self.misp_event.add_object(ip_port_object)
        else:
            if any(query_results.get(feature) for feature in ("domains", "hostnames")):
                domain_ip_object = MISPObject("domain-ip")
                domain_ip_object.add_attribute(**self._get_source_attribute())
                for feature in ("domains", "hostnames"):
                    for value in query_results[feature]:
                        attribute = {
                            "type": "domain",
                            "object_relation": "domain",
                            "value": value,
                        }
                        domain_ip_object.add_attribute(**attribute)
                domain_ip_object.add_reference(self.attribute.uuid, "extends")
                self.misp_event.add_object(domain_ip_object)

        # Parse data within the "data" field
        if query_results.get("vulns"):
            vulnerabilities = {}
            for data in query_results["data"]:
                # Parse vulnerabilities
                if data.get("vulns"):
                    for cve, vulnerability in data["vulns"].items():
                        if cve not in vulnerabilities:
                            vulnerabilities[cve] = vulnerability
                # Also parse the certificates
                if data.get("ssl"):
                    self._parse_cert(data["ssl"]["cert"])
            for cve, vulnerability in vulnerabilities.items():
                vulnerability_object = MISPObject("vulnerability")
                vulnerability_object.add_attribute(**{"type": "vulnerability", "object_relation": "id", "value": cve})
                for feature, mapping in self.vulnerability_mapping.items():
                    if vulnerability.get(feature):
                        attribute = {"value": vulnerability[feature]}
                        attribute.update(mapping)
                        vulnerability_object.add_attribute(**attribute)
                if vulnerability.get("references"):
                    for reference in vulnerability["references"]:
                        vulnerability_object.add_attribute(
                            **{
                                "type": "link",
                                "object_relation": "references",
                                "value": reference,
                            }
                        )
                vulnerability_object.add_reference(self.attribute.uuid, "vulnerability-of")
                self.misp_event.add_object(vulnerability_object)
            for cve_id in query_results["vulns"]:
                if cve_id not in vulnerabilities:
                    attribute = {"type": "vulnerability", "value": cve_id}
                    self.misp_event.add_attribute(**attribute)
        else:
            # We have no vulnerability data, we only check if we have
            # certificates within the "data" field
            for data in query_results["data"]:
                if data.get("ssl"):
                    self._parse_cert(data["ssl"]["cert"])

    def get_result(self):
        event = json.loads(self.misp_event.to_json())
        results = {key: event[key] for key in ("Attribute", "Object") if (key in event and event[key])}
        return {"results": results}

    def _add_context(self, obj):
        obj.add_reference(self.attribute.uuid, "related-to")
        self.misp_event.add_object(obj)

    def _history(self, api, address, limit):
        report = api.host(address, history=True)
        if report.get("ip_str") and str(ip_address(report["ip_str"])) != address:
            raise ValueError("Shodan returned a different host address.")
        for banner in report.get("data", [])[:limit]:
            port = banner.get("port")
            if type(port) is not int or not 0 <= port <= 65535:
                continue
            obj = MISPObject("ip-port")
            obj.comment = "Shodan historical service observation"
            obj.add_attribute("ip", value=address, to_ids=False)
            obj.add_attribute("dst-port", value=port, to_ids=False)
            if isinstance(transport := banner.get("transport"), str) and transport:
                obj.add_attribute("protocol", value=transport, to_ids=False)
            if isinstance(product := banner.get("product"), str) and product:
                obj.add_attribute("text", value=product, to_ids=False)
            timestamp = banner.get("timestamp")
            set_observation_window(obj, timestamp, timestamp)
            self._add_context(obj)

    def _dns_records(self, api, domain, history, config, limit):
        page = _number(config, "page", 1, 100)
        result = api.dns.domain_info(domain, history=history, page=page)
        if result.get("domain", domain).lower().removesuffix(".") != domain:
            raise ValueError("Shodan returned DNS records for a different domain.")
        for row in result.get("data", [])[:limit]:
            prefix, kind, value = row.get("subdomain", ""), row.get("type"), row.get("value")
            if not isinstance(prefix, str) or not isinstance(kind, str) or not isinstance(value, str) or not value:
                continue
            name = _hostname(f"{prefix}.{domain}", allow_wildcard=True) if prefix else domain
            obj = MISPObject("passive-dns")
            obj.add_attribute("rrname", value=name, to_ids=False)
            obj.add_attribute("rrtype", value=kind.upper(), to_ids=False)
            obj.add_attribute("rdata", value=value, to_ids=False)
            obj.add_attribute("origin", value="Shodan", to_ids=False)
            set_observation_window(obj, row.get("first_seen"), row.get("last_seen"))
            self._add_context(obj)

    def _resolve(self, apikey, value, reverse, limit):
        endpoint, parameter = ("reverse", "ips") if reverse else ("resolve", "hostnames")
        response = requests.get(
            f"https://api.shodan.io/dns/{endpoint}",
            params={"key": apikey, parameter: value},
            timeout=(5, 15),
            allow_redirects=False,
        )
        if response.status_code != 200:
            raise shodan.APIError("Shodan DNS request failed")
        data = response.json()
        if not isinstance(data, dict) or data.get("error"):
            raise ValueError("Shodan returned unexpected DNS data.")
        if reverse:
            names = data.get(value) or []
            if not isinstance(names, list):
                raise ValueError("Shodan returned unexpected reverse DNS data.")
            pairs = [(value, _hostname(name)) for name in names[:limit]]
        else:
            address = data.get(value)
            pairs = [(str(ip_address(address)), value)] if address else []
        for address, name in dict.fromkeys(pairs):
            obj = MISPObject("domain-ip")
            obj.add_attribute("ip", value=address, to_ids=False)
            obj.add_attribute("hostname", value=name, to_ids=False)
            self._add_context(obj)

    def query_pivot(self, config, mode):
        api = shodan.Shodan(config["apikey"])
        limit = _number(config, "max_results", 25, 100)
        if mode in ("host_history", "dns_reverse") and self.attribute.type in IP_TYPES:
            address = ip_address(self.attribute.value.strip())
            if getattr(address, "scope_id", None):
                raise ValueError("Scoped IPv6 addresses cannot be passed to Shodan.")
            if mode == "host_history":
                self._history(api, str(address), limit)
            else:
                self._resolve(config["apikey"], str(address), True, limit)
        elif mode in ("dns", "dns_history", "dns_resolve") and self.attribute.type in DNS_TYPES:
            name = _hostname(self.attribute.value)
            if mode == "dns_resolve":
                self._resolve(config["apikey"], name, False, limit)
            else:
                self._dns_records(api, name, mode == "dns_history", config, limit)
        else:
            raise ValueError("The selected Shodan mode does not support this attribute type.")

    # When we want to add the IP address information in objects such as the
    # domain-ip or ip-port objects referencing the input IP address attribute
    def _get_source_attribute(self):
        return {
            "type": self.attribute.type,
            "object_relation": self.attribute.type,
            "value": self.attribute.value,
        }

    def _parse_cert(self, certificate):
        x509_object = MISPObject("x509")
        for feature in ("serial", "sig_alg", "version"):
            if certificate.get(feature):
                attribute = {"value": certificate[feature]}
                attribute.update(self.x509_mapping[feature])
                x509_object.add_attribute(**attribute)
        # Parse issuer and subject value
        for feature in ("issuer", "subject"):
            if certificate.get(feature):
                attribute_value = (f"{identifier}={value}" for identifier, value in certificate[feature].items())
                attribute = {"value": f'/{"/".join(attribute_value)}'}
                attribute.update(self.x509_mapping[feature])
                x509_object.add_attribute(**attribute)
        # Parse datetime attributes
        for feature in ("expires", "issued"):
            if certificate.get(feature):
                attribute = {"value": datetime.strptime(certificate[feature], "%Y%m%d%H%M%SZ")}
                attribute.update(self.x509_mapping[feature])
                x509_object.add_attribute(**attribute)
        # Parse fingerprints
        if certificate.get("fingerprint"):
            for hash_type, hash_value in certificate["fingerprint"].items():
                x509_object.add_attribute(
                    **{
                        "type": f"x509-fingerprint-{hash_type}",
                        "object_relation": f"x509-fingerprint-{hash_type}",
                        "value": hash_value,
                    }
                )
        # Parse public key related info
        if certificate.get("pubkey"):
            for feature, value in certificate["pubkey"].items():
                attribute = {"value": value}
                attribute.update(self.x509_mapping[feature])
                x509_object.add_attribute(**attribute)
        x509_object.add_reference(self.attribute.uuid, "identifies")
        self.misp_event.add_object(x509_object)


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
    except (ValueError, TypeError):
        return {"error": "Invalid Shodan request."}
    config = request.get("config") if isinstance(request, dict) else None
    if not isinstance(config, dict) or not isinstance(config.get("apikey"), str) or not config["apikey"].strip():
        return {"error": "Shodan authentication is missing"}
    if not isinstance(request.get("attribute"), dict) or not check_input_attribute(request["attribute"]):
        return {"error": f"{standard_error_message}, which should contain at least a type, a value and an uuid."}
    attribute = request["attribute"]
    if attribute["type"] not in mispattributes["input"]:
        return {"error": "Unsupported attribute type."}
    mode = config.get("mode") or ("host" if attribute["type"] in IP_TYPES else "dns")
    try:
        shodan_parser = ShodanParser(attribute)
        if mode == "host" and attribute["type"] in IP_TYPES:
            shodan_parser.query_shodan(config["apikey"])
        else:
            shodan_parser.query_pivot(config, mode)
        return shodan_parser.get_result()
    except (shodan.APIError, requests.RequestException):
        return {"error": "Shodan lookup failed. Check your API plan, key and query credits."}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid Shodan lookup request or response."}


def introspection():
    return mispattributes


def version():
    moduleinfo["config"] = moduleconfig
    return moduleinfo
