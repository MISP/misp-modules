import json
import re

import dns.exception
import dns.resolver
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

DNS_ZONE = "malware.hash.cymru.com."
REFERENCE = "https://www.team-cymru.com/mhr"
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
mispattributes = {
    "topics": ["Blocklists and reputation", "Malware and file reputation"],
    "input": list(HASH_LENGTHS),
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "file"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Team Cymru Malware Hash Registry",
    "description": "Look up a file hash in Team Cymru's Malware Hash Registry using DNS.",
    "module-type": ["expansion", "hover"],
    "requirements": ["dnspython", "pymisp"],
    "features": "Returns the registry's latest observation and antivirus detection percentage.",
    "references": [REFERENCE],
    "input": "An MD5, SHA-1 or SHA-256 hash.",
    "output": "A file object and a linked Malware Hash Registry annotation when a record exists.",
}


class RegistryError(ValueError):
    pass


def _lookup(digest):
    labels = f"{digest[:32]}.{digest[32:]}" if len(digest) == HASH_LENGTHS["sha256"] else digest
    try:
        records = dns.resolver.resolve(f"{labels}.{DNS_ZONE}", "TXT", search=False, lifetime=10)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    observations = []
    for record in records:
        text = b"".join(record.strings).decode("ascii").strip()
        if text in ("NO_DATA", "NO_DATA NO_DATA"):
            continue
        match = re.fullmatch(r"([0-9]{1,12})\s+([0-9]{1,3})", text)
        if not match or int(match[2]) > 100 or not (observed := observation_datetime(match[1])):
            raise RegistryError("Team Cymru returned an invalid malware hash record.")
        observations.append((observed, int(match[2])))
    return max(observations, default=None)


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request["attribute"]
        if (
            not isinstance(attribute, dict)
            or not check_input_attribute(attribute)
            or attribute["type"] not in HASH_LENGTHS
        ):
            raise RegistryError("A supported hash attribute with a UUID is required.")
        kind, digest = attribute["type"], attribute["value"]
        if not isinstance(digest, str) or not re.fullmatch(rf"[0-9A-Fa-f]{{{HASH_LENGTHS[kind]}}}", digest):
            raise RegistryError(f"Invalid {kind.upper()} hash.")
        event = MISPEvent()
        event.add_attribute(**attribute)
        match = _lookup(digest.lower())
        if match:
            observed, percentage = match
            file = MISPObject("file")
            file.add_attribute(kind, value=digest.lower(), to_ids=False)
            file.add_reference(attribute["uuid"], "related-to")
            set_observation_window(file, last=observed)
            event.add_object(file)

            report = MISPObject("annotation")
            report.comment = "Team Cymru Malware Hash Registry"
            report.add_attribute("ref", value=REFERENCE, to_ids=False)
            report.add_attribute("text", value=f"Antivirus detection percentage: {percentage}%", to_ids=False)
            report.add_reference(file.uuid, "describes")
            set_observation_window(report, last=observed)
            event.add_object(report)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except RegistryError as exc:
        return {"error": str(exc)}
    except dns.exception.DNSException:
        return {"error": "Team Cymru Malware Hash Registry DNS lookup failed."}
    except (KeyError, TypeError, ValueError):
        return {"error": "Invalid Team Cymru Malware Hash Registry request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=[])
