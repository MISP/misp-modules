import json
import re
from ipaddress import ip_address
from urllib.parse import quote

import requests
from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

BASE_URL = "https://api.mnemonic.no/pdns/v3"
IP_TYPES = ("ip-src", "ip-dst")
mispattributes = {
    "topics": ["DNS and passive DNS"],
    "input": ["domain", "hostname", *IP_TYPES],
    "format": "misp_standard",
    "output": [],
    "objects": ["passive-dns"],
    "analyst_data": False,
}
moduleconfig = ["apikey", "max_results"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "mnemonic PassiveDNS",
    "description": "Look up historical DNS answers for a hostname or IP address in mnemonic PassiveDNS.",
    "module-type": ["expansion", "hover"],
    "logo": "",
    "requirements": ["requests", "pymisp"],
    "features": (
        "Historical query and answer pairs become passive-dns objects. An optional Argus API key selects authorized "
        "private data. The public dataset is selected when the key is blank. max_results defaults to 25 (1-100). "
        "Provider observation timestamps are Unix milliseconds. Zero and missing timestamps leave the corresponding "
        "observation bound unset."
    ),
    "references": ["https://docs.mnemonic.no/service-integration-guides/passivedns/docs/public/01-public_api.html"],
    "input": "A domain, hostname, ip-src or ip-dst attribute.",
    "output": "Linked passive-dns objects with provider timestamps and observation counts when available.",
}


class ModuleError(ValueError):
    pass


def _query_value(attribute):
    raw = attribute["value"]
    if not isinstance(raw, str):
        raise ModuleError("The search value must be a hostname or IP address string.")
    if attribute["type"] in IP_TYPES:
        address = ip_address(raw.strip())
        if getattr(address, "scope_id", None):
            raise ModuleError("Scoped IPv6 addresses are unsupported.")
        return str(address)
    name = raw.strip().removesuffix(".").encode("idna").decode("ascii").lower()
    if len(name) > 253 or not all(re.fullmatch(r"[a-z0-9_][a-z0-9_-]{0,62}", label) for label in name.split(".")):
        raise ModuleError("Invalid hostname for the mnemonic PassiveDNS query.")
    return name


def _lookup(value, config):
    apikey = config.get("apikey")
    if apikey is not None and not isinstance(apikey, str):
        raise ModuleError("The Argus API key must be a string.")
    apikey = (apikey or "").strip()
    if apikey and not re.fullmatch(r"[!-~]+", apikey):
        raise ModuleError("The Argus API key must contain printable ASCII characters without spaces.")
    limit = config.get("max_results")
    if limit is None or limit == "":
        limit = 25
    if not re.fullmatch(r"[0-9]{1,3}", str(limit)) or not 1 <= int(limit) <= 100:
        raise ModuleError("max_results must be an integer from 1 to 100.")
    limit = int(limit)
    headers = {"Accept": "application/json"}
    if apikey:
        headers["Argus-API-Key"] = apikey
    response = requests.get(
        f"{BASE_URL}/{quote(value, safe='')}",
        headers=headers,
        params={"aggregate": "true", "includeAnonymous": "false" if apikey else "true", "limit": limit},
        timeout=(5, 25),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise ModuleError(f"mnemonic PassiveDNS returned HTTP {response.status_code}.")
    payload = response.json()
    if not isinstance(payload, dict) or payload.get("responseCode") != 200 or not isinstance(payload.get("data"), list):
        raise ModuleError("mnemonic PassiveDNS returned an invalid response.")
    return payload["data"][:limit]


def _observation_time(timestamp):
    if type(timestamp) in (int, float) and timestamp > 0:
        return observation_datetime(timestamp / 1000)
    return None


def _record(event, attribute, row):
    fields = (("rrname", "query"), ("rrtype", "rrtype"), ("rdata", "answer"))
    if not isinstance(row, dict) or any(not isinstance(row.get(k), str) or not row[k].strip() for _, k in fields):
        raise ModuleError("mnemonic PassiveDNS returned an invalid DNS record.")
    obj = MISPObject("passive-dns")
    for relation, key in fields:
        obj.add_attribute(relation, value=row[key], to_ids=False)
    obj.add_attribute("origin", value="mnemonic PassiveDNS", to_ids=False)
    count = row.get("times")
    if type(count) is int and count >= 0:
        obj.add_attribute("count", value=count, to_ids=False)
    context = {k: row[k] for k in ("rrclass", "minTtl", "maxTtl", "flags", "tlp") if k in row}
    if context:
        obj.add_attribute("text", value=json.dumps(context, sort_keys=True), to_ids=False, disable_correlation=True)
    set_observation_window(
        obj, _observation_time(row.get("firstSeenTimestamp")), _observation_time(row.get("lastSeenTimestamp"))
    )
    for relation, field in (("time_first", "first_seen"), ("time_last", "last_seen")):
        if (value := getattr(obj, field, None)) is not None:
            obj.add_attribute(relation, value=value, to_ids=False)
    if isinstance(row.get("tlp"), str):
        tlp = row["tlp"].lower()
        if tlp in {"white", "clear", "green", "amber", "amber+strict", "red"}:
            for item in obj.attributes:
                item.add_tag(f"tlp:{tlp}")
    obj.add_reference(attribute["uuid"], "related-to")
    event.add_object(obj)


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request.get("attribute") if isinstance(request, dict) else None
        if not isinstance(attribute, dict) or not check_input_attribute(attribute):
            raise ModuleError("An attribute with type, value and uuid is required.")
        if attribute["type"] not in mispattributes["input"]:
            raise ModuleError("A domain, hostname, ip-src or ip-dst attribute is required.")
        config = request.get("config")
        if config is None:
            config = {}
        if not isinstance(config, dict):
            raise ModuleError("The config must be a JSON object.")
        event = MISPEvent()
        event.add_attribute(**attribute)
        for row in _lookup(_query_value(attribute), config):
            _record(event, attribute, row)
        result = json.loads(event.to_json())
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except ModuleError as exc:
        return {"error": str(exc)}
    except requests.exceptions.JSONDecodeError:
        return {"error": "mnemonic PassiveDNS returned invalid JSON."}
    except requests.RequestException:
        return {"error": "mnemonic PassiveDNS request failed."}
    except (ValueError, TypeError, KeyError, OverflowError):
        return {"error": "Invalid mnemonic PassiveDNS query or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
