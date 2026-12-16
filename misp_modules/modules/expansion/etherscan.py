import json
import re
from decimal import Decimal
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://api.etherscan.io/v2/api"
mispattributes = {
    "topics": ["Cryptocurrency and finance"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["coin-address"],
    "analyst_data": False,
}
moduleconfig = ["apikey"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Etherscan ETH Balance",
    "description": "Read the current ETH balance of a supplied Ethereum mainnet address.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp", "Etherscan ETH Balance credentials"],
    "features": (
        "Use the address-crypto relation of a coin-address object. Verify the network before use "
        "because other chains share the address format. The snapshot contains no transaction "
        "history. The API key is in the query string and may appear in HTTP debug logs."
    ),
    "references": ["https://docs.etherscan.io/api-reference/endpoint/balance"],
    "input": "text",
    "output": "Returns a coin-address object with the supplied address, ETH symbol and balance in ether.",
}


def _expand(value, config, attribute):
    if not isinstance(config, dict) or not all(
        isinstance(config.get(key), str) and config[key].isascii() and config[key].isprintable() and config[key].strip()
        for key in moduleconfig
    ):
        return {"error": "Configure apikey for Etherscan ETH Balance."}
    apikey = config["apikey"].strip()
    if attribute.get("object_relation") != "address-crypto" or not re.fullmatch(r"0x[0-9a-fA-F]{40}", value):
        return {"error": "Expected an Ethereum address in an address-crypto attribute."}
    params = {
        "chainid": "1",
        "module": "account",
        "action": "balance",
        "address": value,
        "tag": "latest",
        "apikey": apikey,
    }
    response = requests.get(API_URL, params=params, timeout=(5, 15), allow_redirects=False)
    if response.status_code != 200:
        return {"error": f"Etherscan ETH Balance returned HTTP {response.status_code}."}
    data = response.json()
    wei = data["result"]
    if data["status"] != "1" or not isinstance(wei, str) or not re.fullmatch(r"[0-9]{1,28}", wei):
        return {"error": "Etherscan did not return a valid balance."}
    obj = MISPObject("coin-address")
    obj.comment = "Ethereum mainnet balance from Etherscan"
    obj.add_attribute("address-crypto", value=value, to_ids=False)
    obj.add_attribute("symbol", value="ETH", to_ids=False)
    obj.add_attribute("current-balance", value=format(Decimal(wei).scaleb(-18), "f"), to_ids=False)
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
        result = _expand(attribute["value"].strip(), request.get("config"), attribute)
        if isinstance(result, dict):
            return result
        set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "Etherscan ETH Balance request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Etherscan ETH Balance request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
