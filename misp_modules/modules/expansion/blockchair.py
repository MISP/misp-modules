import json
import re
from decimal import Decimal
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import observation_datetime, set_observation_window

from . import check_input_attribute

API_URL = "https://api.blockchair.com/bitcoin/dashboards/address/"
mispattributes = {
    "topics": ["Cryptocurrency and finance"],
    "input": ["btc"],
    "format": "misp_standard",
    "output": [],
    "objects": ["btc-wallet"],
    "analyst_data": False,
}
moduleconfig = ["apikey"]
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Blockchair Bitcoin Wallet",
    "description": "Retrieve aggregate Bitcoin address statistics from Blockchair.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp"],
    "features": (
        "Requests only the address summary with both transaction and UTXO lists disabled. Set "
        "apikey for commercial use and higher limits. Check provider terms before using keyless "
        "access. The optional key is a query parameter and may be logged."
    ),
    "references": ["https://github.com/Blockchair/Blockchair.Support/blob/master/API_DOCUMENTATION_EN.md#link_300"],
    "input": "btc",
    "output": "Returns a btc-wallet with received, spent and balance amounts in BTC and available activity dates.",
}


def _expand(value, config):
    # Bech32 permits either uniform case. Base58 is case sensitive.
    if value.startswith("BC1") and value.isupper():
        value = value.lower()
    if not re.fullmatch(r"(?:[13][1-9A-HJ-NP-Za-km-z]{25,34}|bc1[ac-hj-np-z02-9]{11,71})", value):
        return {"error": "Expected a Bitcoin mainnet address."}
    params = {"limit": "0,0"}
    if config is not None and not isinstance(config, dict):
        return {"error": "Invalid Blockchair configuration."}
    key = (config or {}).get("apikey")
    if key:
        if not isinstance(key, str) or not key.strip():
            return {"error": "Invalid Blockchair API key."}
        params["key"] = key.strip()
    response = requests.get(API_URL + value, params=params, timeout=(5, 15), allow_redirects=False)
    if response.status_code != 200:
        return {"error": f"Blockchair Bitcoin Wallet returned HTTP {response.status_code}."}
    data = response.json()
    if data["context"]["code"] != 200:
        return {"error": "Blockchair lookup failed."}
    address = data["data"][value]["address"]
    obj = MISPObject("btc-wallet")
    obj.comment = "Blockchair Bitcoin address summary"
    obj.add_attribute("wallet-address", value=value, to_ids=False)
    for field, relation in (("balance", "balance_BTC"), ("received", "BTC_received"), ("spent", "BTC_sent")):
        amount = address[field]
        if type(amount) is not int or amount < 0:
            return {"error": "Invalid Blockchair amount."}
        obj.add_attribute(relation, value=format(Decimal(amount).scaleb(-8), "f"), to_ids=False)
    first = [observation_datetime(address.get("first_seen_" + kind)) for kind in ("receiving", "spending")]
    last = [observation_datetime(address.get("last_seen_" + kind)) for kind in ("receiving", "spending")]
    set_observation_window(
        obj, first=min(filter(None, first), default=None), last=max(filter(None, last), default=None)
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
        result = _expand(attribute["value"].strip(), request.get("config"))
        if isinstance(result, dict):
            return result
        if not hasattr(result, "first_seen") and not hasattr(result, "last_seen"):
            set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "Blockchair Bitcoin Wallet request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Blockchair Bitcoin Wallet request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
