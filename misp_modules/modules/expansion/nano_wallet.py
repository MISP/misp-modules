import hashlib
import json
import re
from uuid import UUID

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

API_URL = "https://rpc.nano.to"
ALPHABET = "13456789abcdefghijkmnopqrstuwxyz"
ADDRESS = re.compile(r"(?:nano_|xrb_)[13][" + ALPHABET + r"]{59}")
RAW_AMOUNT = re.compile(r"[0-9]{1,39}")
mispattributes = {
    "topics": ["Cryptocurrency and finance"],
    "input": ["text"],
    "format": "misp_standard",
    "output": [],
    "objects": ["coin-address"],
    "analyst_data": False,
}
moduleconfig = []
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Nano XNO Wallet",
    "description": "Retrieve aggregate Nano address statistics from a public Nano RPC node.",
    "module-type": ["expansion"],
    "requirements": ["requests", "pymisp"],
    "features": (
        "Queries the public Nano.to RPC endpoint with account_info and account_history for a nano_ or "
        "legacy xrb_ address. The address checksum is verified locally before any request. No API key "
        "is needed. Only submit values you are authorized to share with this provider."
    ),
    "references": ["https://docs.nano.org/commands/rpc-protocol/", "https://nano.org"],
    "input": "A text attribute containing a Nano (XNO) address.",
    "output": (
        "Returns a coin-address object with the address, XNO symbol, balance in XNO, block count and activity dates."
    ),
}


def _valid_checksum(value):
    """Check the 5-byte BLAKE2b checksum that ends every Nano address."""
    number = 0
    for char in value[-60:]:
        number = number * 32 + ALPHABET.index(char)
    key, checksum = (number >> 40).to_bytes(32, "big"), (number & (2**40 - 1)).to_bytes(5, "big")
    return hashlib.blake2b(key, digest_size=5).digest()[::-1] == checksum


def _rpc(action, account, **params):
    response = requests.post(
        API_URL,
        json={"action": action, "account": account, **params},
        timeout=(5, 15),
        allow_redirects=False,
    )
    if response.status_code != 200:
        return None, f"Nano RPC returned HTTP {response.status_code}."
    try:
        data = response.json()
    except ValueError:
        return None, "Nano RPC returned invalid JSON."
    if not isinstance(data, dict):
        return None, "Nano RPC returned an unexpected response."
    if "error" in data:
        return None, "Nano RPC lookup failed."
    return data, None


def _xno(raw):
    whole, fraction = divmod(int(raw), 10**30)
    return f"{whole}.{fraction:030d}"


def _expand(value):
    if not ADDRESS.fullmatch(value) or not _valid_checksum(value):
        return {"error": "Expected a Nano (XNO) mainnet address."}
    account = value if value.startswith("nano_") else "nano_" + value[4:]
    info, error = _rpc("account_info", account)
    if error:
        return {"error": error}
    balance = info.get("balance")
    block_count = info.get("block_count")
    if (
        not isinstance(balance, str)
        or not RAW_AMOUNT.fullmatch(balance)
        or not isinstance(block_count, str)
        or not re.fullmatch(r"[0-9]{1,12}", block_count)
    ):
        return {"error": "Invalid Nano account summary."}
    # account_history is newest first by default: reverse from the open block to get the first one.
    history, error = _rpc("account_history", account, count="1", reverse=True)
    if error:
        return {"error": error}
    blocks = history.get("history")
    if not isinstance(blocks, list):
        return {"error": "Invalid Nano account history."}
    first = blocks[0].get("local_timestamp") if blocks and isinstance(blocks[0], dict) else None
    # Nodes record 0 for blocks they received before local timestamps existed.
    first, last = (None if str(t) == "0" else t for t in (first, info.get("modified_timestamp")))
    obj = MISPObject("coin-address")
    obj.comment = "Nano address summary from the Nano.to public RPC"
    obj.add_attribute("address-crypto", value=value, to_ids=False)
    obj.add_attribute("symbol", value="XNO", to_ids=False)
    obj.add_attribute("current-balance", value=_xno(balance), to_ids=False)
    obj.add_attribute("total-transactions", value=block_count, to_ids=False)
    set_observation_window(obj, first=first, last=last)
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
        result = _expand(attribute["value"].strip())
        if isinstance(result, dict):
            return result
        if not hasattr(result, "first_seen") and not hasattr(result, "last_seen"):
            set_observation_window(result, first=attribute.get("first_seen"), last=attribute.get("last_seen"))
        result.add_reference(source.uuid, "describes")
        event.add_object(result)
        data = json.loads(event.to_json())
        return {"results": {key: data[key] for key in ("Attribute", "Object")}}
    except requests.RequestException:
        return {"error": "Nano RPC request failed or returned invalid JSON."}
    except (KeyError, TypeError, ValueError, PyMISPError):
        return {"error": "Invalid Nano RPC request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
