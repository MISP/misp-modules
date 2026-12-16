from itertools import islice

from misp_modules.lib.observation_times import set_observation_window

from . import _ransomlook

_ADDRESS_TYPES = {"btc": "bitcoin", "xmr": "monero"}
_CHAIN_TYPES = {"bitcoin": "address", "monero": "address-xmr"}
_INPUT_TYPES = (*_ADDRESS_TYPES, *_ransomlook.NAME_TYPES)
_SYMBOLS = {
    "bitcoin": "BTC",
    "bitcoin-cash": "BCH",
    "ethereum": "ETH",
    "litecoin": "LTC",
    "monero": "XMR",
    "dogecoin": "DOGE",
    "tron": "TRX",
}

mispattributes = {
    "topics": ["Cryptocurrency and finance", "Threat actors and campaigns"],
    "input": list(_INPUT_TYPES),
    "format": "misp_standard",
    "output": [],
    "objects": ["coin-address"],
    "analyst_data": False,
}
moduleinfo = _ransomlook.module_info(
    "RansomLook Wallet Lookup",
    "Look up a tracked wallet or the tracked wallets associated with a ransomware group.",
    "A BTC or XMR address, or a group name as a text, free-text or threat-actor attribute.",
    "Coin-address objects with chain, reported group and wallet activity metadata.",
    "Looks up a typed wallet by address, or public wallets by group name or alias. max_results caps group wallet "
    "results (default 50, maximum 250).",
)
moduleconfig = ["max_results"]


def _wallet(entry, chain, group=None):
    address = _ransomlook.text_value(entry.get("address"))
    if not address:
        return None
    obj = _ransomlook.new_object("coin-address")
    _ransomlook.add(obj, _CHAIN_TYPES.get(chain, "address-crypto"), address)
    _ransomlook.add(obj, "symbol", _SYMBOLS.get(chain, chain))
    _ransomlook.add(obj, "first-seen", _ransomlook.date_value(entry.get("created_at")))
    last_transaction = _ransomlook.date_value(entry.get("last_tx_time"))
    _ransomlook.add(obj, "last-seen", last_transaction)
    set_observation_window(obj, last=last_transaction)
    _ransomlook.add(obj, "last-updated", _ransomlook.date_value(entry.get("updated_at")))
    count = entry.get("tx_count")
    if type(count) is int and count >= 0:
        _ransomlook.add(obj, "total-transactions", str(count))
    details = {
        "Group": _ransomlook.text_value(entry.get("group")) or group,
        "Family": _ransomlook.text_value(entry.get("family")),
        "Label": _ransomlook.text_value(entry.get("label")),
        "Data source": _ransomlook.text_value(entry.get("source")),
    }
    score = entry.get("risk_score")
    if type(score) is int and 0 <= score <= 100:
        details["RansomLook risk score"] = f"{score}/100"
    _ransomlook.add(obj, "text", "\n".join(f"{key}: {value}" for key, value in details.items() if value) or None)
    return obj


def _lookup(value, attribute_type, config):
    segment = _ransomlook.path_segment(value)
    if attribute_type in _ADDRESS_TYPES:
        chain = _ADDRESS_TYPES[attribute_type]
        entry = _ransomlook.request_json(f"crypto/addr/{chain}/{segment}", missing_ok=True)
        if not entry:
            return []
        if not isinstance(entry, dict):
            raise _ransomlook.RansomLookError("RansomLook API returned an unexpected wallet response.")
        obj = _wallet(entry, chain)
        return [obj] if obj else []

    limit = _ransomlook.result_limit(config)
    payload = _ransomlook.request_json(f"crypto/{segment}", missing_ok=True)
    if payload is None:
        return []
    if not isinstance(payload, dict) or not isinstance(payload.get("by_chain"), dict):
        raise _ransomlook.RansomLookError("RansomLook API returned an unexpected group wallet response.")
    group = _ransomlook.text_value(payload.get("group"))
    wallets = (
        obj
        for chain, entries in payload["by_chain"].items()
        for entry in _ransomlook.records(entries)
        if chain and (obj := _wallet(entry, chain.lower(), group))
    )
    return list(islice(wallets, limit))


def handler(q=False):
    return _ransomlook.run_lookup(q, _INPUT_TYPES, _lookup)


def introspection():
    return mispattributes


def version():
    return {**moduleinfo, "config": moduleconfig}
