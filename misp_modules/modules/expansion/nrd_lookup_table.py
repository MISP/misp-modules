import hashlib
import json
import threading
import time
from urllib.parse import urlparse

import idna
import requests
from publicsuffixlist import PublicSuffixList

misperrors = {"error": "Error"}
mispattributes = {
    "topics": ["Domains and WHOIS"],
    "input": ["domain", "hostname", "url", "domain|ip"],
    "output": ["text"],
    "objects": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "DomainKits",
    "description": "Check whether a domain was registered in the last 7, 30 or 60 days, without sending it anywhere.",
    "module-type": ["expansion", "hover"],
    "name": "NRD Lookup Table",
    "logo": "domainkits.png",
    "requirements": [],
    "features": (
        "The module takes a domain, hostname, URL (by its host) or domain|ip attribute, reduces it to the registered"
        " domain and looks it up in the NRD Lookup Table, a file with the newly registered domains of about 1,400"
        " TLDs.\n\nThe file is downloaded from domainkits.com on the first lookup, kept in memory (about 20 MB for the"
        " default window, 40 MB for 60 days) and checked for a new version every 6 hours. If a download fails, the copy"
        " in memory stays in use. The lookup itself is local: the queried domain never leaves the MISP instance. No"
        " account or API key is needed.\n\nThe table stores fingerprints, not names. In our test none of 954,155"
        " established domains was reported as new, but a name that is not registered at all can be. Newly registered"
        " does not mean malicious."
    ),
    "references": ["https://domainkits.com/download/nrd-lookup-table"],
    "input": "A domain, hostname, URL or domain|ip attribute.",
    "output": "A text saying whether the registered domain is newly registered.",
}
moduleconfig = {
    "days": "How far back a registration counts as new, in days: 7, 30 or 60 (default: 30).",
}

BASE_URL = "https://domainkits.com/nrd-lookup-table"
USER_AGENT = "misp-modules-nrd-lookup-table/1.0 (+https://github.com/MISP/misp-modules)"
WINDOWS = ("7", "30", "60")
TIMEOUT = 120
REFRESH_SECONDS = 6 * 3600
RETRY_SECONDS = 600

_MASK = 0xFFFFFFFFFFFFFFFF
_suffixes = PublicSuffixList(only_icann=True)
_lock = threading.Lock()
_tables = {}


class TableError(Exception):
    """There is no table to look a domain up in; the message says why."""


class Table:
    """A downloaded file: a JSON header line, followed by the cells of two filter layers."""

    def __init__(self, raw):
        end = raw.index(b"\n")
        header = json.loads(raw[:end])
        self.built = header["built"]
        self._layer1, self._layer2 = header["layer1"], header["layer2"]
        self._body = memoryview(raw)[end + 1 :]
        expected = self._layer1["cells"] + (self._layer2["cells"] + 7) // 8
        if len(self._body) != expected:
            raise ValueError(f"{len(self._body)} bytes of data instead of {expected}")

    def __contains__(self, domain):
        digest = _siphash(domain.encode())
        a, b, c = _cells(self._layer1, digest)
        fingerprint = ((digest ^ digest >> 29) * 0xBF58476D1CE4E5B9 & _MASK) >> 56
        if self._body[a] ^ self._body[b] ^ self._body[c] != fingerprint:
            return False
        second = (digest ^ digest >> 31) * 0x94D049BB133111EB & _MASK
        odd = 0
        for cell in _cells(self._layer2, second):
            odd ^= self._body[self._layer1["cells"] + cell // 8] >> (cell % 8)
        return bool(odd & 1)


def _rotl(value, bits):
    return ((value << bits) | (value >> (64 - bits))) & _MASK


def _siphash(data):
    """SipHash-2-4 with an all-zero key."""
    v0, v1, v2, v3 = 0x736F6D6570736575, 0x646F72616E646F6D, 0x6C7967656E657261, 0x7465646279746573

    def rounds(count):
        nonlocal v0, v1, v2, v3
        for _ in range(count):
            v0 = (v0 + v1) & _MASK
            v1 = _rotl(v1, 13) ^ v0
            v0 = _rotl(v0, 32)
            v2 = (v2 + v3) & _MASK
            v3 = _rotl(v3, 16) ^ v2
            v0 = (v0 + v3) & _MASK
            v3 = _rotl(v3, 21) ^ v0
            v2 = (v2 + v1) & _MASK
            v1 = _rotl(v1, 17) ^ v2
            v2 = _rotl(v2, 32)

    full = len(data) // 8 * 8
    words = [int.from_bytes(data[i : i + 8], "little") for i in range(0, full, 8)]
    words.append(int.from_bytes(data[full:], "little") | (len(data) & 0xFF) << 56)
    for word in words:
        v3 ^= word
        rounds(2)
        v0 ^= word
    v2 ^= 0xFF
    rounds(4)
    return v0 ^ v1 ^ v2 ^ v3


def _cells(layer, digest):
    segment = layer["seg"]
    first = (digest >> 32) * layer["nseg"] >> 32
    mix = digest * 0x9E3779B97F4A7C15 & _MASK
    return [(first + i) * segment + (mix >> 22 * i & (segment - 1)) for i in range(3)]


def _get(filename):
    response = requests.get(f"{BASE_URL}/{filename}", headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT)
    response.raise_for_status()
    return response


def _table(days):
    """Return the table in memory, after replacing it when it is due and a new version is out."""
    with _lock:
        current = _tables.setdefault(days, {"checksum": None, "table": None, "error": None, "due": 0.0})
        if time.monotonic() >= current["due"]:
            try:
                checksum = _get(f"NRDS-{days}d.json").json()["sha256"]
                if checksum != current["checksum"]:
                    raw = _get(f"NRDS-{days}d.bin").content
                    if hashlib.sha256(raw).hexdigest() != checksum:
                        raise ValueError("the checksum does not match")
                    current.update(table=Table(raw), checksum=checksum)
                current.update(error=None, due=time.monotonic() + REFRESH_SECONDS)
            except (requests.exceptions.RequestException, ValueError, KeyError, TypeError) as error:
                current.update(error=str(error), due=time.monotonic() + RETRY_SECONDS)
        if current["table"] is None:
            raise TableError(current["error"])
        return current["table"]


def _registered_domain(attribute_type, value):
    """Return example.co.uk for www.example.co.uk, or None for an IP address, a bare suffix or a local name."""
    host = value.strip()
    if attribute_type == "domain|ip":
        host = host.split("|", 1)[0]
    elif attribute_type == "url":
        host = urlparse(host if "://" in host else f"//{host}").hostname or ""
    host = host.strip().rstrip(".").lower()
    if not host.isascii():
        host = idna.encode(host, uts46=True).decode()
    if host.replace(".", "").isdigit() or ":" in host:
        return None
    return _suffixes.privatesuffix(host, accept_unknown=False)


def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)

    attribute_type = next((name for name in mispattributes["input"] if request.get(name)), None)
    if attribute_type is None:
        return {"error": "A domain, hostname, url or domain|ip attribute is required."}
    days = str((request.get("config") or {}).get("days") or "30").strip()
    if days not in WINDOWS:
        return {"error": "The days setting must be 7, 30 or 60."}

    try:
        domain = _registered_domain(attribute_type, request[attribute_type])
    except ValueError:
        domain = None
    if not domain:
        return {"error": "The value has no registered domain to look up."}

    try:
        table = _table(days)
    except TableError as error:
        return {"error": f"The NRD Lookup Table could not be downloaded: {error}"}

    if domain in table:
        text = f"{domain} is newly registered (in the last {days} days)"
    else:
        text = f"{domain} is not in the list of domains registered in the last {days} days"
    return {"results": [{"types": ["text"], "values": [f"{text}. NRD Lookup Table, {table.built}"]}]}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
