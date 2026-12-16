import json
import re

import requests

mispattributes = {
    "topics": ["File and media analysis", "Malware and file reputation"],
    "input": ["md5"],
    "output": ["text"],
    "objects": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "0.3",
    "author": "Alexandre Dulaunoy",
    "description": "Check an MD5 hash against the NSRL dataset using hashdd.",
    "module-type": ["hover"],
    "name": "Hashdd Lookup",
    "logo": "",
    "requirements": [],
    "features": (
        "Displays the known level returned by hashdd. An Unknown result is inconclusive because hashdd can "
        "return Unknown for all hashes during maintenance. Check [hashdd](https://hashdd.com/) for service status."
    ),
    "references": ["https://hashdd.com/"],
    "input": "A hash MISP attribute (md5).",
    "output": "Text describing the known level of the hash in the hashdd databases.",
}
moduleconfig = []
hashddapi_url = "https://api.hashdd.com/v1/knownlevel/nsrl/"


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
    except (TypeError, ValueError):
        return {"error": "Invalid hashdd request."}
    if not isinstance(request, dict) or not request.get("md5"):
        return {"error": "Hash value is missing."}
    md5 = request["md5"]
    if not isinstance(md5, str) or not re.fullmatch(r"[0-9a-fA-F]{32}", md5):
        return {"error": "hashdd requires a valid MD5 hash."}

    try:
        response = requests.get(hashddapi_url + md5.upper(), timeout=(5, 10))
    except requests.Timeout:
        return {"error": "The hashdd request timed out."}
    except requests.RequestException:
        return {"error": "Could not reach the hashdd API."}
    if response.status_code != 200:
        return {"error": f"hashdd returned HTTP {response.status_code}."}

    try:
        data = response.json()
    except ValueError:
        return {"error": "hashdd returned invalid JSON."}
    if not isinstance(data, dict) or not data.get("result"):
        return {"error": "hashdd returned an invalid response."}
    if data["result"] != "SUCCESS":
        return {"error": "hashdd reported a failed lookup."}
    level = data.get("knownlevel")
    if not isinstance(level, str) or not level.strip():
        return {"error": "hashdd returned no valid known level."}
    return {"results": [{"types": mispattributes["output"], "values": level.strip()}]}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
