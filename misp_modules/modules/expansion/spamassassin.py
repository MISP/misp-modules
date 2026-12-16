import base64
import json
import os
import re
import socket

from pymisp import MISPEvent, MISPObject

from misp_modules.lib.observation_times import set_observation_window

from . import check_input_attribute

MAX_MESSAGE_BYTES = 5 * 1024 * 1024
MAX_REPORT_BYTES = 256 * 1024
mispattributes = {
    "topics": ["Email and phishing"],
    "input": ["attachment"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation"],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "SpamAssassin Email Report",
    "description": "Score a MISP email attachment through an administrator-configured SpamAssassin daemon.",
    "module-type": ["expansion"],
    "logo": "",
    "requirements": ["A reachable SpamAssassin spamd service"],
    "features": (
        "Sends one RFC 5322 message to spamd's REPORT command. Set MISP_SPAMD_HOST and MISP_SPAMD_PORT "
        "on the module server. Returns the daemon verdict, score, threshold and report in a linked annotation."
    ),
    "references": ["https://spamassassin.apache.org/full/4.0.x/doc/spamd.html"],
    "input": "One Base64-encoded email attachment, up to 5 MiB decoded.",
    "output": "A linked annotation with SpamAssassin report and inherited source observation dates.",
}


class SpamAssassinError(ValueError):
    pass


def _message(attribute):
    encoded = attribute.get("data")
    if not isinstance(encoded, str) or not encoded.strip() or len(encoded) > MAX_MESSAGE_BYTES * 2:
        raise SpamAssassinError("Provide a nonempty Base64 email attachment of at most 5 MiB.")
    message = base64.b64decode("".join(encoded.split()), validate=True)
    if not message or len(message) > MAX_MESSAGE_BYTES:
        raise SpamAssassinError("Provide a nonempty Base64 email attachment of at most 5 MiB.")
    head = re.split(rb"\r?\n\r?\n", message, maxsplit=1)
    if len(head) != 2 or not re.match(rb"[A-Za-z0-9][A-Za-z0-9-]*:", head[0]):
        raise SpamAssassinError("The attachment must contain an RFC 5322 email message.")
    return message


def _response(stream):
    line = stream.readline(4097)
    if not re.fullmatch(rb"SPAMD/[0-9.]+ 0 EX_OK\r?\n", line):
        raise SpamAssassinError("SpamAssassin did not acknowledge the report request.")
    headers = {}
    for _ in range(25):
        line = stream.readline(4097)
        if line in (b"\r\n", b"\n"):
            break
        key, sep, value = line.partition(b":")
        if not sep or not line.endswith(b"\n") or len(line) > 4096 or key.lower() in headers:
            raise SpamAssassinError("SpamAssassin returned invalid protocol headers.")
        headers[key.lower()] = value.strip()
    else:
        raise SpamAssassinError("SpamAssassin returned too many protocol headers.")

    length = headers.get(b"content-length", b"")
    if not re.fullmatch(rb"[0-9]{1,6}", length) or int(length) > MAX_REPORT_BYTES:
        raise SpamAssassinError("SpamAssassin returned an invalid report length.")
    verdict = re.fullmatch(
        rb"(true|false)\s*;\s*([+-]?[0-9]{1,8}(?:\.[0-9]{1,8})?)\s*/\s*([+-]?[0-9]{1,8}(?:\.[0-9]{1,8})?)",
        headers.get(b"spam", b""),
        re.IGNORECASE,
    )
    if not verdict:
        raise SpamAssassinError("SpamAssassin returned an invalid score or threshold.")
    report = stream.read(int(length))
    if len(report) != int(length):
        raise SpamAssassinError("SpamAssassin returned an incomplete report.")
    return {
        "is_spam": verdict[1].lower() == b"true",
        "score": float(verdict[2]),
        "threshold": float(verdict[3]),
        "report": report.decode("utf-8", errors="replace"),
    }


def _lookup(message):
    host = os.environ.get("MISP_SPAMD_HOST", "127.0.0.1").strip()
    port = os.environ.get("MISP_SPAMD_PORT", "783").strip()
    if not host or not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise SpamAssassinError("Configure a spamd host and valid port on the module server.")
    command = f"REPORT SPAMC/1.5\r\nContent-length: {len(message)}\r\n\r\n".encode("ascii")
    with socket.create_connection((host, int(port)), timeout=15) as client:
        client.sendall(command)
        client.sendall(message)
        client.shutdown(socket.SHUT_WR)
        with client.makefile("rb") as stream:
            return _response(stream)


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request.get("attribute") if isinstance(request, dict) else None
        if not isinstance(attribute, dict) or not check_input_attribute(attribute) or attribute["type"] != "attachment":
            raise SpamAssassinError("An email attachment attribute with a UUID is required.")
        data = _lookup(_message(attribute))
        event = MISPEvent()
        event.add_attribute(**{k: v for k, v in attribute.items() if k != "data"})
        obj = MISPObject("annotation")
        obj.comment = "SpamAssassin daemon classification and rule report"
        obj.add_attribute("text", value=json.dumps(data, sort_keys=True), to_ids=False, disable_correlation=True)
        set_observation_window(obj, attribute.get("first_seen"), attribute.get("last_seen"))
        obj.add_reference(attribute["uuid"], "describes")
        event.add_object(obj)
        result = json.loads(event.to_json())
        result["Attribute"][0]["data"] = attribute["data"]
        return {"results": {key: result.get(key, []) for key in ("Attribute", "Object")}}
    except SpamAssassinError as exc:
        return {"error": str(exc)}
    except OSError:
        return {"error": "The SpamAssassin daemon could not be reached or timed out."}
    except (ValueError, KeyError, TypeError):
        return {"error": "Invalid SpamAssassin request or email attachment."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=[])
