import json
import logging
from urllib.parse import urlparse

from pymisp import MISPAttribute, MISPEvent

from . import standard_error_message

misperrors = {"error": "Error"}
mispattributes = {
    "topics": ["Data breaches and exposure", "Threat actors and campaigns", "Threat intelligence lookups"],
    "input": [
        "email",
        "domain",
        "hostname",
        "url",
        "text",
        "btc",
        "phone-number",
        "target-org",
        "xmr",
        "dash",
    ],
    "format": "misp_standard",
    "output": ["btc", "domain", "dot", "email", "eth", "trx", "url", "xmr", "xrp", "zec"],
    "objects": ["vysion-page", "vysion-ransomware-feed"],
    "analyst_data": False,
}

# possible module-types: 'expansion', 'hover' or both
moduleinfo = {
    "version": "1",
    "author": "Byron Labs",
    "description": "Module to enrich the information by making use of the Vysion API.",
    "module-type": ["expansion"],
    "name": "Vysion Enrich",
    "logo": "vysion.png",
    "requirements": ["Vysion python library", "Vysion API Key"],
    "features": (
        "This module gets correlated information from Byron Labs' dark web intelligence database. With this you will"
        " get several objects containing information related to, for example, an organization victim of a ransomware"
        " attack."
    ),
    "references": [
        "https://vysion.ai/",
        "https://developers.vysion.ai/",
        "https://github.com/ByronLabs/vysion-cti/tree/main",
    ],
    "input": "company(target-org), country, info, BTC, XMR and DASH address.",
    "output": "MISP objects containing title, link to our webapp and TOR, i2p or clearnet URLs.",
}

# config fields that your code expects from the site admin
moduleconfig = [
    "apikey",
    "event_limit",
    "proxy_host",
    "proxy_port",
    "proxy_username",
    "proxy_password",
]

LOGGER = logging.getLogger("vysion")
LOGGER.setLevel(logging.INFO)
LOGGER.debug("Starting Vysion")

DEFAULT_RESULTS_LIMIT = 10


def _load_vysion_dependencies():
    """Load Vysion runtime dependencies lazily.

    Some transitive Vysion dependencies currently fail to import on newer
    Python versions (3.13/3.14). Delaying the import avoids breaking module
    registration and allows returning a controlled runtime error instead.
    """
    try:
        import vysion.client as vysion  # type: ignore
        from vysion.dto.util import MISPProcessor  # type: ignore
    except Exception as exc:
        raise RuntimeError(
            "Vysion dependencies could not be imported. "
            "Please upgrade the 'vysion' and 'softenum' packages to versions "
            "compatible with your Python runtime."
        ) from exc

    return vysion, MISPProcessor


def get_proxy_settings(config: dict) -> dict:
    """Returns proxy settings in the requests format.
    If no proxy settings are set, return None."""
    proxies = None
    host = config.get("proxy_host")
    port = config.get("proxy_port")
    username = config.get("proxy_username")
    password = config.get("proxy_password")

    if host:
        if not port:
            misperrors["error"] = "The vysion_proxy_host config is set, please also set the vysion_proxy_port."
            raise KeyError
        parsed = urlparse(host)
        if "http" in parsed.scheme:
            scheme = "http"
        else:
            scheme = parsed.scheme
        netloc = parsed.netloc
        host = f"{netloc}:{port}"

        if username:
            if not password:
                misperrors["error"] = (
                    "The vysion_proxy_username config is set, please also set the vysion_proxy_password."
                )
                raise KeyError
            auth = f"{username}:{password}"
            host = auth + "@" + host

        proxies = {"http": f"{scheme}://{host}", "https": f"{scheme}://{host}"}
    return proxies


def parse_error(status_code: int) -> str:

    status_mapping = {
        500: "Vysion is blind.",
        400: "Incorrect request, please check the arguments.",
        403: "You don't have enough privileges to make the request.",
    }

    if status_code in status_mapping:
        return status_mapping[status_code]

    return "Vysion may not be accessible."


def handler(q=False):

    if q is False:
        return False

    request = json.loads(q)

    if not request.get("config") or not request["config"].get("apikey"):
        misperrors["error"] = "A Vysion api key is required for this module."
        return misperrors

    if not request.get("attribute"):
        return {"error": f"{standard_error_message}, which should contain at least a type, a value and an uuid."}

    if request["attribute"]["type"] not in mispattributes["input"]:
        return {"error": "Unsupported attribute type."}

    # event_limit = request["config"].get("event_limit")
    attribute = request["attribute"]

    try:
        proxy_settings = get_proxy_settings(request.get("config"))
        vysion, MISPProcessor = _load_vysion_dependencies()

        client = vysion.Client(
            api_key=request["config"]["apikey"],
            headers={
                "x-tool": "MISPModuleVysionExpansion",
            },
            proxy=proxy_settings["http"] if proxy_settings else None,
        )

        LOGGER.debug(attribute)

        misp_attribute = MISPAttribute()
        misp_attribute.from_dict(**attribute)

        attribute_type = misp_attribute.type
        attribute_value = misp_attribute.value

        # https://www.misp-project.org/datamodels/#types

        LOGGER.debug(attribute_type)

        result = None

        if attribute_type == "email":
            result = client.find_email(attribute_value)
        elif attribute_type == "domain":
            result = client.find_url(attribute_value)
        elif attribute_type == "url":
            result = client.find_url(attribute_value)
        elif attribute_type == "text":
            result = client.search(attribute_value)
        elif attribute_type == "target-org":
            result = client.search(attribute_value)
        elif attribute_type == "phone-number":
            result = client.search(attribute_value)
        elif attribute_type == "btc":
            result = client.find_wallet("BTC", attribute_value)
        elif attribute_type == "xmr":
            result = client.find_wallet("XMR", attribute_value)
        elif attribute_type == "dash":
            result = client.find_wallet("DASH", attribute_value)

        if result is None:
            return {"results": {}}

        p = MISPProcessor()
        misp_event: MISPEvent = p.process(result, ref_attribute=misp_attribute)

        LOGGER.info("Vysion client initialized")

        LOGGER.info("Vysion result obtained")

        return {
            "results": {
                "Object": [json.loads(object.to_json()) for object in misp_event.objects],
                "Attribute": [json.loads(attribute.to_json()) for attribute in misp_event.attributes],
                "Tag": [json.loads(tag.to_json()) for tag in misp_event.tags],
            }
        }

    except RuntimeError as ex:
        LOGGER.error("Error loading Vysion dependencies")
        LOGGER.error(ex)
        misperrors["error"] = str(ex)
        return misperrors

    except Exception as ex:

        LOGGER.error("Error in Vysion")
        LOGGER.error(ex)

        if hasattr(ex, "message"):
            misperrors["error"] = ex.message
        else:
            misperrors["error"] = str(ex)
        return misperrors


def introspection():
    return mispattributes


def version():
    moduleinfo["config"] = moduleconfig
    return moduleinfo
