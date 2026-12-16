import json
import socket

import requests
import ipaddress
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from markdownify import markdownify

misperrors = {"error": "Error"}
mispattributes = {
    "topics": ["Data conversion and reporting", "URLs and web archives"],
    "input": ["url"],
    "output": ["text"],
    "objects": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "0.1",
    "author": "Sami Mokaddem",
    "description": "Expansion module to fetch the html content from an url and convert it into markdown.",
    "module-type": ["expansion"],
    "name": "HTML to Markdown",
    "logo": "",
    "requirements": ["The markdownify python library"],
    "features": (
        "The module take an URL as input and the HTML content is fetched from it. This content is then converted into"
        " markdown that is returned as text."
    ),
    "references": [],
    "input": "URL attribute.",
    "output": "Markdown content converted from the HTML fetched from the url.",
}


BLOCKED_RANGES = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]
MAX_REDIRECTS = 10


def _normalize_ip_address(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    ip = ipaddress.ip_address(ip_str)
    return getattr(ip, "ipv4_mapped", None) or ip


def _is_ip_blocked(ip_str: str) -> bool:
    ip = _normalize_ip_address(ip_str)
    return any(ip in net for net in BLOCKED_RANGES)


def _hostname_resolves_to_blocked_ip(hostname: str) -> bool:
    try:
        resolved = socket.getaddrinfo(hostname, None)
        return any(_is_ip_blocked(info[4][0]) for info in resolved)
    except socket.gaierror:
        return True


def _canonicalize_url(url: str) -> str | None:
    """Return the URL exactly as requests will send it, rejecting ambiguous input."""
    if not isinstance(url, str) or "\\" in url:
        return None
    try:
        return requests.Request("GET", url).prepare().url
    except requests.RequestException:
        return None


def _is_safe_canonical_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not hostname:
        return False
    try:
        return not _is_ip_blocked(hostname)
    except ValueError:
        return not _hostname_resolves_to_blocked_ip(hostname)


def is_safe_url(url: str) -> bool:
    canonical_url = _canonicalize_url(url)
    return canonical_url is not None and _is_safe_canonical_url(canonical_url)


def fetchHTML(url):
    canonical_url = _canonicalize_url(url)
    if canonical_url is None or not _is_safe_canonical_url(canonical_url):
        raise ValueError(f"Blocked URL: {url}")

    with requests.Session() as session:
        for _ in range(MAX_REDIRECTS + 1):
            response = session.get(canonical_url, timeout=10, allow_redirects=False)
            if not response.is_redirect:
                return response.text

            redirected_url = _canonicalize_url(urljoin(canonical_url, response.headers["location"]))
            response.close()
            if redirected_url is None or not _is_safe_canonical_url(redirected_url):
                raise ValueError(f"Blocked redirect URL: {redirected_url}")
            canonical_url = redirected_url

    raise ValueError(f"Too many redirects for URL: {url}")


def stripUselessTags(html):
    soup = BeautifulSoup(html, "html.parser")
    toRemove = ["script", "head", "header", "footer", "meta", "link"]
    for tag in soup.find_all(toRemove):
        tag.decompose()
    return str(soup)


def convertHTML(html):
    toStrip = ["a", "img"]
    return markdownify(html, heading_style="ATX", strip=toStrip)


def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)
    if request.get('raw_html'):
        html = request.get('raw_html')
    elif request.get('url'):
        url = request['url']
        html = fetchHTML(url)
    else:
        return False
    html = stripUselessTags(html)
    markdown = convertHTML(html)

    r = {"results": [{"types": mispattributes["output"], "values": [str(markdown)]}]}
    return r


def introspection():
    return mispattributes


def version():
    return moduleinfo
