"""Convert typed Vision One indicators to existing MISP objects."""

from misp_modules.lib import trend_vision_one as v1

TYPES = {
    "fileSha1": ("file", "sha1", "sha1"),
    "fileSha256": ("file", "sha256", "sha256"),
    "ip": ("ip-port", "ip-src", "ip-src"),
    "domain": ("domain-ip", "domain", "domain"),
    "url": ("url", "url", "url"),
    "senderMailAddress": ("email", "from", "email-src"),
}
ALIASES = {"file_sha1": "fileSha1", "file_sha256": "fileSha256", "email_sender": "senderMailAddress"}


def indicator(kind, value, row, comment):
    if kind == "fullpath" and isinstance(value, str) and value.strip():
        return v1.make_object("file", [("fullpath", value)], v1.window(row), comment)
    mapping = TYPES.get(ALIASES.get(kind, kind))
    if not mapping:
        return None
    template, relation, misp_type = mapping
    try:
        normalized = v1.normalize(misp_type, value)
    except ValueError:
        # Redacted or unsupported values are not usable indicators.
        return None
    return v1.make_object(template, [(relation, normalized)], v1.window(row), comment)
