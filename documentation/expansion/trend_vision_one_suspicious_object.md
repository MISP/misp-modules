# TrendAI Vision One Suspicious Object

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Check whether an indicator appears in the Vision One suspicious object list. Run `trend_vision_one_suspicious_object` on `sha1`, `sha256`, `domain`, `ip-src`, `ip-dst`, `url`, `email-src` attributes.

Compares the input locally to typed list entries. A linked annotation records the risk level, scan action, exception flag and expiration when supplied. The module never adds or removes entries.

## Configuration

Set `token` to a Trend Micro Vision One API token with read permission for `GET /v3.0/threatintel/suspiciousObjects`. Omit the Bearer prefix.

Set `TMV1_URL` in the misp-modules service environment to the HTTPS API origin for your tenant before use. The cookbook default is `https://api.xdr.trendmicro.com` (US). Keep HTTP debug logging disabled to avoid recording credentials or tenant data.

## Results

The input stays local. Comparisons normalize hashes, domains and IPs and preserve URL path case. List modifications and expiration are policy dates. An empty lookup does not imply a benign verdict.

Observation times are stored in UTC as native `first_seen` and `last_seen` fields on objects and their attributes. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

List requests are limited to ten pages and 1,000 records. Exceeding either limit returns an error. Empty searches return a linked annotation.

[API cookbook](https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/detection-and-response) · [API examples](https://github.com/trendmicro/tm-v1-api-mockup/tree/main/src/main/resources/mappings/xdr/v3/object) · [Trend Python SDK](https://github.com/trendmicro/tm-v1-pytv1/blob/main/src/pytmv1/api/object.py)
