# crt.sh Certificate Transparency Lookup

Expand a domain or hostname with certificates reported by [crt.sh](https://crt.sh/).
The expansion returns linked `x509` objects using the existing template. It
retains the issuer, serial number, matching DNS names, validity dates and the
canonical crt.sh entry link when available.

`first_seen` and `last_seen` describe the earliest and latest CT entry times
in the retrieved response for the matching certificate. A response that only
provides a minimum entry time sets only `first_seen`. Certificate validity dates
remain in their separate template relations.

`include_subdomains` defaults to `false`. Set it to `true` to also look up
matching subdomain and wildcard certificate names. `max_results` defaults to
25 and accepts 1–100 unique certificate entries. The API requires no key.

Run `pytest tests/test_crtsh.py` to check response mapping and timestamps.
