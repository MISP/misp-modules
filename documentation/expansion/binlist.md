# Binlist Issuer Lookup

Look up payment card issuer metadata for fraud analysis.

Run the `binlist` expansion on `bin` attributes. Sends only a six or eight digit BIN or IIN to the public Binlist service. Full payment card numbers are rejected. The public endpoint is rate limited and issuer details may be approximate. A missing prefix returns an annotation.

Returns an annotation containing available scheme, type, brand, prepaid status, issuing bank and country. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://binlist.net/)

A successful lookup without usable data returns a linked `annotation` explaining the outcome. Request and API errors remain errors.

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
