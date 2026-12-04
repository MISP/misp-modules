# Hunt.io Enrichment

Enable the `hunt_io` expansion module and set `api_key` to a Hunt.io v3 API key.
If the key has an IP allowlist, include the outbound IP of the misp-modules service.

Run the module on an existing IP, domain, or hostname attribute. The module
sends the observable to Hunt.io for a single lookup. IP results include ASN
context, the lookup window, and up to 20 observed services with timestamps
when available. Domain results can include DNS records, vendor tags, and
registration metadata. The annotation records the status of each domain
section when Hunt.io supplies it.

The result is a non-IDS annotation attached to the original attribute. It
includes a link to the Hunt.io profile, which may require sign-in.

[Hunt.io v3 API reference](https://a.hunt.io/) · [API key setup](https://hunt.io/support/api)
