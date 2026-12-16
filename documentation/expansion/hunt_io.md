# Hunt.io Enrichment

**Topics** [Network infrastructure](../mkdocs/topics.md#network-infrastructure)

Enable the `hunt_io` expansion module and set `api_key` to a Hunt.io v3 API key.
If the key has an IP allowlist, include the outbound IP of the misp-modules service.

Run the module on an existing IP, domain, or hostname attribute. The module
sends the observable to Hunt.io for a single lookup. IP results include ASN
context, the lookup window, and up to 20 observed services with timestamps
when available. Domain results can include DNS records, vendor tags, and
registration metadata. The annotation records the status of each domain
section when Hunt.io supplies it.

Results use the built-in MISP object templates:

- `ip-port` for observed services, with the IP, port, protocol, and observation times when available.
- `dns-record` for DNS answers, associated with the queried domain or hostname.
- `whois` for registration details, associated with the registrable domain when Hunt.io identifies it.
- `annotation` for provider context, coverage, and a link to the Hunt.io profile, which may require sign-in.

Each object references the original attribute. New object attributes have
`to_ids` disabled.

[Hunt.io v3 API reference](https://a.hunt.io/) · [API key setup](https://hunt.io/support/api)
