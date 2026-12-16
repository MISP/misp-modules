# DNS RPZ Update

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [DNS and passive DNS](../mkdocs/topics.md#dns-and-passive-dns), [Firewalls and access control](../mkdocs/topics.md#firewalls-and-access-control)

Select one MISP event. Set `operation` to `block` or `unblock` and `value`
to the exact hostname queried by clients. The default `dry_run=true`
previews locally. Set it to `false` to send the signed update.
Names ending in a reserved RPZ trigger suffix (`rpz-client-ip`, `rpz-ip`,
`rpz-nsdname`, or `rpz-nsip`) are rejected. [BIND RPZ reference](https://bind9.readthedocs.io/en/v9.18.1/reference.html#response-policy-zone-rpz-rewriting)

Configure these values on the module server.

- `DNS_RPZ_SERVER` is the authoritative primary IP address. `DNS_RPZ_PORT`
  defaults to TCP 53.
- `DNS_RPZ_ZONE` is a dedicated response policy zone installed on the intended
  recursive resolvers.
- `DNS_RPZ_TSIG_NAME` and `DNS_RPZ_TSIG_SECRET` are the key name and base64
  key bytes. `DNS_RPZ_TSIG_ALGORITHM` accepts `hmac-sha256` or `hmac-sha512`
  and defaults to `hmac-sha256`.

Permit the module's TSIG key to query the zone and update the intended CNAME
records. The action adds the exact-owner NXDOMAIN policy `CNAME .` with a
30-second TTL. The update has a prerequisite that preserves existing records
at the same owner. Removal specifies the exact `CNAME .` record data.
[DNS dynamic update](https://www.rfc-editor.org/rfc/rfc2136) · [TSIG](https://www.rfc-editor.org/rfc/rfc8945)

The linked MISP annotation records when the primary acknowledged the update
or reported an existing matching policy.
